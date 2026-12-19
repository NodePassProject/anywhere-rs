#[cfg(unix)]
mod device;
mod port;
mod profile;

use std::collections::VecDeque;
use std::io;
#[cfg(unix)]
use std::os::fd::{BorrowedFd, OwnedFd};
use std::sync::Arc;
use std::time::Duration;

use anywhere_core::networking::transport::{ConnectionMetrics, Dialer, TrafficLedger};
use anywhere_core::utilities::log_buffer::LogBuffer;
use anywhere_engine::{
    FlowReport, OutboundPacket, PacketReceiver, ThroughputTest, Tunnel, TunnelConfig, TunnelStats,
};
#[cfg(unix)]
use tokio::io::unix::AsyncFd;
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until};

pub use port::PacketPort;
pub use profile::{ResolverHandle, TunnelProfile};

const RESTART_INTERVAL: Duration = Duration::from_secs(2);
const BATCH: usize = 32;

type Reply<T> = oneshot::Sender<io::Result<T>>;
type Completion = Option<Result<(), Arc<io::Error>>>;

enum Command {
    Switch(Option<Dialer>, Box<TunnelConfig>, Reply<()>),
    Update(Box<TunnelConfig>, Reply<()>),
    Adopt(Link, Reply<()>),
    PathChanged(Reply<()>),
    Stats(Reply<TunnelStats>),
    ResetStats(Reply<()>),
    Active(Reply<Vec<FlowReport>>),
    Recent(Reply<Vec<FlowReport>>),
    Trim(bool, Reply<usize>),
}

#[derive(Clone, Debug)]
pub struct TunDevice {
    commands: mpsc::Sender<Command>,
    cancel: watch::Sender<bool>,
    completion: watch::Receiver<Completion>,
    metrics: ConnectionMetrics,
    traffic: TrafficLedger,
    logs: LogBuffer,
    throughput_test: ThroughputTest,
}

enum Link {
    #[cfg(unix)]
    Fd(OwnedFd),
    Port(Arc<dyn PacketPort>),
}

impl Link {
    fn register(self) -> io::Result<(Reader, Writer)> {
        match self {
            #[cfg(unix)]
            Self::Fd(fd) => {
                let fd = Arc::new(device::register(fd)?);
                Ok((
                    Reader::Fd(fd.clone(), device::Ingress::new()),
                    Writer::Fd(fd),
                ))
            }
            Self::Port(port) => {
                let (reader, writer) = port::register(port)?;
                Ok((Reader::Port(reader), Writer::Port(writer)))
            }
        }
    }
}

enum Reader {
    #[cfg(unix)]
    Fd(Arc<AsyncFd<OwnedFd>>, device::Ingress),
    Port(port::Reader),
}

impl Reader {
    fn reads(&self, link: &Link) -> bool {
        matches!((self, link), (Self::Port(reader), Link::Port(port)) if reader.reads(port))
    }

    async fn receive(&mut self, tunnel: &Tunnel) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Fd(fd, ingress) => ingress.read_batch(fd.readable().await?, tunnel),
            Self::Port(reader) => reader.receive(tunnel).await,
        }
    }

    async fn close(self) {
        match self {
            #[cfg(unix)]
            Self::Fd(..) => {}
            Self::Port(reader) => reader.close().await,
        }
    }
}

enum Writer {
    #[cfg(unix)]
    Fd(Arc<AsyncFd<OwnedFd>>),
    Port(port::Writer),
}

impl Writer {
    async fn send(&self, pending: &mut VecDeque<OutboundPacket>) -> io::Result<()> {
        match self {
            #[cfg(unix)]
            Self::Fd(fd) => device::write_batch(fd.writable().await?, pending),
            Self::Port(writer) => writer.send(pending).await,
        }
    }
}

impl TunDevice {
    #[cfg(unix)]
    pub fn start(fd: OwnedFd, dialer: Dialer, config: TunnelConfig) -> io::Result<Self> {
        Self::launch(Link::Fd(fd), dialer, config)
    }

    pub fn start_port(
        port: Arc<dyn PacketPort>,
        dialer: Dialer,
        config: TunnelConfig,
    ) -> io::Result<Self> {
        Self::launch(Link::Port(port), dialer, config)
    }

    fn launch(link: Link, dialer: Dialer, config: TunnelConfig) -> io::Result<Self> {
        let runtime = Handle::try_current().map_err(io::Error::other)?;
        let (mut reader, writer) = link.register()?;
        let (mut tunnel, output) = Tunnel::start(dialer, config)?;
        let metrics = tunnel.connection_metrics().clone();
        let traffic = tunnel.traffic_ledger().clone();
        let logs = tunnel.logs().clone();
        let throughput_test = tunnel.throughput_test().clone();
        let (commands, receiver) = mpsc::channel(32);
        let (cancel, cancelled) = watch::channel(false);
        let (done, completion) = watch::channel(None);
        runtime.spawn(async move {
            let result = run(
                &mut reader,
                writer,
                &mut tunnel,
                output,
                receiver,
                cancelled,
            )
            .await;
            reader.close().await;
            tunnel.shutdown().await;
            done.send_replace(Some(result.map_err(Arc::new)));
        });
        Ok(Self {
            commands,
            cancel,
            completion,
            metrics,
            traffic,
            logs,
            throughput_test,
        })
    }

    #[cfg(unix)]
    pub fn start_borrowed(
        fd: BorrowedFd<'_>,
        dialer: Dialer,
        config: TunnelConfig,
    ) -> io::Result<Self> {
        Self::start(fd.try_clone_to_owned()?, dialer, config)
    }

    pub fn is_closed(&self) -> bool {
        *self.cancel.borrow() || self.commands.is_closed()
    }

    pub fn cancel(&self) {
        self.cancel.send_replace(true);
    }

    pub async fn wait(&self) -> io::Result<()> {
        let mut completion = self.completion.clone();
        let result = completion
            .wait_for(Option::is_some)
            .await
            .map_err(|_| closed())?;
        match result.as_ref() {
            Some(Ok(())) => Ok(()),
            Some(Err(error)) => Err(io::Error::new(error.kind(), error.clone())),
            None => Err(closed()),
        }
    }

    pub async fn shutdown(&self) -> io::Result<()> {
        self.cancel();
        self.wait().await
    }

    async fn request<T>(&self, command: impl FnOnce(Reply<T>) -> Command) -> io::Result<T> {
        if self.is_closed() {
            return Err(closed());
        }
        let (reply, response) = oneshot::channel();
        self.commands
            .send(command(reply))
            .await
            .map_err(|_| closed())?;
        response.await.map_err(|_| closed())?
    }

    pub async fn switch(&self, config: TunnelConfig) -> io::Result<()> {
        self.request(|reply| Command::Switch(None, Box::new(config), reply))
            .await
    }

    pub async fn update(&self, config: TunnelConfig) -> io::Result<()> {
        self.request(|reply| Command::Update(Box::new(config), reply))
            .await
    }

    pub async fn reconfigure(&self, dialer: Dialer, config: TunnelConfig) -> io::Result<()> {
        self.request(|reply| Command::Switch(Some(dialer), Box::new(config), reply))
            .await
    }

    #[cfg(unix)]
    pub async fn adopt(&self, fd: OwnedFd) -> io::Result<()> {
        self.request(|reply| Command::Adopt(Link::Fd(fd), reply))
            .await
    }

    pub async fn adopt_port(&self, port: Arc<dyn PacketPort>) -> io::Result<()> {
        self.request(|reply| Command::Adopt(Link::Port(port), reply))
            .await
    }

    pub async fn path_changed(&self) -> io::Result<()> {
        self.request(Command::PathChanged).await
    }

    pub async fn trim_memory(&self, critical: bool) -> io::Result<usize> {
        self.request(|reply| Command::Trim(critical, reply)).await
    }

    pub async fn stats(&self) -> io::Result<TunnelStats> {
        self.request(Command::Stats).await
    }

    pub async fn reset_stats(&self) -> io::Result<()> {
        self.request(Command::ResetStats).await
    }

    pub fn connection_metrics(&self) -> &ConnectionMetrics {
        &self.metrics
    }

    pub fn traffic_ledger(&self) -> &TrafficLedger {
        &self.traffic
    }

    pub fn logs(&self) -> &LogBuffer {
        &self.logs
    }

    pub fn throughput_test(&self) -> &ThroughputTest {
        &self.throughput_test
    }

    pub async fn active_flows(&self) -> io::Result<Vec<FlowReport>> {
        self.request(Command::Active).await
    }

    pub async fn recent_flows(&self) -> io::Result<Vec<FlowReport>> {
        self.request(Command::Recent).await
    }
}

fn closed() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "TUN device has stopped")
}

async fn restart(
    tunnel: &mut Tunnel,
    dialer: Option<Dialer>,
    config: Box<TunnelConfig>,
) -> io::Result<()> {
    match dialer {
        Some(dialer) => tunnel.reconfigure(dialer, *config).await,
        None => tunnel.switch(*config).await,
    }
}

async fn run(
    reader: &mut Reader,
    writer: Writer,
    tunnel: &mut Tunnel,
    output: PacketReceiver,
    commands: mpsc::Receiver<Command>,
    cancel: watch::Receiver<bool>,
) -> io::Result<()> {
    // A TUN write also runs the receiving side of the host's network stack, so
    // writing from the loop that reads the device would serialize both
    // directions of every flow on one thread: a task of its own writes instead.
    let (egress, orders) = mpsc::unbounded_channel();
    let mut transmitter = tokio::spawn(transmit(writer, output, orders));
    let result = receive(reader, tunnel, &egress, &mut transmitter, commands, cancel).await;
    // Once finished, the task has dropped the writer, and `receive` may have
    // taken its result already: waiting for it again would panic.
    if !transmitter.is_finished() {
        transmitter.abort();
        let _ = transmitter.await;
    }
    result
}

/// What the reading loop tells the transmit task.
enum Egress {
    /// Write to an adopted device from now on. The reader it replaces comes
    /// along, so that its device stays open until nothing is written to it.
    Adopt(Writer, Reader),
    /// A restart drops the packets taken from the tunnel but not written yet.
    Discard,
}

async fn transmit(
    mut writer: Writer,
    mut output: PacketReceiver,
    mut orders: mpsc::UnboundedReceiver<Egress>,
) -> io::Result<()> {
    let mut pending = VecDeque::new();
    loop {
        tokio::select! {
            order = orders.recv() => match order {
                Some(Egress::Adopt(adopted, retired)) => {
                    writer = adopted;
                    drop(retired);
                }
                Some(Egress::Discard) => pending.clear(),
                None => return Ok(()),
            },
            packets = output.recv_batch(BATCH), if pending.is_empty() => {
                if packets.is_empty() { return Ok(()); }
                pending = packets.into();
            }
            result = writer.send(&mut pending), if !pending.is_empty() => result?,
        }
    }
}

async fn receive(
    reader: &mut Reader,
    tunnel: &mut Tunnel,
    egress: &mpsc::UnboundedSender<Egress>,
    transmitter: &mut JoinHandle<io::Result<()>>,
    mut commands: mpsc::Receiver<Command>,
    mut cancel: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut replacement = None;
    let mut restarted: Option<Instant> = None;
    let mut deferred: Option<(Option<Dialer>, Box<TunnelConfig>)> = None;
    let mut due = Instant::now();
    while !*cancel.borrow() {
        if let Some((adopted, writer)) = replacement.take() {
            let retired = std::mem::replace(reader, adopted);
            let _ = egress.send(Egress::Adopt(writer, retired));
        }
        tokio::select! {
            _ = cancel.changed() => break,
            finished = &mut *transmitter => {
                return finished.unwrap_or_else(|error| Err(io::Error::other(error)));
            }
            () = sleep_until(due), if deferred.is_some() => {
                if let Some((dialer, config)) = deferred.take() {
                    restarted = Some(Instant::now());
                    if restart(tunnel, dialer, config).await.is_ok() { let _ = egress.send(Egress::Discard); }
                }
            }
            command = commands.recv() => match command {
                Some(Command::Switch(dialer, config, reply)) => {
                    let next = restarted.map(|at| at + RESTART_INTERVAL);
                    if let Some(next) = next.filter(|next| *next > Instant::now()) {
                        let dialer = dialer.or_else(|| deferred.take().and_then(|(dialer, _)| dialer));
                        deferred = Some((dialer, config));
                        due = next;
                        let _ = reply.send(Ok(()));
                    } else {
                        deferred = None;
                        restarted = Some(Instant::now());
                        let result = restart(tunnel, dialer, config).await;
                        if result.is_ok() { let _ = egress.send(Egress::Discard); }
                        let _ = reply.send(result);
                    }
                }
                Some(Command::Update(config, reply)) => {
                    let result = match &mut deferred {
                        Some((_, waiting)) => {
                            *waiting = config;
                            Ok(())
                        }
                        None => tunnel.update(*config),
                    };
                    let _ = reply.send(result);
                }
                Some(Command::Adopt(link, reply)) => {
                    let result = if reader.reads(&link) {
                        Ok(())
                    } else {
                        link.register().map(|registered| {
                            replacement = Some(registered);
                        })
                    };
                    let _ = reply.send(result);
                }
                Some(Command::PathChanged(reply)) => {
                    let _ = reply.send(tunnel.path_changed().await);
                }
                Some(Command::Stats(reply)) => { let _ = reply.send(Ok(tunnel.stats())); }
                Some(Command::ResetStats(reply)) => {
                    tunnel.reset_stats();
                    let _ = reply.send(Ok(()));
                }
                Some(Command::Active(reply)) => { let _ = reply.send(Ok(tunnel.active_flows())); }
                Some(Command::Recent(reply)) => { let _ = reply.send(Ok(tunnel.recent_flows())); }
                Some(Command::Trim(critical, reply)) => { let _ = reply.send(Ok(tunnel.trim_memory(critical))); }
                None => break,
            },
            result = reader.receive(tunnel) => result?,
        }
    }
    Ok(())
}
