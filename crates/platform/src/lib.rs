mod device;
mod profile;

use std::collections::VecDeque;
use std::io;
use std::os::fd::{BorrowedFd, OwnedFd};
use std::sync::Arc;
use std::time::Duration;

use anywhere_core::networking::transport::{ConnectionMetrics, Dialer, TrafficLedger};
use anywhere_core::utilities::log_buffer::LogBuffer;
use anywhere_engine::{
    FlowReport, PacketReceiver, ThroughputTest, Tunnel, TunnelConfig, TunnelStats,
};
use tokio::io::unix::AsyncFd;
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Instant, sleep_until};

pub use profile::{ResolverHandle, TunnelProfile};

const RESTART_INTERVAL: Duration = Duration::from_secs(2);

type Reply<T> = oneshot::Sender<io::Result<T>>;
type Completion = Option<Result<(), Arc<io::Error>>>;

enum Command {
    Switch(Option<Dialer>, Box<TunnelConfig>, Reply<()>),
    Update(Box<TunnelConfig>, Reply<()>),
    Adopt(OwnedFd, Reply<()>),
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

impl TunDevice {
    pub fn start(fd: OwnedFd, dialer: Dialer, config: TunnelConfig) -> io::Result<Self> {
        let runtime = Handle::try_current().map_err(io::Error::other)?;
        let device = device::register(fd)?;
        let (mut tunnel, output) = Tunnel::start(dialer, config)?;
        let metrics = tunnel.connection_metrics().clone();
        let traffic = tunnel.traffic_ledger().clone();
        let logs = tunnel.logs().clone();
        let throughput_test = tunnel.throughput_test().clone();
        let (commands, receiver) = mpsc::channel(32);
        let (cancel, cancelled) = watch::channel(false);
        let (done, completion) = watch::channel(None);
        runtime.spawn(async move {
            let result = run(device, &mut tunnel, output, receiver, cancelled).await;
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

    pub async fn adopt(&self, fd: OwnedFd) -> io::Result<()> {
        self.request(|reply| Command::Adopt(fd, reply)).await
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
    mut fd: AsyncFd<OwnedFd>,
    tunnel: &mut Tunnel,
    mut output: PacketReceiver,
    mut commands: mpsc::Receiver<Command>,
    mut cancel: watch::Receiver<bool>,
) -> io::Result<()> {
    let mut input = device::Ingress::new();
    let mut pending = VecDeque::new();
    let mut replacement = None;
    let mut restarted: Option<Instant> = None;
    let mut deferred: Option<(Option<Dialer>, Box<TunnelConfig>)> = None;
    let mut due = Instant::now();
    while !*cancel.borrow() {
        if let Some(adopted) = replacement.take() {
            fd = adopted;
        }
        tokio::select! {
            _ = cancel.changed() => break,
            () = sleep_until(due), if deferred.is_some() => {
                if let Some((dialer, config)) = deferred.take() {
                    restarted = Some(Instant::now());
                    if restart(tunnel, dialer, config).await.is_ok() { pending.clear(); }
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
                        if result.is_ok() { pending.clear(); }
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
                Some(Command::Adopt(adopted, reply)) => {
                    let result = device::register(adopted).map(|registered| {
                        replacement = Some(registered);
                    });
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
            ready = fd.readable() => input.read_batch(ready?, tunnel)?,
            packets = output.recv_batch(device::BATCH), if pending.is_empty() => {
                if packets.is_empty() { break; }
                pending = packets.into();
            }
            ready = fd.writable(), if !pending.is_empty() => device::write_batch(ready?, &mut pending)?,
        }
    }
    Ok(())
}
