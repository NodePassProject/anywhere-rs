use std::env;
use std::fs;
use std::io;
use std::os::fd::AsFd;
use std::path::PathBuf;

use anywhere_core::networking::transport::{Dialer, SystemPlatform};
use anywhere_engine::TunnelConfig;
use anywhere_platform::{TunDevice, TunnelProfile};
use tokio::signal::unix::{SignalKind, signal};

const USAGE: &str = "Usage: anywhere-tun (--direct | --proxy FILE) [--settings FILE] [--network FILE] [--routing FILE] [--tun-name NAME] [--vnet-hdr]\n\
    stdin: configured read/write TUN file descriptor (raw IP, no PI)\n\
    --tun-name: configured Linux TUN interface to open instead of stdin\n\
    --vnet-hdr: 10-byte virtio header before each packet (Linux)\n\
    --proxy: ProxyConfiguration JSON; --settings: TunnelSettings JSON\n\
    --network: NetworkContext JSON; --routing: ARB1 or ARB2 payload\n\
    Configure routes and exclude the process's own outbound traffic before starting.\n\
    SIGHUP reloads files. SIGINT or SIGTERM shuts down.\n\
    SIGUSR1 prints a JSON snapshot. SIGUSR2 refreshes the network path and DNS caches.";

#[derive(Clone, Default)]
struct Files {
    proxy: Option<PathBuf>,
    settings: Option<PathBuf>,
    network: Option<PathBuf>,
    routing: Option<PathBuf>,
    interface: Option<String>,
    virtio_header: bool,
}

impl Files {
    fn parse() -> io::Result<Option<Self>> {
        let invalid = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
        let mut files = Self::default();
        let mut direct = false;
        let mut args = env::args_os().skip(1);
        while let Some(arg) = args.next() {
            let field = match arg.to_str() {
                Some("--help" | "-h") => return Ok(None),
                Some("--direct") if !direct => {
                    direct = true;
                    continue;
                }
                Some("--tun-name") if files.interface.is_none() => {
                    let name = args.next().ok_or_else(invalid)?;
                    files.interface = Some(name.into_string().map_err(|_| invalid())?);
                    continue;
                }
                Some("--vnet-hdr") if !files.virtio_header => {
                    files.virtio_header = true;
                    continue;
                }
                Some("--proxy") => &mut files.proxy,
                Some("--settings") => &mut files.settings,
                Some("--network") => &mut files.network,
                Some("--routing") => &mut files.routing,
                _ => return Err(invalid()),
            };
            if field.is_some() {
                return Err(invalid());
            }
            *field = Some(args.next().ok_or_else(invalid)?.into());
        }
        if direct == files.proxy.is_some() {
            return Err(invalid());
        }
        Ok(Some(files))
    }

    async fn load(&self) -> io::Result<(TunnelProfile, TunnelConfig)> {
        let paths = self.clone();
        tokio::task::spawn_blocking(move || {
            let proxy = paths.proxy.map(fs::read_to_string).transpose()?;
            let settings = paths
                .settings
                .map(fs::read_to_string)
                .transpose()?
                .unwrap_or_default();
            let network = paths
                .network
                .map(fs::read_to_string)
                .transpose()?
                .unwrap_or_default();
            let routing = paths.routing.map(fs::read).transpose()?;
            if routing.as_ref().is_some_and(Vec::is_empty) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "empty routing file",
                ));
            }
            let profile = TunnelProfile::from_json(
                proxy.as_deref(),
                &settings,
                &network,
                routing.as_deref().unwrap_or_default(),
            )?;
            let config = profile.config();
            #[cfg(target_os = "linux")]
            let config = {
                let mut config = config;
                config.stack.max_send_buffer = 4 * 1024 * 1024;
                config.stack.buffer_growth_budget = 32 * 1024 * 1024;
                config
            };
            Ok((profile, config))
        })
        .await?
    }
}

#[cfg(target_os = "linux")]
fn start(files: &Files, dialer: Dialer, config: TunnelConfig) -> io::Result<TunDevice> {
    let fd = match &files.interface {
        Some(name) => anywhere_ioctl::tun::open(name, files.virtio_header)?,
        None => io::stdin().as_fd().try_clone_to_owned()?,
    };
    if files.virtio_header {
        TunDevice::start_virtio(fd, dialer, config)
    } else {
        TunDevice::start(fd, dialer, config)
    }
}

#[cfg(not(target_os = "linux"))]
fn start(files: &Files, dialer: Dialer, config: TunnelConfig) -> io::Result<TunDevice> {
    if files.interface.is_some() || files.virtio_header {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "--tun-name and --vnet-hdr need Linux",
        ));
    }
    TunDevice::start_borrowed(io::stdin().as_fd(), dialer, config)
}

#[tokio::main(flavor = "multi_thread", worker_threads = 4)]
pub(super) async fn main() -> io::Result<()> {
    let Some(files) = Files::parse()? else {
        println!("{USAGE}");
        return Ok(());
    };
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;
    let mut reload = signal(SignalKind::hangup())?;
    let mut report = signal(SignalKind::user_defined1())?;
    let mut network = signal(SignalKind::user_defined2())?;
    let (mut profile, config) = files.load().await?;
    let (mut dialer, mut resolvers) = profile.tunnel_dialer(SystemPlatform);
    let device = start(&files, dialer.clone(), config)?;
    loop {
        tokio::select! {
            result = device.wait() => return result,
            _ = interrupt.recv() => break,
            _ = terminate.recv() => break,
            _ = report.recv() => {
                let stats = device.stats().await?;
                let snapshot = serde_json::json!({
                    "tcpBufferedBytes": device.tcp_buffered_bytes().await?,
                    "outputBacklog": stats.output_backlog,
                    "outputStalls": stats.output_stalls,
                    "droppedOutput": stats.dropped_output,
                    "connectionMetrics": device.connection_metrics().snapshot(),
                    "trafficByteCounts": device.traffic_ledger().snapshot(),
                });
                println!("{snapshot}");
            }
            _ = network.recv() => {
                if let Err(error) = device.path_changed().await {
                    eprintln!("Cannot refresh tunnel network: {error}");
                }
            }
            _ = reload.recv() => {
                let result = match files.load().await {
                    Ok((next, config)) if next.restarts(&profile) => {
                        let (next_dialer, next_resolvers) = next.tunnel_dialer(SystemPlatform);
                        let result = device.reconfigure(next_dialer.clone(), config).await;
                        if result.is_ok() {
                            (profile, dialer, resolvers) = (next, next_dialer, next_resolvers);
                        }
                        result
                    }
                    Ok((next, config)) => {
                        resolvers.apply(&next);
                        next.settings.apply_certificate_policy(dialer.certificate_policy());
                        let result = device.update(config).await;
                        if result.is_ok() {
                            profile = next;
                        }
                        result
                    }
                    Err(error) => Err(error),
                };
                if let Err(error) = result {
                    eprintln!("Cannot reload tunnel profile: {error}");
                }
            }
        }
    }
    device.shutdown().await
}
