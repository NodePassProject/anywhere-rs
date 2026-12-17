use std::sync::Arc;
use std::time::Duration;

use anywhere_core::networking::transport::Dialer;
use anywhere_core::settings::PowerMode;
use anywhere_engine::TunnelConfig;
use anywhere_platform::{ResolverHandle, TunDevice};
use tokio::sync::Mutex;

use crate::network::AndroidPlatform;
use crate::{
    AndroidError, AndroidNetwork, ConnectionMetrics, FlowRecord, LogRecord, TrafficLedger,
    TunProvider, descriptor, fast_cores, invalid, on_runtime,
};

#[derive(uniffi::Record)]
pub struct TunnelProfile {
    pub configuration: String,
    pub settings: String,
    pub network_context: String,
    pub routing_payload: Vec<u8>,
}

impl std::fmt::Debug for TunnelProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TunnelProfile").finish_non_exhaustive()
    }
}

impl TunnelProfile {
    async fn prepare(
        self,
    ) -> Result<(anywhere_platform::TunnelProfile, TunnelConfig), AndroidError> {
        tokio::task::spawn_blocking(move || {
            let profile = anywhere_platform::TunnelProfile::from_json(
                Some(&self.configuration),
                &self.settings,
                &self.network_context,
                &self.routing_payload,
            )
            .map_err(invalid)?;
            fast_cores::set_enabled(profile.settings.power_mode != PowerMode::Breeze);
            let config = profile.config();
            Ok((profile, config))
        })
        .await
        .map_err(|_| invalid("could not prepare tunnel profile"))?
    }
}

struct Applied {
    profile: anywhere_platform::TunnelProfile,
    dialer: Dialer,
    resolvers: ResolverHandle,
}

#[derive(Debug, uniffi::Record)]
pub struct TunnelStats {
    pub sampled_at_ms: u64,
    pub tcp_connections: u64,
    pub udp_flows: u64,
    pub uploaded_bytes: u64,
    pub downloaded_bytes: u64,
    pub dns_answers: u64,
    pub rejected_flows: u64,
    pub failed_flows: u64,
    pub dropped_udp: u64,
    pub dropped_output: u64,
    pub output_backlog: u64,
    pub output_stalls: u64,
}

impl From<anywhere_engine::TunnelStats> for TunnelStats {
    fn from(stats: anywhere_engine::TunnelStats) -> Self {
        Self {
            sampled_at_ms: stats.sampled_at.as_millis() as u64,
            tcp_connections: stats.tcp_connections as u64,
            udp_flows: stats.udp_flows as u64,
            uploaded_bytes: stats.uploaded_bytes,
            downloaded_bytes: stats.downloaded_bytes,
            dns_answers: stats.dns_answers,
            rejected_flows: stats.rejected_flows,
            failed_flows: stats.failed_flows,
            dropped_udp: stats.dropped_udp,
            dropped_output: stats.dropped_output,
            output_backlog: stats.output_backlog as u64,
            output_stalls: stats.output_stalls,
        }
    }
}

#[derive(uniffi::Object)]
pub struct AndroidTunnel {
    platform: AndroidPlatform,
    device: TunDevice,
    applied: Arc<Mutex<Applied>>,
}

impl std::fmt::Debug for AndroidTunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AndroidTunnel")
            .field("closed", &self.device.is_closed())
            .finish_non_exhaustive()
    }
}

#[uniffi::export(async_runtime = "tokio")]
pub async fn start_tunnel(
    network: Arc<dyn AndroidNetwork>,
    provider: Arc<dyn TunProvider>,
    profile: TunnelProfile,
) -> Result<Arc<AndroidTunnel>, AndroidError> {
    on_runtime(async move {
        let platform = AndroidPlatform::new(network);
        let (profile, config) = profile.prepare().await?;
        let (dialer, resolvers) = profile.tunnel_dialer(platform.clone());
        let fd = tokio::task::spawn_blocking(move || descriptor::receive(provider.as_ref()))
            .await
            .map_err(|_| AndroidError::Callback {
                reason: "TUN descriptor transfer failed".into(),
            })??;
        let device = TunDevice::start(fd, dialer.clone(), config)?;
        Ok(Arc::new(AndroidTunnel {
            platform,
            device,
            applied: Arc::new(Mutex::new(Applied {
                profile,
                dialer,
                resolvers,
            })),
        }))
    })
    .await
}

#[uniffi::export(async_runtime = "tokio")]
impl AndroidTunnel {
    pub async fn switch_profile(&self, profile: TunnelProfile) -> Result<(), AndroidError> {
        let platform = self.platform.clone();
        let device = self.device.clone();
        let applied = self.applied.clone();
        on_runtime(async move {
            let (profile, config) = profile.prepare().await?;
            let mut applied = applied.lock().await;
            if profile.restarts(&applied.profile) {
                let (dialer, resolvers) = profile.tunnel_dialer(platform);
                device.reconfigure(dialer.clone(), config).await?;
                applied.dialer = dialer;
                applied.resolvers = resolvers;
            } else {
                applied.resolvers.apply(&profile);
                profile
                    .settings
                    .apply_certificate_policy(applied.dialer.certificate_policy());
                device.update(config).await?;
            }
            applied.profile = profile;
            Ok(())
        })
        .await
    }

    pub async fn adopt_tun(&self, provider: Arc<dyn TunProvider>) -> Result<(), AndroidError> {
        let device = self.device.clone();
        on_runtime(async move {
            let fd = tokio::task::spawn_blocking(move || descriptor::receive(provider.as_ref()))
                .await
                .map_err(|_| AndroidError::Callback {
                    reason: "TUN descriptor transfer failed".into(),
                })??;
            Ok(device.adopt(fd).await?)
        })
        .await
    }

    pub async fn path_changed(&self) -> Result<(), AndroidError> {
        Ok(self.device.path_changed().await?)
    }

    pub async fn trim_memory(&self, critical: bool) -> Result<u64, AndroidError> {
        Ok(self.device.trim_memory(critical).await? as u64)
    }

    pub async fn stats(&self) -> Result<TunnelStats, AndroidError> {
        Ok(self.device.stats().await?.into())
    }

    pub async fn reset_stats(&self) -> Result<TunnelStats, AndroidError> {
        self.device.reset_stats().await?;
        self.device.traffic_ledger().reset();
        Ok(self.device.stats().await?.into())
    }

    pub fn connection_metrics(&self) -> ConnectionMetrics {
        self.device.connection_metrics().snapshot().into()
    }

    pub fn reset_connection_metrics(&self) {
        self.device.connection_metrics().reset();
    }

    pub fn traffic_ledger(&self) -> TrafficLedger {
        self.device.traffic_ledger().snapshot().into()
    }

    pub fn reset_traffic_ledger(&self) {
        self.device.traffic_ledger().reset();
    }

    pub async fn active_flows(&self) -> Result<Vec<FlowRecord>, AndroidError> {
        let flows = self.device.active_flows().await?;
        Ok(flows.into_iter().map(FlowRecord::from).collect())
    }

    pub async fn recent_flows(&self) -> Result<Vec<FlowRecord>, AndroidError> {
        let flows = self.device.recent_flows().await?;
        Ok(flows.into_iter().map(FlowRecord::from).collect())
    }

    pub fn logs(&self) -> Vec<LogRecord> {
        self.device
            .logs()
            .entries()
            .into_iter()
            .map(LogRecord::from)
            .collect()
    }

    pub fn clear_logs(&self) {
        self.device.logs().clear();
    }

    pub fn begin_throughput_test(&self, duration_seconds: f64) {
        let seconds = if duration_seconds.is_finite() {
            duration_seconds.clamp(0.0, 120.0)
        } else {
            0.0
        };
        self.device
            .throughput_test()
            .arm(Duration::from_secs_f64(seconds));
    }

    pub fn end_throughput_test(&self) {
        self.device.throughput_test().disarm();
    }

    pub fn is_closed(&self) -> bool {
        self.device.is_closed()
    }

    pub fn cancel(&self) {
        self.device.cancel();
    }

    pub async fn wait_for_stop(&self) -> Result<(), AndroidError> {
        Ok(self.device.wait().await?)
    }

    pub async fn stop(&self) -> Result<(), AndroidError> {
        Ok(self.device.shutdown().await?)
    }
}

impl Drop for AndroidTunnel {
    fn drop(&mut self) {
        self.device.cancel();
    }
}
