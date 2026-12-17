use std::time::Duration;

use anywhere_quic::{Settings, TransportParameters, congestion};

use super::super::hysteria::HysteriaCongestionControl;

const MIB: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuicCongestionControl {
    Reno,
    Cubic,
    Bbr,
    Brutal { bytes_per_second: u64 },
}

impl QuicCongestionControl {
    pub(super) fn controller(self) -> Box<dyn congestion::Controller> {
        match self {
            Self::Reno => Box::new(congestion::NewReno::new()),
            Self::Cubic => Box::new(congestion::Cubic::new()),
            Self::Bbr => Box::new(congestion::Bbr::new()),
            Self::Brutal { bytes_per_second } => {
                Box::new(congestion::Brutal::new(bytes_per_second))
            }
        }
    }
}

#[derive(Clone, Debug)]
pub struct QuicTuning {
    pub congestion_control: QuicCongestionControl,
    pub settings: Settings,
    pub parameters: TransportParameters,
}

impl QuicTuning {
    pub fn http3() -> Self {
        Self {
            congestion_control: QuicCongestionControl::Cubic,
            settings: Settings {
                max_stream_window: 64 * MIB,
                max_connection_window: 128 * MIB,
                max_stream_send_buffer_size: 32 * 1024 * 1024,
                handshake_timeout: Some(Duration::from_secs(10)),
                keep_alive_timeout: Some(Duration::from_secs(15)),
                ..Settings::default()
            },
            parameters: TransportParameters {
                max_idle_timeout: Duration::from_secs(30),
                initial_max_data: 64 * MIB,
                initial_max_stream_data_bidi_local: 16 * MIB,
                initial_max_stream_data_bidi_remote: 16 * MIB,
                initial_max_stream_data_uni: 16 * MIB,
                initial_max_streams_bidi: 1024,
                initial_max_streams_uni: 100,
                active_connection_id_limit: 4,
                ..TransportParameters::default()
            },
        }
    }

    pub fn xhttp() -> Self {
        Self {
            congestion_control: QuicCongestionControl::Bbr,
            ..Self::http3()
        }
    }

    pub fn hysteria(control: HysteriaCongestionControl, upload_mbps: i32) -> Self {
        let mut tuning = Self::http3();
        let (controller, stream, connection, initial) = match control {
            HysteriaCongestionControl::Brutal => (
                QuicCongestionControl::Brutal {
                    bytes_per_second: u64::from(upload_mbps.max(0).unsigned_abs()) * 125_000,
                },
                2,
                4,
                4,
            ),
            HysteriaCongestionControl::Bbr => (QuicCongestionControl::Bbr, 16, 32, 8),
        };
        tuning.congestion_control = controller;
        tuning.settings.max_stream_window = stream * MIB;
        tuning.settings.max_connection_window = connection * MIB;
        tuning.settings.keep_alive_timeout = Some(Duration::from_secs(10));
        tuning.settings.ack_threshold = 10;
        tuning.parameters.initial_max_data = initial * MIB;
        tuning.parameters.initial_max_stream_data_bidi_local = 2 * MIB;
        tuning.parameters.initial_max_stream_data_bidi_remote = 2 * MIB;
        tuning.parameters.initial_max_stream_data_uni = 2 * MIB;
        tuning.parameters.initial_max_streams_uni = 16;
        tuning
    }

    pub fn nowhere() -> Self {
        let mut tuning = Self::hysteria(HysteriaCongestionControl::Bbr, 0);
        tuning.settings.max_stream_window = 64 * MIB;
        tuning.settings.max_connection_window = 512 * MIB;
        tuning.parameters.initial_max_data = tuning.settings.max_connection_window;
        tuning.parameters.initial_max_stream_data_bidi_local = 512 * 1024;
        tuning.parameters.initial_max_stream_data_bidi_remote = 0;
        tuning.parameters.initial_max_stream_data_uni = 0;
        tuning.parameters.initial_max_streams_bidi = 0;
        tuning.parameters.initial_max_streams_uni = 0;
        tuning
    }
}

#[derive(Clone, Debug)]
pub struct QuicConfig {
    pub server_name: String,
    pub alpn: Vec<String>,
    pub datagrams: bool,
    pub allow_insecure: bool,
    pub session_resumption: bool,
    pub tuning: QuicTuning,
    pub ed25519_pin: Option<[u8; 32]>,
}

impl QuicConfig {
    pub fn new(server_name: impl Into<String>, alpn: Vec<String>) -> Self {
        Self {
            server_name: server_name.into(),
            alpn,
            datagrams: false,
            allow_insecure: false,
            session_resumption: true,
            tuning: QuicTuning::http3(),
            ed25519_pin: None,
        }
    }
}
