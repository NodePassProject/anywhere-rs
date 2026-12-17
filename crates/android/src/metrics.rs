use std::collections::HashMap;

use anywhere_core::networking::transport::{ConnectionSnapshot, TrafficByteCounts};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, uniffi::Record)]
pub struct ConnectionMetrics {
    pub dial_ms: Option<u32>,
    pub handshake_ms: Option<u32>,
    pub avg_dial_ms: Option<u32>,
    pub avg_handshake_ms: Option<u32>,
}

impl From<ConnectionSnapshot> for ConnectionMetrics {
    fn from(snapshot: ConnectionSnapshot) -> Self {
        Self {
            dial_ms: snapshot.dial_ms,
            handshake_ms: snapshot.handshake_ms,
            avg_dial_ms: snapshot.avg_dial_ms,
            avg_handshake_ms: snapshot.avg_handshake_ms,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Record)]
pub struct TrafficCounts {
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Debug, Default, PartialEq, Eq, uniffi::Record)]
pub struct TrafficLedger {
    pub routes: HashMap<String, TrafficCounts>,
    pub total_bytes_in: u64,
    pub total_bytes_out: u64,
}

impl From<TrafficByteCounts> for TrafficLedger {
    fn from(snapshot: TrafficByteCounts) -> Self {
        Self {
            total_bytes_in: snapshot.total_bytes_in(),
            total_bytes_out: snapshot.total_bytes_out(),
            routes: snapshot
                .routes
                .into_iter()
                .map(|(route, counts)| {
                    (
                        route.storage_key(),
                        TrafficCounts {
                            bytes_in: counts.bytes_in,
                            bytes_out: counts.bytes_out,
                        },
                    )
                })
                .collect(),
        }
    }
}
