use super::{
    Connection, ConnectionState, Event, Transmit,
    send::{Padding, SingleFrame},
};
use crate::{
    crypto::EncryptionLevel,
    error::{CloseReason, TransportError, TransportErrorCode},
    packet::{ConnectionCloseFrame, FrameType, PacketType},
    time::{self, Instant, Nanos},
};

const MAX_REASON_LENGTH: usize = 1024;
const CLOSING_PTO_MULTIPLIER: u64 = 3;
const MAX_CLOSE_RESEND_THRESHOLD: u32 = 64;

#[derive(Clone, Debug)]
pub(super) struct PendingClose {
    is_application: bool,
    error_code: u64,
    frame_type: FrameType,
    reason: String,
}

fn truncated(reason: &str) -> &[u8] {
    &reason.as_bytes()[..reason.len().min(MAX_REASON_LENGTH)]
}

impl Connection {
    pub fn close(&mut self, application_error_code: u64, reason: &str, now: Instant) {
        let now = self.update_timestamp(now);
        if !self.is_active() {
            return;
        }
        self.pending_close = Some(PendingClose {
            is_application: true,
            error_code: application_error_code,
            frame_type: FrameType::PADDING,
            reason: reason.to_owned(),
        });
        self.enter_closing(
            CloseReason::LocalApplicationError {
                code: application_error_code,
                reason: reason.to_owned(),
            },
            now,
        );
    }

    pub(super) fn close_locally(&mut self, error: TransportError, now: Nanos) {
        if !self.is_active() {
            return;
        }
        let reason = error.reason.into_owned();
        self.pending_close = Some(PendingClose {
            is_application: false,
            error_code: error.code.0,
            frame_type: error.frame_type.unwrap_or(FrameType::PADDING),
            reason: reason.clone(),
        });
        let close_reason = match error.tls {
            Some(tls) => CloseReason::Tls(tls),
            None => CloseReason::LocalTransportError {
                code: error.code,
                reason,
            },
        };
        self.enter_closing(close_reason, now);
    }

    fn stop_transmission(&mut self, now: Nanos) {
        self.pending_datagrams.clear();
        self.closing_ends_at =
            now.saturating_add(CLOSING_PTO_MULTIPLIER.saturating_mul(self.application_pto()));
        self.loss_detection_timer = time::NEVER;
        self.path_validation = None;
        self.path_mtu_discovery = None;
    }

    fn enter_closing(&mut self, reason: CloseReason, now: Nanos) {
        self.close_reason = Some(reason.clone());
        self.state = ConnectionState::Closing;
        self.stop_transmission(now);
        self.pacer.reset();
        self.emit(Event::ConnectionClosed(reason));
    }

    pub(super) fn handle_peer_close(&mut self, frame: &ConnectionCloseFrame<'_>, now: Nanos) {
        let length = frame.reason.len().min(MAX_REASON_LENGTH);
        let reason = String::from_utf8_lossy(&frame.reason[..length]).into_owned();
        let close_reason = if frame.is_application {
            CloseReason::PeerApplicationError {
                code: frame.error_code,
                reason,
            }
        } else {
            CloseReason::PeerTransportError {
                code: TransportErrorCode(frame.error_code),
                frame_type: frame.frame_type.0,
                reason,
            }
        };
        self.enter_draining(close_reason, now);
    }

    pub(super) fn enter_draining(&mut self, reason: CloseReason, now: Nanos) {
        if matches!(
            self.state,
            ConnectionState::Draining | ConnectionState::Closed
        ) {
            return;
        }
        self.close_reason = Some(reason.clone());
        self.state = ConnectionState::Draining;
        self.stop_transmission(now);
        self.pending_close = None;
        self.emit(Event::ConnectionClosed(reason));
    }

    pub(super) fn enter_closed(&mut self, reason: CloseReason, emits_event: bool) {
        if self.state == ConnectionState::Closed {
            return;
        }
        self.state = ConnectionState::Closed;
        self.pending_datagrams.clear();
        self.loss_detection_timer = time::NEVER;
        if emits_event {
            self.close_reason = Some(reason.clone());
            self.emit(Event::ConnectionClosed(reason));
        } else {
            self.close_reason.get_or_insert(reason);
        }
    }

    pub(super) fn handle_receive_while_closing(&mut self) {
        self.packets_since_close_resend += 1;
        if self.close_packet.is_none()
            || self.packets_since_close_resend < self.close_resend_threshold
        {
            return;
        }
        self.packets_since_close_resend = 0;
        self.close_resend_threshold =
            (self.close_resend_threshold * 2).min(MAX_CLOSE_RESEND_THRESHOLD);
        self.is_close_resend_pending = true;
    }

    pub(super) fn write_close_packet_if_needed(
        &mut self,
        buffer: &mut [u8],
        now: Nanos,
    ) -> Option<Transmit> {
        if let Some(close) = self.pending_close.take() {
            if self.spaces.is_packet_number_exhausted() {
                return None;
            }
            let max_length = buffer.len().min(self.path_max_send_udp_payload_size());
            let destination = &mut buffer[..max_length];
            let packets_sent_before = self.statistics.packets_sent;
            let written = self.write_close_packets(destination, &close, now);
            if written == 0 {
                return None;
            }
            self.close_packet = Some(destination[..written].to_vec());
            self.close_packet_count = self.statistics.packets_sent - packets_sent_before;
            self.close_packet_path = Some(self.active.path);
            return Some(Transmit {
                len: written,
                path: self.active.path,
            });
        }
        if !self.is_close_resend_pending {
            return None;
        }
        let packet = self
            .close_packet
            .as_deref()
            .filter(|packet| packet.len() <= buffer.len())?;
        self.is_close_resend_pending = false;
        buffer[..packet.len()].copy_from_slice(packet);
        self.statistics.packets_sent += self.close_packet_count;
        self.statistics.bytes_sent += packet.len() as u64;
        Some(Transmit {
            len: packet.len(),
            path: self.close_packet_path.unwrap_or(self.active.path),
        })
    }

    fn write_close_packets(
        &mut self,
        destination: &mut [u8],
        close: &PendingClose,
        now: Nanos,
    ) -> usize {
        let has_application_keys = self.spaces.application.write_keys.is_some();
        let reason = truncated(&close.reason);
        let mut written = 0;
        if !self.is_handshake_confirmed {
            let (error_code, frame_type, reason) = if close.is_application {
                (
                    TransportErrorCode::APPLICATION_ERROR.0,
                    FrameType::PADDING,
                    &[][..],
                )
            } else {
                (close.error_code, close.frame_type, reason)
            };
            let has_keys = |level| {
                self.space(level)
                    .is_some_and(|space| space.write_keys.is_some())
            };
            let early = if has_keys(EncryptionLevel::Handshake) {
                Some((
                    EncryptionLevel::Handshake,
                    PacketType::Handshake,
                    Padding::Minimum,
                ))
            } else if has_keys(EncryptionLevel::Initial) {
                let padding = if has_application_keys {
                    Padding::Minimum
                } else {
                    Padding::Datagram
                };
                Some((EncryptionLevel::Initial, PacketType::Initial, padding))
            } else {
                None
            };
            if let Some((level, packet_type, padding)) = early {
                written += self.write_single_frame_packet(
                    destination,
                    SingleFrame {
                        level,
                        packet_type,
                        destination_id: self.active.connection_id.id,
                        offset: written,
                        padding,
                        tracking: None,
                    },
                    now,
                    |writer| writer.write_connection_close(false, error_code, frame_type, reason),
                );
            }
        }
        if !has_application_keys {
            return written;
        }
        written
            + self.write_single_frame_packet(
                destination,
                SingleFrame {
                    level: EncryptionLevel::Application,
                    packet_type: PacketType::OneRtt,
                    destination_id: self.active.connection_id.id,
                    offset: written,
                    padding: Padding::Minimum,
                    tracking: None,
                },
                now,
                |writer| {
                    writer.write_connection_close(
                        close.is_application,
                        close.error_code,
                        close.frame_type,
                        reason,
                    )
                },
            )
    }
}
