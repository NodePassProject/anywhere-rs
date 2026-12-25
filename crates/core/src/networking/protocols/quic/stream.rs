use std::sync::Arc;

use anywhere_quic::StreamId;
use bytes::{Bytes, BytesMut};
use tokio::sync::{Mutex, Notify};

use super::driver::Session;
use super::{MAX_VARINT, QuicConnection, quic_error, stream_error};
use crate::networking::transport::{ByteTransport, MAX_RECEIVE_LEN};
use crate::{QuicError, Result};

pub(super) struct StreamState {
    pub changed: Arc<Notify>,
    pub buffer: BytesMut,
    pub eof: bool,
    pub finished: bool,
    pub closed: bool,
    pub read_error: Option<QuicError>,
    pub write_error: Option<QuicError>,
}

impl StreamState {
    pub fn new(id: StreamId) -> Self {
        Self {
            changed: Arc::new(Notify::new()),
            buffer: BytesMut::new(),
            eof: id.is_unidirectional() && id.is_client_initiated(),
            finished: id.is_unidirectional() && id.is_server_initiated(),
            closed: false,
            read_error: None,
            write_error: None,
        }
    }
}

#[derive(Debug)]
pub struct QuicStream {
    connection: QuicConnection,
    id: StreamId,
    changed: Arc<Notify>,
    writer: Mutex<()>,
}

struct PendingWrite<'a> {
    stream: &'a QuicStream,
    partial: bool,
}

impl Drop for PendingWrite<'_> {
    fn drop(&mut self) {
        if self.partial {
            self.stream.cancel();
        }
    }
}

impl QuicStream {
    pub(super) fn new(connection: QuicConnection, id: StreamId, state: &StreamState) -> Self {
        Self {
            connection,
            id,
            changed: state.changed.clone(),
            writer: Mutex::new(()),
        }
    }

    pub fn id(&self) -> u64 {
        self.id.0
    }

    pub fn is_bidirectional(&self) -> bool {
        self.id.is_bidirectional()
    }

    pub fn is_ready(&self) -> bool {
        self.connection
            .shared()
            .with(|session| {
                let stream = self.state(session)?;
                Ok((!stream.finished && stream.write_error.is_none())
                    || ((!stream.eof || !stream.buffer.is_empty()) && stream.read_error.is_none()))
            })
            .unwrap_or(false)
    }

    fn state<'a>(&self, session: &'a mut Session) -> Result<&'a mut StreamState> {
        session
            .streams
            .get_mut(&self.id)
            .ok_or_else(|| stream_error("stream is closed"))
    }

    pub async fn send(&self, data: Bytes) -> Result<()> {
        self.write(data, false).await
    }

    pub async fn finish(&self) -> Result<()> {
        self.write(Bytes::new(), true).await
    }

    pub async fn write(&self, data: Bytes, fin: bool) -> Result<()> {
        let _writer = self.writer.lock().await;
        let shared = self.connection.shared();
        let mut offset = 0;
        let mut pending = PendingWrite {
            stream: self,
            partial: false,
        };
        let result = shared
            .wait(&self.changed, |session| {
                let stream = self.state(session)?;
                if let Some(error) = &stream.write_error {
                    return Err(quic_error(error.clone()));
                }
                if stream.finished {
                    return Err(stream_error("stream send side is closed"));
                }
                let sent = session
                    .engine
                    .send(self.id, &data[offset..], fin)
                    .map_err(stream_error)?;
                offset += sent;
                session.wakeups.flush = true;
                if offset < data.len() {
                    pending.partial = offset != 0;
                    return Ok(None);
                }
                self.state(session)?.finished = fin;
                Ok(Some(()))
            })
            .await;
        pending.partial = false;
        result
    }

    pub async fn receive(&self) -> Result<Option<Bytes>> {
        if self.id.is_unidirectional() && self.id.is_client_initiated() {
            return Err(stream_error("cannot read a send-only stream"));
        }
        let shared = self.connection.shared();
        shared
            .wait(&self.changed, |session| {
                let stream = self.state(session)?;
                if !stream.buffer.is_empty() {
                    let length = stream.buffer.len().min(MAX_RECEIVE_LEN);
                    let data = stream.buffer.split_to(length).freeze();
                    if session.engine.extend_receive_window(self.id, length) {
                        session.wakeups.flush = true;
                    }
                    return Ok(Some(Some(data)));
                }
                if let Some(error) = &stream.read_error {
                    return Err(quic_error(error.clone()));
                }
                Ok(stream.eof.then_some(None))
            })
            .await
    }

    pub fn reset(&self, code: u64) {
        let shared = self.connection.shared();
        let code = code.min(MAX_VARINT);
        let _ = shared.with(|session| {
            let stream = self.state(session)?;
            if stream.closed {
                return Ok(());
            }
            let unread = stream.buffer.len();
            stream.buffer = BytesMut::new();
            let reset = QuicError::StreamReset {
                application_code: code,
            };
            stream.read_error = Some(reset.clone());
            stream.write_error = Some(reset);
            session.wakeups.stream(&self.changed);
            session.wakeups.flush = true;
            session.engine.extend_receive_window(self.id, unread);
            session.engine.shutdown_stream(self.id, code);
            Ok(())
        });
    }

    /// Finishes sending and stops receiving, so that the peer still gets what was sent.
    /// An incomplete write resets the stream instead.
    pub fn close(&self, code: u64) {
        let Ok(_writer) = self.writer.try_lock() else {
            return self.reset(code);
        };
        let shared = self.connection.shared();
        let _ = shared.with(|session| {
            let stream = self.state(session)?;
            if stream.closed || stream.write_error.is_some() {
                return Ok(());
            }
            let unread = std::mem::take(&mut stream.buffer).len();
            let finishes = !stream.finished;
            let stops = !stream.eof && stream.read_error.is_none();
            stream.closed = true;
            stream.finished = true;
            stream.read_error.get_or_insert(QuicError::StreamReset {
                application_code: code,
            });
            session.wakeups.stream(&self.changed);
            session.wakeups.flush = true;
            session.engine.extend_receive_window(self.id, unread);
            if finishes {
                session
                    .engine
                    .finish_sending(self.id)
                    .map_err(stream_error)?;
            }
            if stops {
                session
                    .engine
                    .stop_sending(self.id, code)
                    .map_err(stream_error)?;
            }
            Ok(())
        });
    }

    pub fn cancel(&self) {
        self.reset(0);
    }
}

impl Drop for QuicStream {
    fn drop(&mut self) {
        let shared = self.connection.shared();
        let _ = shared.with(|session| {
            if let Some(stream) = session.streams.remove(&self.id) {
                session
                    .engine
                    .extend_receive_window(self.id, stream.buffer.len());
                if !stream.finished && stream.write_error.is_none() {
                    let _ = session.engine.reset_stream(self.id, 0);
                }
                if !stream.eof && stream.read_error.is_none() {
                    let _ = session.engine.stop_sending(self.id, 0);
                }
                session.wakeups.flush = true;
            }
            Ok(())
        });
    }
}

impl ByteTransport for QuicStream {
    fn is_ready(&self) -> bool {
        self.is_ready()
    }

    async fn send(&self, data: Bytes) -> Result<()> {
        self.send(data).await
    }

    async fn receive(&self) -> Result<Option<Bytes>> {
        self.receive().await
    }

    fn cancel(&self) {
        self.cancel();
    }

    fn close(&self) {
        self.close(0);
    }
}
