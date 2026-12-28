use std::collections::VecDeque;
use std::io;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use anywhere_core::networking::transport::note_backlog;
use anywhere_engine::{OutboundPacket, Tunnel};
use tokio::sync::{mpsc, oneshot};
use tokio::time::sleep;

use super::BATCH;

const QUEUED_BATCHES: usize = 4;
const BATCH_CAPACITY: usize = 64 * 1024;
const FULL_RETRY: Duration = Duration::from_millis(1);

pub trait PacketPort: Send + Sync + 'static {
    fn receive(&self, limit: usize, packet: &mut dyn FnMut(&[u8])) -> io::Result<usize>;

    fn try_send(&self, packet: &[u8]) -> io::Result<()>;

    fn close(&self);
}

struct Batch {
    buffer: Vec<u8>,
    ends: Vec<usize>,
}

impl Batch {
    fn new() -> Self {
        Self {
            buffer: Vec::with_capacity(BATCH_CAPACITY),
            ends: Vec::with_capacity(BATCH),
        }
    }

    fn push(&mut self, packet: &[u8]) {
        self.buffer.extend_from_slice(packet);
        self.ends.push(self.buffer.len());
    }

    fn clear(&mut self) {
        self.buffer.clear();
        self.buffer.shrink_to(BATCH_CAPACITY);
        self.ends.clear();
    }

    fn packets(&self) -> impl Iterator<Item = &[u8]> {
        let mut start = 0;
        self.ends.iter().map(move |&end| {
            let packet = &self.buffer[start..end];
            start = end;
            packet
        })
    }
}

pub(super) struct Reader {
    port: Arc<dyn PacketPort>,
    batches: mpsc::Receiver<io::Result<Batch>>,
    spares: mpsc::Sender<Batch>,
    exited: oneshot::Receiver<()>,
}

pub(super) struct Writer {
    port: Arc<dyn PacketPort>,
}

pub(super) fn register(port: Arc<dyn PacketPort>) -> io::Result<(Reader, Writer)> {
    let (filled, batches) = mpsc::channel(QUEUED_BATCHES);
    let (spares, empty) = mpsc::channel(QUEUED_BATCHES);
    let (exit, exited) = oneshot::channel();
    let source = port.clone();
    thread::Builder::new()
        .name("anywhere-tun-reader".into())
        .spawn(move || {
            pump(source.as_ref(), &filled, empty);
            drop(source);
            let _ = exit.send(());
        })?;
    Ok((
        Reader {
            port: port.clone(),
            batches,
            spares,
            exited,
        },
        Writer { port },
    ))
}

fn pump(
    port: &dyn PacketPort,
    batches: &mpsc::Sender<io::Result<Batch>>,
    mut spares: mpsc::Receiver<Batch>,
) {
    loop {
        let mut batch = spares.try_recv().unwrap_or_else(|_| Batch::new());
        let result = port.receive(BATCH, &mut |packet| batch.push(packet));
        let message = match result {
            Ok(0) => Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "TUN port closed",
            )),
            Ok(_) => Ok(batch),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => Err(error),
        };
        let stop = message.is_err();
        if batches.blocking_send(message).is_err() || stop {
            return;
        }
    }
}

impl Reader {
    pub(super) fn reads(&self, port: &Arc<dyn PacketPort>) -> bool {
        Arc::ptr_eq(&self.port, port)
    }

    pub(super) async fn receive(&mut self, tunnel: &Tunnel) -> io::Result<()> {
        let mut batch =
            self.batches.recv().await.ok_or_else(|| {
                io::Error::new(io::ErrorKind::UnexpectedEof, "TUN reader stopped")
            })??;
        if batch.ends.len() >= BATCH {
            note_backlog();
        }
        tunnel.input_batch(batch.packets());
        batch.clear();
        let _ = self.spares.try_send(batch);
        Ok(())
    }

    pub(super) async fn close(mut self) {
        self.stop();
        let _ = (&mut self.exited).await;
    }

    fn stop(&mut self) {
        self.batches.close();
        self.port.close();
    }
}

impl Drop for Reader {
    fn drop(&mut self) {
        self.stop();
    }
}

impl Writer {
    pub(super) async fn send(&self, pending: &mut VecDeque<OutboundPacket>) -> io::Result<()> {
        while let Some(packet) = pending.front() {
            match self.port.try_send(packet.as_bytes()) {
                Ok(()) => {
                    pending.pop_front();
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    sleep(FULL_RETRY).await;
                    return Ok(());
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}
