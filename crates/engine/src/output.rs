use std::collections::VecDeque;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use anywhere_core::networking::transport::{ConnectionMetrics, TrafficLedger};
use anywhere_core::utilities::log_buffer::LogBuffer;
use tokio::sync::Notify;

use crate::OutboundPacket;
use crate::journal::Journal;
use crate::stats::Counters;
use crate::throughput_test::ThroughputTest;

#[derive(Debug)]
struct Queue {
    generation: u64,
    packets: VecDeque<OutboundPacket>,
    capacity: usize,
    claimed: usize,
    gated: bool,
    closed: bool,
}

impl Queue {
    fn room(&mut self) -> usize {
        if self.gated {
            return 0;
        }
        let gate = self.capacity - self.capacity / 4;
        let room = gate.saturating_sub(self.packets.len() + self.claimed);
        self.gated = room == 0;
        room
    }

    fn reopen(&mut self) -> bool {
        let reopened = self.gated && self.packets.len() + self.claimed <= self.capacity / 2;
        if reopened {
            self.gated = false;
        }
        reopened
    }
}

#[derive(Debug)]
pub(crate) struct Claim<'a> {
    output: &'a Output,
    slots: usize,
}

impl Claim<'_> {
    pub fn slots(&self) -> usize {
        self.slots
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        if self.slots == 0 {
            return;
        }
        let mut queue = self.output.lock();
        queue.claimed = queue.claimed.saturating_sub(self.slots);
        let reopened = queue.reopen();
        drop(queue);
        if reopened {
            self.output.space.notify_waiters();
        }
    }
}

#[derive(Debug)]
pub(crate) struct Output {
    generation: u64,
    shared: Arc<Channel>,
}

impl std::ops::Deref for Output {
    type Target = Channel;

    fn deref(&self) -> &Channel {
        &self.shared
    }
}

#[derive(Debug)]
pub(crate) struct Channel {
    queue: Mutex<Queue>,
    ready: Notify,
    space: Notify,
    pub stats: Counters,
    pub journal: Journal,
    pub metrics: ConnectionMetrics,
    pub traffic: TrafficLedger,
    pub logs: LogBuffer,
    pub throughput_test: ThroughputTest,
}

impl Output {
    pub fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            generation: 0,
            shared: Arc::new(Channel {
                queue: Mutex::new(Queue {
                    generation: 0,
                    packets: VecDeque::new(),
                    capacity,
                    claimed: 0,
                    gated: false,
                    closed: false,
                }),
                ready: Notify::new(),
                space: Notify::new(),
                stats: Counters::default(),
                journal: Journal::default(),
                metrics: ConnectionMetrics::default(),
                traffic: TrafficLedger::default(),
                logs: LogBuffer::default(),
                throughput_test: ThroughputTest::default(),
            }),
        })
    }

    pub fn next(&self) -> Arc<Self> {
        Arc::new(Self {
            generation: self.generation.wrapping_add(1),
            shared: self.shared.clone(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn backlog(&self) -> usize {
        self.lock().packets.len()
    }

    pub fn reset(&self, capacity: usize) {
        let mut queue = self.lock();
        queue.packets.clear();
        queue.generation = self.generation;
        queue.capacity = capacity;
        queue.gated = false;
        drop(queue);
        self.space.notify_waiters();
    }

    pub fn close(&self) {
        let mut queue = self.lock();
        queue.closed = true;
        queue.packets.clear();
        drop(queue);
        self.ready.notify_one();
        self.space.notify_waiters();
    }

    pub fn push(&self, packets: Vec<OutboundPacket>) {
        let mut queue = self.lock();
        if queue.closed || queue.generation != self.generation {
            return;
        }
        let room = queue.capacity - queue.packets.len();
        if packets.len() > room {
            self.stats
                .dropped_output
                .fetch_add((packets.len() - room) as u64, Relaxed);
        }
        let empty = queue.packets.is_empty();
        queue.packets.extend(packets.into_iter().take(room));
        drop(queue);
        if empty {
            self.ready.notify_one();
        }
    }

    pub async fn room(&self) -> usize {
        loop {
            let space = self.space.notified();
            {
                let mut queue = self.lock();
                if queue.closed || queue.generation != self.generation {
                    return 0;
                }
                let room = queue.room();
                if room > 0 {
                    return room;
                }
            }
            self.stats.output_stalls.fetch_add(1, Relaxed);
            space.await;
        }
    }

    pub fn claim(&self, wanted: usize) -> Claim<'_> {
        let mut queue = self.lock();
        let slots = if queue.closed || queue.generation != self.generation {
            0
        } else {
            wanted.min(queue.room())
        };
        queue.claimed += slots;
        Claim {
            output: self,
            slots,
        }
    }

    pub async fn send(&self, packet: OutboundPacket) -> bool {
        loop {
            let space = self.space.notified();
            {
                let mut queue = self.lock();
                if queue.closed || queue.generation != self.generation {
                    return false;
                }
                if queue.room() > 0 {
                    let empty = queue.packets.is_empty();
                    queue.packets.push_back(packet);
                    drop(queue);
                    if empty {
                        self.ready.notify_one();
                    }
                    return true;
                }
            }
            self.stats.output_stalls.fetch_add(1, Relaxed);
            space.await;
        }
    }
}

#[derive(Debug)]
pub struct PacketReceiver(pub(crate) Arc<Output>);

impl PacketReceiver {
    pub async fn recv(&mut self) -> Option<OutboundPacket> {
        self.drain(VecDeque::pop_front).await.flatten()
    }

    pub async fn recv_batch(&mut self, limit: usize) -> Vec<OutboundPacket> {
        self.drain(|packets| {
            let count = limit.max(1).min(packets.len());
            packets.drain(..count).collect()
        })
        .await
        .unwrap_or_default()
    }

    async fn drain<T>(
        &mut self,
        take: impl FnOnce(&mut VecDeque<OutboundPacket>) -> T,
    ) -> Option<T> {
        loop {
            {
                let mut queue = self.0.lock();
                if !queue.packets.is_empty() {
                    let result = take(&mut queue.packets);
                    let wake = queue.reopen();
                    drop(queue);
                    if wake {
                        self.0.space.notify_waiters();
                    }
                    return Some(result);
                }
                if queue.closed {
                    return None;
                }
            }
            self.0.ready.notified().await;
        }
    }
}

impl Drop for PacketReceiver {
    fn drop(&mut self) {
        self.0.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn producers_stop_a_quarter_short_of_capacity() {
        let output = Output::new(8);
        let first = output.claim(100);
        assert_eq!(first.slots(), 6);
        assert_eq!(output.claim(1).slots(), 0);
        drop(first);
        assert_eq!(output.claim(100).slots(), 6);
    }

    #[test]
    fn gate_stays_shut_until_drained_to_half() {
        let output = Output::new(8);
        let large = output.claim(5);
        let small = output.claim(1);
        assert_eq!(output.claim(1).slots(), 0);
        drop(small);
        assert_eq!(output.claim(1).slots(), 0);
        drop(large);
        assert_eq!(output.claim(1).slots(), 1);
    }

    #[test]
    fn stale_or_closed_output_grants_no_room() {
        let output = Output::new(8);
        let next = output.next();
        assert_eq!(next.claim(1).slots(), 0);
        next.reset(8);
        assert_eq!(next.claim(1).slots(), 1);
        assert_eq!(output.claim(1).slots(), 0);
        next.close();
        assert_eq!(next.claim(1).slots(), 0);
    }

    #[tokio::test]
    async fn waiting_producer_wakes_once_the_gate_reopens() {
        let output = Output::new(8);
        let claim = output.claim(6);
        let waiter = tokio::spawn({
            let output = output.clone();
            async move { output.room().await }
        });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        drop(claim);
        assert_eq!(waiter.await.unwrap(), 6);
    }

    #[tokio::test]
    async fn full_queue_blocks_until_drain_or_restart() {
        let out = Output::new(1);
        let mut rx = PacketReceiver(out.clone());
        let fill = || {
            out.push(vec![
                OutboundPacket::datagram(
                    &[42],
                    "10.0.0.1:53".parse().unwrap(),
                    "10.0.0.2:1000".parse().unwrap(),
                )
                .unwrap(),
            ])
        };
        fill();
        let room = out.room();
        tokio::pin!(room);
        tokio::select! {
            biased;
            _ = &mut room => panic!("full queue reported space"),
            _ = std::future::ready(()) => {}
        }
        assert_eq!(out.stats.output_stalls.load(Relaxed), 1);
        rx.recv().await.unwrap();
        assert_eq!(room.await, 1);
        fill();
        let next = out.next();
        next.reset(1);
        assert_eq!(out.room().await, 0);
        assert_eq!(next.room().await, 1);
    }
}
