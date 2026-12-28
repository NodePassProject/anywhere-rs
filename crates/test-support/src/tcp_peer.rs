use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::ops::Range;

use crate::wire::{Flow, TcpFlags, TcpSegment};

type Loss = Box<dyn FnMut(&TcpSegment) -> bool + Send>;

pub struct TcpPeer {
    flow: Flow,
    window: u16,
    send_next: u32,
    acknowledged: u32,
    send_window: u32,
    receive_next: u32,
    granted: Option<u32>,
    unsent: VecDeque<u8>,
    received: Vec<u8>,
    out_of_order: BTreeMap<u32, TcpSegment>,
    established: bool,
    finished: bool,
    reset: bool,
    largest_payload: usize,
    loss: Option<Loss>,
}

impl TcpPeer {
    pub const SEGMENT_SIZE: usize = 1460;

    pub fn new(flow: Flow) -> Self {
        Self::starting_at(flow, 0xFFFF_F000)
    }

    pub fn starting_at(flow: Flow, initial_sequence: u32) -> Self {
        Self {
            flow,
            window: u16::MAX,
            send_next: initial_sequence,
            acknowledged: initial_sequence,
            send_window: 0,
            receive_next: 0,
            granted: None,
            unsent: VecDeque::new(),
            received: Vec::new(),
            out_of_order: BTreeMap::new(),
            established: false,
            finished: false,
            reset: false,
            largest_payload: 0,
            loss: None,
        }
    }

    pub fn advertising(mut self, window: u16) -> Self {
        self.window = window;
        self
    }

    pub fn losing(mut self, loses: impl FnMut(&TcpSegment) -> bool + Send + 'static) -> Self {
        self.loss = Some(Box::new(loses));
        self
    }

    pub fn flow(&self) -> Flow {
        self.flow
    }

    pub fn is_established(&self) -> bool {
        self.established
    }

    pub fn received(&self) -> &[u8] {
        &self.received
    }

    pub fn receive_next(&self) -> u32 {
        self.receive_next
    }

    pub fn has_finished(&self) -> bool {
        self.finished
    }

    pub fn was_reset(&self) -> bool {
        self.reset
    }

    pub fn unsent_len(&self) -> usize {
        self.unsent.len()
    }

    pub fn is_fully_acknowledged(&self) -> bool {
        self.unsent.is_empty() && self.acknowledged == self.send_next
    }

    pub fn largest_payload(&self) -> usize {
        self.largest_payload
    }

    pub fn syn(&mut self) -> Vec<u8> {
        let mut segment = self.segment(TcpFlags::SYN, Vec::new());
        segment.options = vec![
            2,
            4,
            (Self::SEGMENT_SIZE >> 8) as u8,
            Self::SEGMENT_SIZE as u8,
        ];
        self.send_next = self.send_next.wrapping_add(1);
        segment.encode()
    }

    pub fn send(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        self.unsent.extend(data);
        self.flush()
    }

    pub fn send_rearranged(
        &mut self,
        data: &[u8],
        segment_size: usize,
        arrange: impl FnOnce(&mut Vec<Range<usize>>),
    ) -> Vec<Vec<u8>> {
        assert!(self.unsent.is_empty(), "earlier data is still queued");
        let mut ranges: Vec<_> = (0..data.len())
            .step_by(segment_size)
            .map(|start| start..data.len().min(start + segment_size))
            .collect();
        arrange(&mut ranges);
        let packets = ranges
            .into_iter()
            .map(|range| {
                let flags = if range.end == data.len() {
                    TcpFlags::ACK | TcpFlags::PSH
                } else {
                    TcpFlags::ACK
                };
                let mut segment = self.segment(flags, data[range.clone()].to_vec());
                segment.sequence = self.send_next.wrapping_add(range.start as u32);
                segment.encode()
            })
            .collect();
        self.send_next = self.send_next.wrapping_add(data.len() as u32);
        packets
    }

    pub fn fin(&mut self) -> Vec<u8> {
        assert!(self.unsent.is_empty(), "earlier data is still queued");
        let segment = self.segment(TcpFlags::FIN | TcpFlags::ACK, Vec::new());
        self.send_next = self.send_next.wrapping_add(1);
        segment.encode()
    }

    pub fn reset(&self) -> Vec<u8> {
        self.segment(TcpFlags::RST, Vec::new()).encode()
    }

    pub fn reopen_silently(&mut self, window: u16) {
        self.window = window;
    }

    pub fn delivered(&mut self, packet: &[u8]) {
        let segment = TcpSegment::decode(packet);
        if segment.flags.contains(TcpFlags::ACK) {
            let edge = segment
                .acknowledgment
                .wrapping_add(u32::from(segment.window));
            if self.granted.is_none_or(|granted| precedes(granted, edge)) {
                self.granted = Some(edge);
            }
        }
    }

    pub fn handle(&mut self, packet: &[u8]) -> Vec<Vec<u8>> {
        let segment = TcpSegment::decode(packet);
        assert_eq!(
            (segment.source, segment.destination),
            (self.flow.server, self.flow.client),
            "segment of another connection"
        );
        if segment.flags.contains(TcpFlags::RST) {
            self.reset = true;
            return Vec::new();
        }
        if self.loss.as_mut().is_some_and(|loses| loses(&segment)) {
            return Vec::new();
        }
        let mut replies = Vec::new();
        if segment.flags.contains(TcpFlags::SYN) {
            assert!(segment.flags.contains(TcpFlags::ACK), "unexpected SYN");
            if !self.established {
                self.established = true;
                self.receive_next = segment.sequence.wrapping_add(1);
            }
            replies.push(self.acknowledge());
        }
        if segment.flags.contains(TcpFlags::ACK) {
            assert!(
                !precedes(self.send_next, segment.acknowledgment),
                "acknowledged data that was never sent"
            );
            if precedes(self.acknowledged, segment.acknowledgment) {
                self.acknowledged = segment.acknowledgment;
            }
            self.send_window = u32::from(segment.window);
        }
        if !segment.flags.contains(TcpFlags::SYN) && segment.sequence_len() > 0 {
            self.accept(segment);
            replies.push(self.acknowledge());
        }
        replies.extend(self.flush());
        replies
    }

    fn accept(&mut self, mut segment: TcpSegment) {
        let end = segment.sequence.wrapping_add(segment.payload.len() as u32);
        if self.granted.is_none_or(|granted| precedes(granted, end)) {
            assert_eq!(segment.payload.len(), 1, "data past the granted window");
        }
        let edge = self.receive_next.wrapping_add(u32::from(self.window));
        if precedes(edge, end) {
            return;
        }
        self.largest_payload = self.largest_payload.max(segment.payload.len());
        if precedes(segment.sequence, self.receive_next) {
            let overlap = self.receive_next.wrapping_sub(segment.sequence) as usize;
            if overlap > segment.payload.len() {
                return;
            }
            segment.payload.drain(..overlap);
            segment.sequence = self.receive_next;
            if segment.sequence_len() == 0 {
                return;
            }
        }
        if segment.sequence == self.receive_next {
            self.deliver(segment);
            while let Some(next) = self.out_of_order.remove(&self.receive_next) {
                self.deliver(next);
            }
        } else {
            self.out_of_order.insert(segment.sequence, segment);
        }
    }

    fn deliver(&mut self, segment: TcpSegment) {
        self.receive_next = self.receive_next.wrapping_add(segment.sequence_len());
        self.finished |= segment.flags.contains(TcpFlags::FIN);
        self.received.extend(segment.payload);
    }

    fn flush(&mut self) -> Vec<Vec<u8>> {
        let mut packets = Vec::new();
        while self.established {
            let in_flight = self.send_next.wrapping_sub(self.acknowledged);
            let room = self.send_window.saturating_sub(in_flight) as usize;
            let len = self.unsent.len().min(Self::SEGMENT_SIZE).min(room);
            if len == 0 {
                break;
            }
            let payload: Vec<u8> = self.unsent.drain(..len).collect();
            let flags = if self.unsent.is_empty() {
                TcpFlags::ACK | TcpFlags::PSH
            } else {
                TcpFlags::ACK
            };
            packets.push(self.segment(flags, payload).encode());
            self.send_next = self.send_next.wrapping_add(len as u32);
        }
        packets
    }

    fn acknowledge(&self) -> Vec<u8> {
        self.segment(TcpFlags::ACK, Vec::new()).encode()
    }

    fn segment(&self, flags: TcpFlags, payload: Vec<u8>) -> TcpSegment {
        TcpSegment {
            sequence: self.send_next,
            acknowledgment: if flags.contains(TcpFlags::ACK) {
                self.receive_next
            } else {
                0
            },
            window: self.window,
            payload,
            ..TcpSegment::new(self.flow.client, self.flow.server, flags)
        }
    }
}

impl fmt::Debug for TcpPeer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TcpPeer")
            .field("flow", &self.flow)
            .field("send_next", &self.send_next)
            .field("acknowledged", &self.acknowledged)
            .field("receive_next", &self.receive_next)
            .field("received", &self.received.len())
            .field("unsent", &self.unsent.len())
            .finish_non_exhaustive()
    }
}

fn precedes(left: u32, right: u32) -> bool {
    (left.wrapping_sub(right) as i32) < 0
}
