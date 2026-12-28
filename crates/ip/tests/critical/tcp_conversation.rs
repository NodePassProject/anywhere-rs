use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::Duration;

use anywhere_ip::{ConnectionError, Stack, Verdict};
use anywhere_test_support::wire::{Family, Flow, TcpFlags, TcpSegment};
use anywhere_test_support::{SeededRandom, TcpPeer};

use crate::harness::{Harness, receive};

#[test]
fn handshake_surfaces_the_connection_once_established() {
    for family in Family::ALL {
        let harness = Harness::new();
        let flow = Flow::new(family);
        let mut peer = TcpPeer::starting_at(flow, 7_000);

        harness.stack.input(&peer.syn());
        let replies = harness.output();
        assert_eq!(replies.len(), 1);
        let syn_ack = TcpSegment::decode(&replies[0]);
        assert_eq!(syn_ack.flags, TcpFlags::SYN | TcpFlags::ACK);
        assert_eq!(syn_ack.acknowledgment, 7_001);
        assert!(harness.pending().is_none());

        let acknowledgment = peer.handle(&replies[0]);
        harness.exchange(&mut peer, acknowledgment);
        let pending = harness.pending().expect("the connection is offered");
        assert_eq!(pending.source(), flow.client);
        assert_eq!(pending.destination(), flow.server);
        let stream = pending.accept();
        assert!(stream.is_some());
        assert_eq!(harness.stack.connection_count(), 1);
    }
}

#[test]
fn rejected_connection_is_reset() {
    let harness = Harness::new();
    let mut peer = TcpPeer::new(Flow::new(Family::V4));
    let syn = peer.syn();
    harness.exchange(&mut peer, [syn]);

    harness.pending().unwrap().reject(true);
    harness.exchange(&mut peer, []);

    assert!(peer.was_reset());
    assert_eq!(harness.stack.connection_count(), 0);
}

#[test]
fn filtered_syn_is_reset_or_dropped_without_a_connection() {
    let resetting = Harness::filtering(Verdict::Reset);
    let mut refused = TcpPeer::starting_at(Flow::new(Family::V4), 7_000);
    resetting.stack.input(&refused.syn());
    let replies = resetting.output();
    assert_eq!(replies.len(), 1);
    let reset = TcpSegment::decode(&replies[0]);
    assert!(reset.flags.contains(TcpFlags::RST));
    assert_eq!(reset.acknowledgment, 7_001);
    assert_eq!(resetting.stack.connection_count(), 0);

    let dropping = Harness::filtering(Verdict::Drop);
    let mut ignored = TcpPeer::new(Flow::new(Family::V4));
    dropping.stack.input(&ignored.syn());
    assert!(dropping.output().is_empty());
    assert_eq!(dropping.stack.connection_count(), 0);
}

#[test]
fn segment_of_an_unknown_connection_is_reset() {
    let harness = Harness::new();
    let flow = Flow::new(Family::V4);
    let stray = TcpSegment {
        sequence: 100,
        acknowledgment: 9_000,
        ..TcpSegment::new(flow.client, flow.server, TcpFlags::ACK)
    };

    harness.stack.input(&stray.encode());

    let replies = harness.output();
    assert_eq!(replies.len(), 1);
    let reset = TcpSegment::decode(&replies[0]);
    assert!(reset.flags.contains(TcpFlags::RST));
    assert_eq!(reset.sequence, 9_000);
}

#[test]
fn peer_data_survives_a_full_receive_window_and_sequence_wraparound() {
    for family in Family::ALL {
        let harness = Harness::new();
        let mut peer = TcpPeer::starting_at(Flow::new(family), u32::MAX - 50_000);
        let stream = harness.connect(&mut peer);
        let sent = SeededRandom::new(1).bytes(300_000);

        let packets = peer.send(&sent);
        harness.exchange(&mut peer, packets);
        harness.advance(&mut peer, Stack::TICK_INTERVAL);
        let held_back = peer.unsent_len();
        assert!(held_back > 0, "the window never filled");

        let mut received = harness.read_ready(&mut peer, &stream);
        assert!(
            peer.unsent_len() < held_back,
            "consuming did not reopen the window"
        );
        while received.len() < sent.len() {
            let chunk = harness.read(&mut peer, &stream);
            assert!(!chunk.is_empty(), "the window never reopened");
            received.extend(chunk);
        }
        assert_eq!(received, sent);
        assert!(peer.is_fully_acknowledged());
    }
}

#[test]
fn reordered_and_duplicated_segments_are_reassembled() {
    let harness = Harness::new();
    let mut peer = TcpPeer::new(Flow::new(Family::V4));
    let stream = harness.connect(&mut peer);
    let sent = SeededRandom::new(2).bytes(40_000);
    let mut random = SeededRandom::new(3);

    let packets = peer.send_rearranged(&sent, 1_000, |segments| {
        segments.extend_from_within(..10);
        random.shuffle(segments);
    });
    harness.exchange(&mut peer, packets);

    assert_eq!(harness.read(&mut peer, &stream), sent);
    assert!(peer.is_fully_acknowledged());
}

#[test]
fn application_data_arrives_intact() {
    for family in Family::ALL {
        let harness = Harness::new();
        let mut peer = TcpPeer::new(Flow::new(family));
        let stream = harness.connect(&mut peer);
        let sent = SeededRandom::new(4).bytes(300_000);

        harness.write(&mut peer, &stream, &sent);
        harness.advance_until(&mut peer, |peer| peer.received().len() >= sent.len());

        assert_eq!(peer.received(), sent);
        assert!(peer.largest_payload() <= TcpPeer::SEGMENT_SIZE);
    }
}

#[test]
fn segment_lost_in_transit_is_retransmitted() {
    let sent = SeededRandom::new(5).bytes(200_000);
    for lost_after in [sent.len() / 2, sent.len() - 1] {
        let harness = Harness::new();
        let lost = Arc::new(AtomicBool::new(false));
        let mut seen = 0;
        let mut peer = TcpPeer::new(Flow::new(Family::V4)).losing({
            let lost = lost.clone();
            move |segment| {
                seen += segment.payload.len();
                seen > lost_after && !lost.swap(true, Ordering::Relaxed)
            }
        });
        let stream = harness.connect(&mut peer);

        harness.write(&mut peer, &stream, &sent);
        harness.advance_until(&mut peer, |peer| peer.received().len() >= sent.len());

        assert!(lost.load(Ordering::Relaxed));
        assert_eq!(peer.received(), sent);
    }
}

#[test]
fn sender_stays_within_the_peer_window() {
    let harness = Harness::new();
    let mut peer = TcpPeer::new(Flow::new(Family::V4)).advertising(2_920);
    let stream = harness.connect(&mut peer);
    let sent = SeededRandom::new(6).bytes(60_000);

    harness.write(&mut peer, &stream, &sent);
    harness.advance_until(&mut peer, |peer| peer.received().len() >= sent.len());

    assert_eq!(peer.received(), sent);
}

#[test]
fn sender_probes_a_closed_window_until_it_reopens() {
    let harness = Harness::new();
    let mut peer = TcpPeer::new(Flow::new(Family::V4)).advertising(0);
    let stream = harness.connect(&mut peer);
    let sent = SeededRandom::new(7).bytes(1_000);

    assert_eq!(stream.try_send(&sent), Ok(sent.len()));
    harness.advance(&mut peer, Duration::from_secs(600));
    assert!(peer.received().is_empty());
    assert_eq!(harness.stack.connection_count(), 1);

    peer.reopen_silently(u16::MAX);
    harness.advance_until(&mut peer, |peer| peer.received().len() >= sent.len());

    assert_eq!(peer.received(), sent);
}

#[test]
fn unresponsive_peer_fails_the_connection_and_frees_it() {
    let harness = Harness::new();
    let mut peer = TcpPeer::new(Flow::new(Family::V4))
        .losing(|segment| !segment.flags.contains(TcpFlags::SYN));
    let stream = harness.connect(&mut peer);

    assert_eq!(stream.try_send(b"anyone there?"), Ok(13));
    harness.advance(&mut peer, Duration::from_secs(1_800));

    assert!(matches!(receive(&stream), Poll::Ready(Err(_))));
    assert_eq!(harness.stack.connection_count(), 0);
}

#[test]
fn connection_closes_gracefully_after_the_peer_finishes() {
    let harness = Harness::new();
    let mut peer = TcpPeer::new(Flow::new(Family::V4));
    let stream = harness.connect(&mut peer);

    let mut request = peer.send(b"request");
    request.push(peer.fin());
    harness.exchange(&mut peer, request);
    assert_eq!(harness.read(&mut peer, &stream), b"request");
    assert_eq!(receive(&stream), Poll::Ready(Ok(None)));

    harness.write(&mut peer, &stream, b"response");
    stream.shutdown_write();
    harness.advance_until(&mut peer, TcpPeer::has_finished);

    assert_eq!(peer.received(), b"response");
    assert!(peer.is_fully_acknowledged());
    assert_eq!(harness.stack.connection_count(), 0);
}

#[test]
fn abort_resets_the_peer_and_fails_the_reader() {
    let harness = Harness::new();
    let mut peer = TcpPeer::new(Flow::new(Family::V4));
    let stream = harness.connect(&mut peer);

    stream.abort();
    harness.exchange(&mut peer, []);

    assert!(peer.was_reset());
    assert_eq!(receive(&stream), Poll::Ready(Err(ConnectionError::Aborted)));
    assert_eq!(harness.stack.connection_count(), 0);
}

#[test]
fn peer_reset_fails_the_reader() {
    let harness = Harness::new();
    let mut peer = TcpPeer::new(Flow::new(Family::V4));
    let stream = harness.connect(&mut peer);

    harness.stack.input(&peer.reset());

    assert_eq!(receive(&stream), Poll::Ready(Err(ConnectionError::Reset)));
    assert_eq!(harness.stack.connection_count(), 0);
}
