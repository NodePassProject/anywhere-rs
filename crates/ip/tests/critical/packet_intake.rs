use anywhere_ip::{DatagramTemplate, OutboundPacket, Unreachable};
use anywhere_test_support::wire::{Family, Flow, IcmpMessage, TcpFlags, TcpSegment, UdpDatagram};
use anywhere_test_support::{SeededRandom, TcpPeer};

use crate::harness::Harness;

#[test]
fn inbound_datagrams_reach_the_handler() {
    for family in Family::ALL {
        let harness = Harness::new();
        let flow = Flow::new(family).to_port(53);

        harness
            .stack
            .input(&UdpDatagram::new(flow.client, flow.server, *b"query").encode());

        let datagrams = harness.datagrams();
        assert_eq!(datagrams.len(), 1);
        assert_eq!(datagrams[0].source(), flow.client);
        assert_eq!(datagrams[0].destination(), flow.server);
        assert_eq!(datagrams[0].payload(), b"query");
    }
}

#[test]
fn outbound_datagrams_verify_on_the_wire() {
    for family in Family::ALL {
        let flow = Flow::new(family).to_port(53);
        let payload = SeededRandom::new(8).bytes(1_201);
        let expected = UdpDatagram::new(flow.server, flow.client, payload.clone());

        let packet = OutboundPacket::datagram(&payload, flow.server, flow.client).unwrap();
        assert_eq!(UdpDatagram::decode(&packet), expected);
        assert_eq!(packet.is_ipv6(), family == Family::V6);

        let template = DatagramTemplate::new(flow.server, flow.client).unwrap();
        let mut templated = vec![0; template.header_len()];
        assert!(template.write(&mut templated, &payload));
        templated.extend(&payload);
        assert_eq!(UdpDatagram::decode(&templated), expected);
    }
}

#[test]
fn unreachable_reply_quotes_the_refused_datagram() {
    for (family, kind, code) in [(Family::V4, 3, 3), (Family::V6, 1, 4)] {
        let harness = Harness::new();
        let flow = Flow::new(family);
        let refused = UdpDatagram::new(flow.client, flow.server, *b"refused").encode();
        harness.stack.input(&refused);
        let datagram = harness.datagrams().remove(0);

        let reply = OutboundPacket::unreachable(Unreachable::Port, &datagram).unwrap();

        let message = IcmpMessage::decode(&reply);
        assert_eq!(message.source, flow.server.ip());
        assert_eq!(message.destination, flow.client.ip());
        assert_eq!((message.kind, message.code), (kind, code));
        assert!(message.body.len() >= refused.len().min(28));
        assert!(refused.starts_with(&message.body));
    }
}

#[test]
fn stack_stays_operational_after_malformed_packets() {
    for family in Family::ALL {
        let harness = Harness::new();
        let flow = Flow::new(family);
        let mut random = SeededRandom::new(9);
        let templates = [
            TcpSegment {
                sequence: 1,
                options: vec![2, 4, 5, 180],
                ..TcpSegment::new(flow.client, flow.server, TcpFlags::SYN)
            }
            .encode(),
            TcpSegment {
                sequence: 2,
                acknowledgment: 1,
                payload: random.bytes(600),
                ..TcpSegment::new(flow.client, flow.server, TcpFlags::ACK | TcpFlags::PSH)
            }
            .encode(),
            UdpDatagram::new(flow.client, flow.server, random.bytes(300)).encode(),
        ];

        for _ in 0..5_000 {
            let mut packet = random.pick(&templates).clone();
            match random.below(3) {
                0 => packet.truncate(random.below(packet.len())),
                1 => {
                    for _ in 0..=random.below(6) {
                        let index = random.below(packet.len().min(64));
                        packet[index] = random.next_u64() as u8;
                    }
                }
                _ => {
                    let len = random.below(121);
                    packet = random.bytes(len);
                }
            }
            harness.stack.input(&packet);
        }
        harness.output();
        harness.datagrams();
        while harness.pending().is_some() {}

        let mut peer = TcpPeer::new(flow.from_port(50_001));
        let stream = harness.connect(&mut peer);
        let packets = peer.send(b"still alive");
        harness.exchange(&mut peer, packets);
        assert_eq!(harness.read(&mut peer, &stream), b"still alive");
    }
}
