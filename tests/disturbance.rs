//! Disturbs every single packet of a connection in turn. Whatever happens to one packet, the
//! robots must connect, and deliver each message at most once and intact.
mod common;

use common::*;
use r3l1nk_client::prelude::*;
use r3l1nk_client::transport::ReceivedData;
use r3l1nk_client::transport::mock::MockNetwork;

const MESSAGE: &[u8] = &[0xA5; 700];

struct Outcome {
    packets: usize,
    connected_after: u64,
    received: usize,
}

/// Let two robots connect and exchange messages, while `disturb` replaces packet number `n` by
/// any number of packets, each with a delay in ms.
async fn run(disturb: impl Fn(usize, ReceivedData) -> Vec<(u64, ReceivedData)>) -> Outcome {
    let net = MockNetwork::new();
    let nodes = [secure(&net, 1), secure(&net, 2)];
    let mut packets = 0;
    let mut late: Vec<(u64, usize, ReceivedData)> = Vec::new();
    let mut connected_after = None;
    let mut sent = [false; 2];
    let mut received = [0; 2];
    for now in (0..20_000).step_by(50) {
        for node in &nodes {
            if now % 1000 == 0 {
                node.send_heartbeat(now).await.unwrap();
            }
            node.poll_security(now).await;
        }
        for _ in 0..12 {
            for (i, node) in nodes.iter().enumerate() {
                let (due, rest) = late
                    .into_iter()
                    .partition(|(at, to, _)| *at <= now && *to == i);
                late = rest;
                let due: Vec<_> = due;
                for (_, _, packet) in due {
                    node.process_received(packet, now).await.unwrap();
                }
                while let Some(packet) = node.transport().try_receive() {
                    for (delay, packet) in disturb(packets, packet) {
                        if delay == 0 {
                            node.process_received(packet, now).await.unwrap();
                        } else {
                            late.push((now + delay, i, packet));
                        }
                    }
                    packets += 1;
                }
            }
        }
        let mut connected = true;
        for (i, node) in nodes.iter().enumerate() {
            let peer = addr(2 - i as u8);
            connected &= node.is_authenticated(&peer).await;
            // Each sends once as soon as it can, which may be before the other is ready
            if !sent[i] && node.is_authenticated(&peer).await {
                node.send(peer, MESSAGE).await.unwrap();
                sent[i] = true;
            }
            for message in inbox(node) {
                assert!(message == MESSAGE, "corrupted message");
                received[i] += 1;
            }
        }
        if connected && connected_after.is_none() {
            connected_after = Some(now);
        }
        if connected_after.is_some_and(|t| now > t + 2500) {
            break;
        }
    }
    assert!(received.iter().all(|r| *r <= 1), "duplicate message");
    Outcome {
        packets,
        connected_after: connected_after.expect("not connected"),
        received: received.iter().sum(),
    }
}

async fn undisturbed() -> usize {
    let outcome = run(|_, packet| vec![(0, packet)]).await;
    assert_eq!(outcome.received, 2);
    assert!(outcome.connected_after < 500);
    assert!(outcome.packets > 40, "{}", outcome.packets);
    outcome.packets
}

#[tokio::test]
async fn any_packet_can_get_lost() {
    for lost in 0..undisturbed().await {
        let outcome = run(|n, packet| if n == lost { vec![] } else { vec![(0, packet)] }).await;
        assert!(outcome.connected_after <= 2000, "without packet {lost}");
        // Best effort: at most the message that the packet belonged to is lost
        assert!(outcome.received >= 1, "without packet {lost}");
    }
}

#[tokio::test]
async fn any_packet_can_arrive_twice() {
    for twice in 0..undisturbed().await {
        for delay in [0, 200, 1500] {
            let outcome = run(|n, packet| match n == twice {
                true => vec![(0, packet.clone()), (delay, packet)],
                false => vec![(0, packet)],
            })
            .await;
            assert!(outcome.connected_after < 500, "packet {twice} twice");
            assert_eq!(outcome.received, 2, "packet {twice} twice");
        }
    }
}

#[tokio::test]
async fn any_packet_can_be_late() {
    for late in 0..undisturbed().await {
        for delay in [50, 700] {
            let outcome = run(|n, packet| vec![(if n == late { delay } else { 0 }, packet)]).await;
            assert!(outcome.connected_after <= 2000, "packet {late} late");
            assert_eq!(outcome.received, 2, "packet {late} late by {delay} ms");
        }
    }
}

#[tokio::test]
async fn any_packet_can_be_corrupted() {
    for corrupted in 0..undisturbed().await {
        for position in [0.1, 0.5, 0.99] {
            let outcome = run(|n, mut packet| {
                if n == corrupted {
                    let i = (packet.payload.len() as f64 * position) as usize;
                    packet.payload[i] ^= 4;
                }
                vec![(0, packet)]
            })
            .await;
            // A corrupted handshake fails, and the next one only starts after a pause
            assert!(outcome.connected_after < 15_000, "packet {corrupted}");
        }
    }
}

#[tokio::test]
async fn everything_can_arrive_twice_and_out_of_order() {
    let outcome = run(|n, packet| {
        let delay = [0, 100, 50, 150][n * 7 % 4];
        vec![(delay, packet.clone()), (200 - delay, packet)]
    })
    .await;
    assert_eq!(outcome.received, 2);
}
