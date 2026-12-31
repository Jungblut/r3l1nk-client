//! Messages between nodes: sizes, loss, reordering, reboots and slow readers.
mod common;

use common::*;
use r3l1nk_client::error::{Error, FragmentationError};
use r3l1nk_client::prelude::*;
use r3l1nk_client::transport::TransportCapabilities;
use r3l1nk_client::transport::mock::{Fate, MOCK_RSSI, MockNetwork};

#[tokio::test]
async fn broadcast_reaches_everyone_but_the_sender() {
    let net = MockNetwork::new();
    let (a, b, c) = (
        join(&net, 1, quiet()),
        join(&net, 2, quiet()),
        join(&net, 3, quiet()),
    );
    let id = a.broadcast(b"hi all").await.unwrap();
    for node in [&a, &b, &c] {
        pump(node, 0).await;
    }
    assert!(a.try_receive().is_none());
    for node in [&b, &c] {
        let msg = node.try_receive().unwrap();
        assert_eq!(
            (msg.source, msg.id, msg.kind),
            (addr(1), id, MessageKind::Data)
        );
        assert_eq!(
            (msg.payload.as_slice(), msg.rssi),
            (&b"hi all"[..], Some(MOCK_RSSI))
        );
        assert!(node.try_receive().is_none());
    }
}

#[tokio::test]
async fn unicast_reaches_only_its_destination() {
    let net = MockNetwork::new();
    let (a, b, c) = (
        join(&net, 1, quiet()),
        join(&net, 2, quiet()),
        join(&net, 3, quiet()),
    );
    a.send(addr(2), b"for b").await.unwrap();
    pump(&b, 0).await;
    pump(&c, 0).await;
    assert_eq!(inbox(&b), [b"for b"]);
    assert!(inbox(&c).is_empty());
}

#[tokio::test]
async fn unicast_to_absent_peer_fails() {
    let a = join(&MockNetwork::new(), 1, quiet());
    assert!(matches!(
        a.send(addr(2), b"x").await,
        Err(Error::Transport(_))
    ));
}

#[tokio::test]
async fn every_accepted_size_arrives_intact() {
    let net = MockNetwork::new();
    let (a, b) = (join(&net, 1, quiet()), join(&net, 2, quiet()));
    let max = a.max_message_size();
    assert_eq!(max, 3520);
    for len in [0, 1, 219, 220, 221, 440, 441, max - 1, max] {
        a.send(addr(2), &pattern(len)).await.unwrap();
        pump(&b, 0).await;
        assert_eq!(inbox(&b), [pattern(len)], "length {len}");
    }
}

#[tokio::test]
async fn too_large_message_is_an_error_and_sends_nothing() {
    let net = MockNetwork::new();
    let (a, b) = (join(&net, 1, quiet()), join(&net, 2, quiet()));
    let data = pattern(a.max_message_size() + 1);
    let expected = Error::Fragmentation(FragmentationError::MessageTooLarge);
    assert_eq!(a.broadcast(&data).await, Err(expected.clone()));
    assert_eq!(a.send(addr(2), &data).await, Err(expected));
    assert!(b.transport().try_receive().is_none());
}

#[tokio::test]
async fn small_mtu_works_and_tiny_mtu_is_an_error() {
    let net = MockNetwork::new();
    let with_mtu = |n, mtu| {
        let caps = TransportCapabilities {
            mtu,
            ..Default::default()
        };
        MeshNode::new_insecure(net.join_with_capabilities(addr(n), caps), quiet())
    };
    let (a, b, tiny) = (with_mtu(1, 50), with_mtu(2, 50), with_mtu(3, 23));
    a.send(addr(2), &pattern(320)).await.unwrap();
    pump(&b, 0).await;
    assert_eq!(inbox(&b), [pattern(320)]);

    let expected = Err(Error::Fragmentation(FragmentationError::MtuTooSmall));
    assert_eq!(tiny.broadcast(b"x").await, expected);
    assert_eq!(tiny.announce().await, expected);
}

#[tokio::test]
async fn large_packets_carry_large_messages() {
    let net = MockNetwork::new();
    let caps = TransportCapabilities {
        mtu: 1200,
        ..Default::default()
    };
    let large = |n| MeshNode::new_insecure(net.join_with_capabilities(addr(n), caps), quiet());
    let (a, b, small) = (large(1), large(2), join(&net, 3, quiet()));
    let max = a.max_message_size();
    assert_eq!(max, 16 * 1170);
    for len in [221, 1170, 1171, max] {
        a.send(addr(2), &pattern(len)).await.unwrap();
        a.send_with_priority(addr(2), &pattern(len), Priority::High)
            .await
            .unwrap();
        pump(&b, 0).await;
        assert_eq!(inbox(&b), [pattern(len), pattern(len)], "length {len}");
    }
    // Packet sizes may differ, as long as the receiver's transport can take them
    small.send(addr(2), &pattern(3000)).await.unwrap();
    pump(&b, 0).await;
    assert_eq!(inbox(&b), [pattern(3000)]);
}

#[tokio::test]
async fn reordered_fragments_are_reassembled() {
    let net = MockNetwork::new();
    let (a, b) = (join(&net, 1, quiet()), join(&net, 2, quiet()));
    let mut n = 0;
    net.set_filter(move |_| {
        n += 1;
        if n % 2 == 1 {
            Fate::Delay
        } else {
            Fate::Deliver
        }
    });
    a.send(addr(2), &pattern(2000)).await.unwrap();
    pump(&b, 0).await;
    assert!(inbox(&b).is_empty());
    net.release_delayed();
    pump(&b, 1).await;
    assert_eq!(inbox(&b), [pattern(2000)]);
}

#[tokio::test]
async fn interleaved_senders_do_not_mix() {
    let net = MockNetwork::new();
    let rx = join(&net, 9, quiet());
    let senders: Vec<_> = (1..=4).map(|n| join(&net, n, quiet())).collect();
    // All use message ID 0, and each one's first fragment arrives last
    net.set_filter({
        let mut seen = Vec::new();
        move |p| {
            if seen.contains(&p.from) {
                return Fate::Deliver;
            }
            seen.push(p.from);
            Fate::Delay
        }
    });
    for (i, s) in senders.iter().enumerate() {
        s.send(addr(9), &vec![i as u8; 700]).await.unwrap();
    }
    pump(&rx, 0).await;
    net.release_delayed();
    pump(&rx, 0).await;
    let expected: Vec<_> = (0..4).map(|i| vec![i as u8; 700]).collect();
    assert_eq!(inbox(&rx), expected);
}

#[tokio::test]
async fn abandoned_messages_do_not_block_new_ones() {
    let net = MockNetwork::new();
    let (a, b) = (join(&net, 1, quiet()), join(&net, 2, quiet()));
    for _ in 0..10 {
        // Lose the last of two fragments
        let mut n = 0;
        net.set_filter(move |_| {
            n += 1;
            if n == 2 { Fate::Drop } else { Fate::Deliver }
        });
        a.send(addr(2), &pattern(300)).await.unwrap();
    }
    net.clear_filter();
    a.send(addr(2), &pattern(301)).await.unwrap();
    pump(&b, 0).await;
    assert_eq!(inbox(&b), [pattern(301)]);
}

#[tokio::test]
async fn reassembly_times_out_in_milliseconds() {
    for (elapsed, arrives) in [(4999, true), (5000, false)] {
        let net = MockNetwork::new();
        let (a, b) = (join(&net, 1, quiet()), join(&net, 2, quiet()));
        let mut n = 0;
        net.set_filter(move |_| {
            n += 1;
            if n == 1 { Fate::Delay } else { Fate::Deliver }
        });
        a.send(addr(2), &pattern(300)).await.unwrap();
        pump(&b, 1000).await;
        net.release_delayed();
        pump(&b, 1000 + elapsed).await;
        assert_eq!(inbox(&b).len(), arrives as usize, "after {elapsed} ms");
    }
}

/// Send a message that loses its second fragment, reboot, and send another one.
async fn reboot_mid_message(
    second_boot: MeshNodeConfig,
    lose_first_fragment: bool,
) -> Vec<Vec<u8>> {
    let net = MockNetwork::new();
    let b = join(&net, 2, quiet());
    let a = join(&net, 1, quiet());
    let mut n = 0;
    net.set_filter(move |_| {
        n += 1;
        if n == 2 || (n == 3 && lose_first_fragment) {
            Fate::Drop
        } else {
            Fate::Deliver
        }
    });
    a.send(addr(2), &[b'O'; 300]).await.unwrap();
    drop(a);
    let a = join(&net, 1, second_boot);
    a.send(addr(2), &[b'N'; 300]).await.unwrap();
    pump(&b, 0).await;
    inbox(&b)
}

#[tokio::test]
async fn reboot_does_not_splice_messages() {
    // Same message ID: the conflicting first fragment gives the restart away
    assert_eq!(reboot_mid_message(quiet(), false).await, [[b'N'; 300]]);
    // First fragment lost too: only a fresh message ID prevents mixing old and new
    let config = quiet().initial_message_id(0x5EED);
    assert!(reboot_mid_message(config, true).await.is_empty());
}

#[tokio::test]
async fn message_ids_wrap_around() {
    let net = MockNetwork::new();
    let a = join(&net, 1, quiet().initial_message_id(u32::MAX));
    let b = join(&net, 2, quiet());
    assert_eq!(a.send(addr(2), &pattern(1000)).await, Ok(u32::MAX));
    assert_eq!(a.send(addr(2), &pattern(1001)).await, Ok(0));
    pump(&b, 0).await;
    assert_eq!(inbox(&b), [pattern(1000), pattern(1001)]);
}

#[tokio::test]
async fn full_receive_queue_keeps_the_latest_messages() {
    let net = MockNetwork::new();
    let (a, b) = (join(&net, 1, quiet()), join(&net, 2, quiet()));
    for i in 0..20 {
        a.send(addr(2), &[i]).await.unwrap();
    }
    pump(&b, 0).await;
    assert_eq!(b.dropped_messages(), 4);
    assert_eq!(inbox(&b), (4..20).map(|i| vec![i]).collect::<Vec<_>>());
}

#[tokio::test]
async fn lossy_reordering_network_never_corrupts() {
    let net = MockNetwork::new();
    let (a, b) = (join(&net, 1, quiet()), join(&net, 2, quiet()));
    let mut rng = 12345u32;
    net.set_filter(move |_| {
        rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
        match (rng >> 16) % 20 {
            0 => Fate::Drop,
            1..=3 => Fate::Delay,
            _ => Fate::Deliver,
        }
    });
    let mut received = 0;
    for i in 0..500usize {
        let len = 4 + (i * 97) % 1500;
        let mut data = pattern(len);
        data[..4].copy_from_slice(&(i as u32).to_le_bytes());
        a.send(addr(2), &data).await.unwrap();
        if i % 2 == 1 {
            net.release_delayed();
        }
        pump(&b, i as u64 * 10).await;
        for msg in inbox(&b) {
            let i = u32::from_le_bytes(msg[..4].try_into().unwrap()) as usize;
            assert_eq!(msg.len(), 4 + (i * 97) % 1500);
            assert_eq!(msg[4..], pattern(msg.len())[4..]);
            received += 1;
        }
    }
    assert!((250..500).contains(&received), "received {received}");
}

#[tokio::test]
async fn urgent_messages_come_first_and_are_not_displaced() {
    let net = MockNetwork::new();
    let (a, b) = (join(&net, 1, quiet()), join(&net, 2, quiet()));
    a.send(addr(2), b"before").await.unwrap();
    let id = a
        .send_with_priority(addr(2), &pattern(1000), Priority::High)
        .await
        .unwrap();
    a.broadcast_with_priority(b"stop", Priority::High)
        .await
        .unwrap();
    for i in 0..40 {
        a.send(addr(2), &[i]).await.unwrap();
    }
    pump(&b, 0).await;
    assert_eq!(b.dropped_messages(), 25);
    let first = b.try_receive().unwrap();
    assert_eq!((first.id, first.priority), (id, Priority::High));
    assert_eq!(first.payload, pattern(1000));
    assert_eq!(b.try_receive().unwrap().payload, b"stop");
    let normal = b.try_receive().unwrap();
    assert_eq!(
        (normal.payload, normal.priority),
        (vec![24], Priority::Normal)
    );
}

#[tokio::test]
async fn urgent_messages_of_every_size_arrive_intact() {
    let net = MockNetwork::new();
    let (a, b) = (join(&net, 1, quiet()), join(&net, 2, quiet()));
    for len in [0, 1, 220, 221, 440, 441, a.max_message_size()] {
        a.send_with_priority(addr(2), &pattern(len), Priority::High)
            .await
            .unwrap();
        pump(&b, 0).await;
        assert_eq!(inbox(&b), [pattern(len)], "length {len}");
    }
}

#[tokio::test]
async fn outdated_messages_are_not_received() {
    let net = MockNetwork::new();
    let a = join(&net, 1, quiet());
    let b = join(&net, 2, quiet().max_message_age_ms(200));
    a.send(addr(2), b"old").await.unwrap();
    pump(&b, 0).await;
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    a.send(addr(2), b"new").await.unwrap();
    pump(&b, 0).await;
    assert_eq!(inbox(&b), [b"new"]);
    assert_eq!(b.dropped_messages(), 1);
}
