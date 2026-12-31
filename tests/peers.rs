//! Discovery, liveness, RTT and peer limits, with a simulated clock.
mod common;

use common::*;
use r3l1nk_client::prelude::*;
use r3l1nk_client::transport::mock::MockNetwork;

async fn state(node: &Node, n: u8) -> Option<PeerState> {
    node.registry().get(&addr(n)).await.map(|p| p.state)
}

async fn name(node: &Node, n: u8) -> Option<String> {
    let name = node.registry().get(&addr(n)).await?.name?;
    Some(String::from_utf8(name.to_vec()).unwrap())
}

#[tokio::test]
async fn one_announcement_introduces_both_sides() {
    let net = MockNetwork::new();
    let a = join(&net, 1, MeshNodeConfig::with_name("alice"));
    let b = join(&net, 2, MeshNodeConfig::with_name("bob"));
    a.announce().await.unwrap();
    for _ in 0..5 {
        pump(&b, 0).await;
        pump(&a, 0).await;
    }
    assert_eq!(name(&b, 1).await.as_deref(), Some("alice"));
    assert_eq!(name(&a, 2).await.as_deref(), Some("bob"));
    // Introductions end; they don't bounce back and forth
    assert!(a.transport().try_receive().is_none() && b.transport().try_receive().is_none());
    assert!(a.try_receive().is_none() && b.try_receive().is_none());
}

#[tokio::test]
async fn rebooted_node_learns_names_again() {
    let net = MockNetwork::new();
    let b = join(&net, 2, MeshNodeConfig::with_name("bob"));
    for _ in 0..2 {
        let a = join(&net, 1, MeshNodeConfig::with_name("alice"));
        a.announce().await.unwrap();
        b.send_heartbeat(0).await.unwrap();
        for _ in 0..5 {
            pump(&b, 0).await;
            pump(&a, 0).await;
        }
        assert_eq!(name(&a, 2).await.as_deref(), Some("bob"));
    }
}

#[tokio::test]
async fn without_auto_discovery_nodes_do_not_introduce_themselves() {
    let net = MockNetwork::new();
    let (a, b) = (join(&net, 1, quiet()), join(&net, 2, quiet()));
    a.announce().await.unwrap();
    pump(&b, 0).await;
    assert!(a.transport().try_receive().is_none());
}

#[tokio::test]
async fn long_names_are_cut_at_a_character_boundary() {
    let net = MockNetwork::new();
    // The 'ö' would occupy bytes 32 and 33
    let a = join(
        &net,
        1,
        MeshNodeConfig::with_name("a-robot-name-with-31-characters.öabc"),
    );
    let b = join(&net, 2, quiet());
    a.announce().await.unwrap();
    pump(&b, 0).await;
    let name = name(&b, 1).await.unwrap();
    assert!(name.len() <= 32 && name.starts_with("a-robot-name-with-31-characters"));
}

#[tokio::test]
async fn silent_peer_degrades_goes_offline_and_recovers() {
    let net = MockNetwork::new();
    let (a, b) = (join(&net, 1, quiet()), join(&net, 2, quiet()));
    b.send_heartbeat(0).await.unwrap();
    pump(&a, 0).await;
    for (now, expected) in [
        (1000, PeerState::Active),
        (2000, PeerState::Degraded),
        (3000, PeerState::Offline),
    ] {
        a.send_heartbeat(now).await.unwrap();
        assert_eq!(state(&a, 2).await, Some(expected), "at {now} ms");
    }
    assert!(a.active_peers().await.is_empty());
    assert_eq!(a.all_peers().await.len(), 1);

    b.send_heartbeat(3500).await.unwrap();
    pump(&a, 3500).await;
    assert_eq!(state(&a, 2).await, Some(PeerState::Active));
    assert_eq!(
        a.registry().get(&addr(2)).await.unwrap().last_heartbeat_seq,
        1
    );
}

#[tokio::test]
async fn data_counts_as_a_sign_of_life() {
    let net = MockNetwork::new();
    let (a, b) = (join(&net, 1, quiet()), join(&net, 2, quiet()));
    for now in (0..10_000).step_by(1000) {
        b.send(addr(1), b"x").await.unwrap();
        pump(&a, now).await;
        a.send_heartbeat(now + 999).await.unwrap();
        assert_eq!(state(&a, 2).await, Some(PeerState::Active));
    }
}

/// RTT measured by a node whose heartbeat is acknowledged after `delay` ms.
async fn rtt(delay: u64, respond: bool) -> Option<u16> {
    let net = MockNetwork::new();
    let a = join(&net, 1, quiet());
    let heartbeat = HeartbeatConfig {
        respond_to_heartbeats: respond,
        ..Default::default()
    };
    let b = join(&net, 2, quiet().heartbeat(heartbeat));
    b.send(addr(1), b"x").await.unwrap();
    pump(&a, 100).await;
    a.send_heartbeat(1000).await.unwrap();
    pump(&b, 1000).await;
    pump(&a, 1000 + delay).await;
    a.registry().get(&addr(2)).await.unwrap().rtt_ms
}

#[tokio::test]
async fn heartbeat_acks_measure_rtt() {
    assert_eq!(rtt(42, true).await, Some(42));
    assert_eq!(rtt(501, true).await, None, "later than ack_timeout_ms");
    assert_eq!(rtt(42, false).await, None, "acks disabled");
}

#[tokio::test]
async fn full_registry_still_delivers_and_later_makes_room() {
    let net = MockNetwork::new();
    let rx = join(&net, 100, MeshNodeConfig::default());
    for n in 1..=20 {
        join(&net, n, quiet()).send_heartbeat(0).await.unwrap();
    }
    pump(&rx, 0).await;
    assert_eq!(rx.all_peers().await.len(), 20);
    assert!(rx.transport().is_peer_registered(addr(1)));

    // Everyone is active: the 21st peer is heard but not tracked
    let late = join(&net, 21, quiet());
    late.send(addr(100), b"first").await.unwrap();
    pump(&rx, 10).await;
    assert_eq!(inbox(&rx), [b"first"]);
    assert_eq!(state(&rx, 21).await, None);

    // Once others are offline it replaces one, freeing its transport slot too
    rx.send_heartbeat(3000).await.unwrap();
    late.send(addr(100), b"second").await.unwrap();
    pump(&rx, 3000).await;
    assert_eq!(inbox(&rx), [b"second"]);
    assert_eq!(state(&rx, 21).await, Some(PeerState::Active));
    assert_eq!(rx.all_peers().await.len(), 20);
    let evicted = (1..=20).filter(|n| !rx.transport().is_peer_registered(addr(*n)));
    assert_eq!(evicted.count(), 1);
    rx.send(addr(21), b"reply").await.unwrap();
}

#[tokio::test]
async fn signal_strength_follows_the_latest_packet() {
    let net = MockNetwork::new();
    let a = join(&net, 1, quiet());
    let rssi = async || a.registry().get(&addr(2)).await.unwrap().rssi;
    let mut bytes = Vec::new();
    for (i, strength) in [Some(-40), Some(-80), None].into_iter().enumerate() {
        let envelope = Envelope::complete(addr(2), i as u32, MessageKind::Data, b"x");
        bytes = envelope.to_bytes().unwrap();
        let mut data = packet(addr(2), &bytes);
        data.rssi = strength;
        let msg = a.process_received(data, 0).await.unwrap().unwrap();
        assert_eq!(msg.rssi, strength);
        assert_eq!(rssi().await, strength.or(Some(-80)), "keeps the last known");
    }
    // Packets that are not from the peer say nothing about it
    let mut forged = packet(addr(3), &bytes);
    forged.rssi = Some(-1);
    a.process_received(forged, 0).await.unwrap();
    assert_eq!(rssi().await, Some(-80));
}
