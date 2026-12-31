//! Fleets of authenticated robots, with simulated time.
mod common;

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use common::authority::Authority;
use common::*;
use r3l1nk_client::error::{CertificateError, Error, SecurityError};
use r3l1nk_client::prelude::*;
use r3l1nk_client::transport::mock::{Fate, MockNetwork};
use serde::{Deserialize, Serialize};

struct Fleet {
    net: MockNetwork,
    authority: Authority,
    nodes: Vec<Node>,
    now: u64,
}

impl Fleet {
    /// Robots with the addresses 1 to `size`, whose certificates have the same serial numbers.
    fn new(size: u8, config: MeshNodeConfig) -> Self {
        let net = MockNetwork::new();
        let authority = Authority::new("Fleet");
        let start = |n| {
            let security = authority.security(addr(n), n as u32);
            secure_with(&net, n, config.clone(), security)
        };
        let nodes = (1..=size).map(start).collect();
        Self {
            net,
            authority,
            nodes,
            now: 0,
        }
    }

    fn node(&self, n: u8) -> &Node {
        let node = self.nodes.iter().find(|x| x.local_address() == addr(n));
        node.unwrap()
    }

    /// Replace a robot by a new one with the same address, as after a reboot.
    fn replace(&mut self, n: u8, config: MeshNodeConfig, security: SecurityConfig) {
        self.nodes.retain(|x| x.local_address() != addr(n));
        self.nodes.push(secure_with(&self.net, n, config, security));
    }

    async fn run(&mut self, ms: u64) {
        let nodes: Vec<_> = self.nodes.iter().collect();
        advance(&nodes, self.now, self.now + ms).await;
        self.now += ms;
    }

    /// Pairs of robots that can't talk to each other.
    async fn disconnected(&self) -> Vec<(u8, u8)> {
        let mut pairs = Vec::new();
        for a in &self.nodes {
            for b in &self.nodes {
                let (from, to) = (a.local_address(), b.local_address());
                if from != to && !a.is_authenticated(&to).await {
                    pairs.push((from.as_bytes()[0], to.as_bytes()[0]));
                }
            }
        }
        pairs
    }

    /// Run until everyone can talk to everyone. Returns how long it took.
    async fn connect(&mut self, limit: u64) -> u64 {
        let start = self.now;
        while !self.disconnected().await.is_empty() {
            assert!(
                self.now - start < limit,
                "not connected after {limit} ms: {:?}",
                self.disconnected().await
            );
            self.run(500).await;
        }
        self.now - start
    }

    /// Check that a broadcast by each robot reaches all others exactly once.
    async fn check_broadcasts(&mut self) {
        for node in &self.nodes {
            inbox(node);
        }
        for node in &self.nodes {
            node.broadcast(node.local_address().as_bytes())
                .await
                .unwrap();
            for other in &self.nodes {
                pump(other, self.now).await;
            }
        }
        for node in &self.nodes {
            let mut received = inbox(node);
            received.push(node.local_address().as_bytes().to_vec());
            received.sort();
            let mut expected: Vec<_> = self.nodes.iter().map(|n| n.local_address()).collect();
            expected.sort_by_key(|a| a.as_bytes().to_vec());
            let expected: Vec<_> = expected.iter().map(|a| a.as_bytes().to_vec()).collect();
            assert_eq!(received, expected, "at {:?}", node.local_address());
        }
    }
}

fn lossy(net: &MockNetwork, percent: u32) {
    let mut rng = 77u32;
    net.set_filter(move |_| {
        rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
        if (rng >> 16) % 100 < percent {
            Fate::Drop
        } else {
            Fate::Deliver
        }
    });
}

#[tokio::test]
async fn a_dozen_robots_connect_and_everyone_hears_everyone() {
    let mut fleet = Fleet::new(12, MeshNodeConfig::with_name("robot"));
    fleet.connect(20_000).await;
    fleet.run(2000).await;
    for node in &fleet.nodes {
        let peers = node.active_peers().await;
        assert_eq!(peers.len(), 11);
        assert!(peers.iter().all(|p| p.name.as_deref() == Some(b"robot")));
        // One of each for every peer, and nothing else
        let events: Vec<_> = events(node);
        let count = |f: fn(&PeerEvent) -> bool| events.iter().filter(|e| f(e)).count();
        assert_eq!(count(|e| matches!(e, PeerEvent::Authenticated(_))), 11);
        assert_eq!(count(|e| matches!(e, PeerEvent::Discovered(_))), 11);
        assert_eq!(events.len(), 22, "{events:?}");
    }
    fleet.check_broadcasts().await;
}

#[tokio::test]
async fn fleet_connects_despite_packet_loss() {
    let mut fleet = Fleet::new(6, quiet());
    lossy(&fleet.net, 20);
    fleet.connect(60_000).await;
    fleet.net.clear_filter();
    fleet.check_broadcasts().await;
}

#[tokio::test]
async fn fleet_survives_a_split_and_heals() {
    let mut fleet = Fleet::new(6, quiet());
    fleet.connect(20_000).await;
    fleet.run(1500).await;
    for node in &fleet.nodes {
        events(node);
    }
    let side = |address: PeerAddress| address.as_bytes()[0] <= 3;
    fleet.net.set_filter(move |p| {
        if side(p.from) == side(p.to) {
            Fate::Deliver
        } else {
            Fate::Drop
        }
    });
    fleet.run(6000).await;
    for node in &fleet.nodes {
        let others: BTreeSet<_> = events(node)
            .into_iter()
            .map(|e| match e {
                PeerEvent::Offline(peer) => peer.as_bytes()[0],
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        let expected = if side(node.local_address()) {
            4..=6
        } else {
            1..=3
        };
        assert_eq!(others, expected.collect());
        assert_eq!(node.active_peers().await.len(), 2);
    }

    fleet.net.clear_filter();
    fleet.run(2000).await;
    for node in &fleet.nodes {
        let events = events(node);
        assert_eq!(events.len(), 3);
        assert!(events.iter().all(|e| matches!(e, PeerEvent::Online(_))));
    }
    fleet.check_broadcasts().await;
}

#[tokio::test]
async fn split_longer_than_the_keys_live_heals_too() {
    let mut fleet = Fleet::new(3, quiet());
    // Certificates stay, but keys are renewed every 4 s and expire after 8
    for n in 1..=3 {
        let mut security = fleet.authority.security(addr(n), n as u32);
        security.rekey_interval_ms = 4000;
        fleet.replace(n, quiet(), security);
    }
    fleet.connect(20_000).await;
    fleet.net.set_filter(|p| {
        if [p.from, p.to].contains(&addr(3)) {
            Fate::Drop
        } else {
            Fate::Deliver
        }
    });
    events(fleet.node(1));
    fleet.run(10_000).await;
    let seen = events(fleet.node(1));
    assert_eq!(
        seen,
        [
            PeerEvent::Offline(addr(3)),
            PeerEvent::SessionEnded(addr(3))
        ]
    );
    assert_eq!(fleet.disconnected().await, [(1, 3), (2, 3), (3, 1), (3, 2)]);

    fleet.net.clear_filter();
    fleet.connect(20_000).await;
    fleet.check_broadcasts().await;
}

#[tokio::test]
async fn robots_can_be_rebooted_one_after_another() {
    let mut fleet = Fleet::new(5, quiet());
    fleet.connect(20_000).await;
    for n in 1..=5 {
        fleet.run(1500).await;
        let security = fleet.authority.security(addr(n), n as u32);
        fleet.replace(n, quiet(), security);
        fleet.connect(20_000).await;
        fleet.check_broadcasts().await;
    }
}

#[tokio::test]
async fn whole_fleet_can_reboot_at_once() {
    let mut fleet = Fleet::new(5, quiet());
    fleet.connect(20_000).await;
    for n in 1..=5 {
        let security = fleet.authority.security(addr(n), n as u32);
        fleet.replace(n, quiet(), security);
    }
    fleet.connect(20_000).await;
    fleet.check_broadcasts().await;
}

#[tokio::test]
async fn revoked_robot_is_excluded_until_it_gets_a_new_certificate() {
    let mut fleet = Fleet::new(4, quiet());
    fleet.connect(20_000).await;
    let revoked = vec![vec![4]];
    for n in 1..=3 {
        fleet.node(n).set_revoked_serials(revoked.clone()).await;
    }
    fleet.run(15_000).await;
    for n in 1..=3 {
        assert!(!fleet.node(n).is_authenticated(&addr(4)).await);
        let failed = PeerEvent::AuthenticationFailed {
            peer: addr(4),
            reason: SecurityError::Certificate(CertificateError::Revoked),
        };
        let events = events(fleet.node(n));
        assert!(events.contains(&PeerEvent::SessionEnded(addr(4))));
        assert!(events.contains(&failed), "{events:?}");
    }
    assert!(fleet.node(1).is_authenticated(&addr(2)).await);
    assert!(fleet.node(2).is_authenticated(&addr(3)).await);

    let renewed = fleet.authority.security(addr(4), 1004);
    fleet.replace(4, quiet(), renewed);
    // The others may wait before they try again
    fleet.connect(30_000).await;
    fleet.check_broadcasts().await;
}

#[tokio::test]
async fn revocation_during_a_handshake_prevents_the_session() {
    // 1 has verified 2, and waits for the final confirmation
    let mut fleet = Fleet::new(2, quiet());
    let confirmations = Arc::new(Mutex::new(0));
    let counter = confirmations.clone();
    fleet.net.set_filter(move |p| {
        use r3l1nk_client::message::EnvelopeContent::Sealed;
        let content = Envelope::from_bytes(&p.data).unwrap().content;
        if p.from == addr(2) && matches!(content, Sealed { .. }) {
            *counter.lock().unwrap() += 1;
            return Fate::Drop;
        }
        Fate::Deliver
    });
    fleet.run(1000).await;
    assert!(*confirmations.lock().unwrap() > 0);
    assert_eq!(fleet.disconnected().await, [(1, 2)]);
    fleet.node(1).set_revoked_serials(vec![vec![2]]).await;
    fleet.net.clear_filter();
    fleet.run(15_000).await;
    assert!(!fleet.node(1).is_authenticated(&addr(2)).await);
}

#[tokio::test]
async fn fleet_can_move_to_a_new_authority_step_by_step() {
    let mut fleet = Fleet::new(4, quiet());
    fleet.connect(20_000).await;
    let old = Authority::new("unused");
    let old = std::mem::replace(&mut fleet.authority, old);
    let new = Authority::new("New Fleet");
    // First everyone learns to trust the new one, then everyone gets a new certificate, and
    // finally the old one is no longer trusted
    for step in 0..3 {
        for n in 1..=4 {
            let issuer = if step == 0 { &old } else { &new };
            let mut security = issuer.security(addr(n), n as u32);
            security.rekey_interval_ms = 10_000;
            security.trust_anchors = match step {
                0 | 1 => vec![old.anchor(), new.anchor()],
                _ => vec![new.anchor()],
            };
            fleet.replace(n, quiet(), security);
            fleet.run(1500).await;
            fleet.connect(30_000).await;
        }
        fleet.check_broadcasts().await;
    }

    // A robot that missed the change can neither join nor read anything
    fleet.replace(1, quiet(), old.security(addr(1), 1));
    fleet.run(5000).await;
    for n in 2..=4 {
        // Nobody can end the session of the real robot by using its address
        assert!(fleet.node(n).is_authenticated(&addr(1)).await);
        assert!(!fleet.node(1).is_authenticated(&addr(n)).await);
        fleet.node(n).broadcast(b"secret").await.unwrap();
    }
    pump(fleet.node(1), fleet.now).await;
    assert!(inbox(fleet.node(1)).is_empty());
    // But it ends when its keys expire
    fleet.run(20_000).await;
    for n in 2..=4 {
        assert!(!fleet.node(n).is_authenticated(&addr(1)).await);
    }
}

fn limited(max_peers: usize) -> MeshNodeConfig {
    MeshNodeConfig {
        max_peers,
        ..quiet()
    }
}

#[tokio::test]
async fn full_robot_keeps_its_peers_and_replaces_them_when_they_leave() {
    let mut fleet = Fleet::new(8, quiet());
    // 1 always starts the handshakes, 8 never does
    for n in [1, 8] {
        let security = fleet.authority.security(addr(n), n as u32);
        fleet.replace(n, limited(3), security);
    }
    fleet.run(10_000).await;
    for n in [1, 8] {
        let node = fleet.node(n);
        let peers = async || {
            let mut peers = BTreeSet::new();
            for other in 1..=8 {
                if node.is_authenticated(&addr(other)).await {
                    peers.insert(other);
                }
            }
            peers
        };
        let first = peers().await;
        assert_eq!(first.len(), 3, "robot {n}");
        assert_eq!(node.all_peers().await.len(), 3);

        // They all go silent, so the others get their places
        let silent = first.clone();
        fleet.net.set_filter(move |p| {
            let both = [p.from, p.to].map(|a| a.as_bytes()[0]);
            if both.contains(&n) && both.iter().any(|x| silent.contains(x)) {
                Fate::Drop
            } else {
                Fate::Deliver
            }
        });
        events(node);
        let all: Vec<_> = fleet.nodes.iter().collect();
        advance(&all, fleet.now, fleet.now + 15_000).await;
        let second = peers().await;
        assert_eq!(second.len(), 3, "robot {n}");
        assert!(
            first.is_disjoint(&second),
            "robot {n}: {first:?} {second:?}"
        );
        let ended = events(node)
            .iter()
            .filter(|e| matches!(e, PeerEvent::SessionEnded(_)))
            .count();
        assert_eq!(ended, 3, "robot {n}");
        let registered = (1..=8).filter(|p| {
            use r3l1nk_client::transport::Transport;
            node.transport().is_peer_registered(addr(*p))
        });
        assert!(registered.count() <= 4, "robot {n} must free its slots");
        fleet.net.clear_filter();
        fleet.now += 15_000;
    }
}

#[tokio::test]
async fn broadcast_reaches_the_others_if_one_has_left() {
    let mut fleet = Fleet::new(4, quiet());
    fleet.connect(20_000).await;
    fleet.net.leave(addr(2));
    let node = fleet.node(1);
    node.broadcast(b"still there?").await.unwrap();
    assert!(node.send(addr(2), b"x").await.is_err());
    for n in 3..=4 {
        pump(fleet.node(n), fleet.now).await;
        assert_eq!(inbox(fleet.node(n)), [b"still there?"]);
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Position {
    robot: u8,
    x: f32,
}

impl Message for Position {
    const CHANNEL: Channel = 3;
}

#[tokio::test]
async fn keys_are_renewed_in_a_busy_fleet_without_losing_messages() {
    let mut fleet = Fleet::new(5, quiet());
    for n in 1..=5 {
        let mut security = fleet.authority.security(addr(n), n as u32);
        security.rekey_interval_ms = 3000;
        fleet.replace(n, quiet(), security);
    }
    fleet.connect(20_000).await;
    for round in 0..150 {
        for n in 1..=5 {
            let x = round as f32;
            let position = Position { robot: n, x };
            fleet.node(n).broadcast_typed(&position).await.unwrap();
        }
        fleet.run(100).await;
        for node in &fleet.nodes {
            let mut from = BTreeSet::new();
            while let Some(message) = node.try_receive() {
                let position: Position = message.decode().unwrap();
                assert_eq!(message.source, addr(position.robot));
                assert_eq!(position.x, round as f32);
                assert!(from.insert(position.robot), "duplicate");
            }
            assert_eq!(from.len(), 4, "round {round}");
        }
    }
}

#[tokio::test]
async fn foreign_fleet_in_range_does_not_interfere() {
    let mut fleet = Fleet::new(3, quiet());
    let foreign = Authority::new("Fleet"); // Even with the same name
    for n in 4..=6 {
        let security = foreign.security(addr(n), n as u32);
        fleet
            .nodes
            .push(secure_with(&fleet.net, n, quiet(), security));
    }
    fleet.run(20_000).await;
    for a in 1..=6 {
        for b in (1..=6).filter(|b| *b != a) {
            let together = (a <= 3) == (b <= 3);
            let authenticated = fleet.node(a).is_authenticated(&addr(b)).await;
            assert_eq!(authenticated, together, "{a} and {b}");
        }
    }
    let result = fleet.node(1).send(addr(5), b"hello neighbour").await;
    let expected = Error::Security(SecurityError::NotAuthenticated);
    assert_eq!(result, Err(expected));
}

#[tokio::test]
async fn packets_overtaken_by_new_keys_are_still_readable_for_a_while() {
    use r3l1nk_client::message::EnvelopeContent::Sealed;
    // Keys are renewed at about 12 s, and the old ones forgotten 10 s later
    for (arrival, readable) in [(13_000, true), (23_000, false)] {
        let mut fleet = Fleet::new(2, quiet());
        for n in 1..=2 {
            let mut security = fleet.authority.security(addr(n), n as u32);
            security.rekey_interval_ms = 12_000;
            fleet.replace(n, quiet(), security);
        }
        fleet.run(11_000).await;
        let keys = Arc::new(Mutex::new(BTreeSet::new()));
        let seen = keys.clone();
        fleet.net.set_filter(|_| Fate::Delay);
        fleet.node(1).send(addr(2), b"slow").await.unwrap();
        fleet.net.set_filter(move |p| {
            if let Sealed { session, .. } = Envelope::from_bytes(&p.data).unwrap().content {
                seen.lock().unwrap().insert(session);
            }
            Fate::Deliver
        });
        fleet.run(arrival - fleet.now).await;
        assert_eq!(keys.lock().unwrap().len(), 2, "keys renewed once");
        fleet.net.release_delayed();
        pump(fleet.node(2), fleet.now).await;
        assert_eq!(!inbox(fleet.node(2)).is_empty(), readable, "{arrival}");
    }
}

#[tokio::test]
async fn handshake_completes_after_all_confirmations_were_lost() {
    use r3l1nk_client::message::EnvelopeContent::{Handshake, HandshakeAck, Sealed};
    let fleet = Fleet::new(2, quiet());
    let (a, b) = (fleet.node(1), fleet.node(2));
    let mut fragments = 0;
    fleet.net.set_filter(move |p| {
        let content = Envelope::from_bytes(&p.data).unwrap().content;
        let confirms = match content {
            Handshake {
                message: 3, total, ..
            } => {
                fragments = total as u32;
                false
            }
            HandshakeAck {
                message: 3,
                received,
                ..
            } => received.count_ones() >= fragments,
            Sealed { .. } => p.from == addr(2),
            _ => false,
        };
        if confirms { Fate::Drop } else { Fate::Deliver }
    });
    // Nobody sends anything later that would confirm the keys as well
    a.send_heartbeat(0).await.unwrap();
    b.send_heartbeat(0).await.unwrap();
    for now in (0..3000).step_by(50) {
        if now == 1000 {
            assert!(b.is_authenticated(&addr(1)).await);
            assert!(!a.is_authenticated(&addr(2)).await);
            fleet.net.clear_filter();
        }
        for node in [a, b, a, b, a, b, a, b] {
            node.poll_security(now).await;
            pump(node, now).await;
        }
    }
    assert!(a.is_authenticated(&addr(2)).await);
}
