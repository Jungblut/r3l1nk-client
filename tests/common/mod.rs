//! Helpers shared by the integration tests.
#![allow(dead_code)]

pub mod authority;

use r3l1nk_client::prelude::*;
use r3l1nk_client::security::verify_certificate;
use r3l1nk_client::transport::ReceivedData;
use r3l1nk_client::transport::mock::{MockNetwork, MockTransport};

#[allow(unused_macros)]
macro_rules! fixture {
    ($name:expr) => {
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/",
            $name,
            ".der"
        ))
        .as_slice()
    };
}

/// Options of an urgent message.
pub const URGENT: SendOptions = SendOptions {
    priority: Priority::High,
    channel: 0,
};

pub type Node = MeshNode<MockTransport>;

pub fn addr(n: u8) -> PeerAddress {
    PeerAddress::new(&[n; 6]).unwrap()
}

/// A config that sends nothing by itself.
pub fn quiet() -> MeshNodeConfig {
    MeshNodeConfig::default().no_auto_discovery()
}

pub fn join(network: &MockNetwork, n: u8, config: MeshNodeConfig) -> Node {
    MeshNode::new_insecure(network.join(addr(n)), config)
}

/// Process everything that has arrived at `node`, as if it were `now` ms.
/// Used instead of `run` where a test needs control over time.
pub async fn pump(node: &Node, now: u64) {
    while let Some(data) = node.transport().try_receive() {
        node.process_received(data, now).await.unwrap();
    }
}

/// Payloads of all messages waiting at `node`.
pub fn inbox(node: &Node) -> Vec<Vec<u8>> {
    std::iter::from_fn(|| node.try_receive())
        .map(|m| m.payload)
        .collect()
}

/// A payload where every position is recognisable.
pub fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i * 31 + i / 256) as u8).collect()
}

pub fn packet(from: PeerAddress, bytes: &[u8]) -> ReceivedData {
    ReceivedData {
        source: from,
        payload: bytes.to_vec(),
        rssi: None,
    }
}

/// 2030-01-01, within the validity of all test certificates.
pub const NOW: u64 = 1_893_456_000;
pub const YEAR: u64 = 31_557_600;

pub fn random(buf: &mut [u8]) {
    getrandom::fill(buf).unwrap();
}

pub fn identity(n: u8) -> NodeIdentity {
    let (certificate, key) = match n {
        1 => (fixture!("robot1.crt"), fixture!("robot1.key")),
        2 => (fixture!("robot2.crt"), fixture!("robot2.key")),
        _ => (fixture!("robot3.crt"), fixture!("robot3.key")),
    };
    NodeIdentity::from_der(certificate, key).unwrap()
}

pub fn ca() -> TrustAnchor {
    TrustAnchor::from_der(fixture!("ca.crt")).unwrap()
}

pub fn security(n: u8) -> SecurityConfig {
    SecurityConfig::new(identity(n), ca(), random, || Some(NOW))
}

pub fn secure_with(
    net: &MockNetwork,
    n: u8,
    config: MeshNodeConfig,
    security: SecurityConfig,
) -> Node {
    MeshNode::new(net.join(addr(n)), config, security).unwrap()
}

pub fn secure(net: &MockNetwork, n: u8) -> Node {
    secure_with(net, n, quiet(), security(n))
}

/// Let time pass from `from` to `to` ms for all nodes, with heartbeats every second.
pub async fn advance(nodes: &[&Node], from: u64, to: u64) {
    for now in (from..to).step_by(50) {
        for node in nodes {
            if now % 1000 == 0 {
                node.send_heartbeat(now).await.unwrap();
            }
            node.poll_security(now).await;
        }
        // Packets take a few rounds to go back and forth
        for _ in 0..12 {
            for node in nodes {
                pump(node, now).await;
            }
        }
    }
}

/// All events waiting at `node`.
pub fn events(node: &Node) -> Vec<PeerEvent> {
    std::iter::from_fn(|| node.try_next_event()).collect()
}

/// Serial number of a robot's certificate, as an operator would revoke it.
pub fn serial(n: u8) -> Vec<u8> {
    let certificate = match n {
        1 => fixture!("robot1.crt"),
        2 => fixture!("robot2.crt"),
        _ => fixture!("robot3.crt"),
    };
    verify_certificate(certificate, &[ca()], &[], addr(n), NOW)
        .unwrap()
        .serial
}
