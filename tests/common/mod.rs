//! Helpers shared by the integration tests.
#![allow(dead_code)]

use r3l1nk_client::prelude::*;
use r3l1nk_client::transport::ReceivedData;
use r3l1nk_client::transport::mock::{MockNetwork, MockTransport};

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
        payload: heapless::Vec::from_slice(bytes).unwrap(),
        rssi: None,
    }
}
