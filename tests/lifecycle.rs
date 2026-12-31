//! `run` and `stop` in real time, the way an application uses a node.
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use common::*;
use r3l1nk_client::error::TransportError;
use r3l1nk_client::prelude::*;
use r3l1nk_client::transport::ReceivedData;
use r3l1nk_client::transport::mock::MockNetwork;
use tokio::time::{sleep, timeout};

const LIMIT: Duration = Duration::from_secs(5);

fn spawn<T: Transport + 'static>(node: &Arc<MeshNode<T>>) -> tokio::task::JoinHandle<()>
where
    MeshNode<T>: Send + Sync,
{
    let node = node.clone();
    // A thread per node, so that nodes really run in parallel
    tokio::task::spawn_blocking(move || {
        tokio::runtime::Handle::current().block_on(node.run());
    })
}

async fn eventually(what: &str, mut check: impl AsyncFnMut() -> bool) {
    let poll = async {
        while !check().await {
            sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(LIMIT, poll)
        .await
        .unwrap_or_else(|_| panic!("timed out: {what}"));
}

#[tokio::test(flavor = "multi_thread")]
async fn nodes_discover_talk_and_notice_departure() {
    let net = MockNetwork::new();
    let config = |name| MeshNodeConfig::with_name(name).heartbeat(HeartbeatConfig::fast());
    let a = Arc::new(join(&net, 1, config("alice")));
    let b = Arc::new(join(&net, 2, config("bob")));
    let (run_a, run_b) = (spawn(&a), spawn(&b));

    eventually("discovery", async || {
        let knows = async |node: &Node, n, name: &[u8]| {
            let peer = node.registry().get(&addr(n)).await;
            peer.is_some_and(|p| {
                p.is_alive() && p.name.as_deref() == Some(name) && p.rtt_ms.is_some()
            })
        };
        knows(&a, 2, b"bob").await && knows(&b, 1, b"alice").await
    })
    .await;

    a.send(addr(2), &pattern(3000)).await.unwrap();
    let msg = timeout(LIMIT, b.receive()).await.unwrap().unwrap();
    assert_eq!(msg.payload, pattern(3000));
    b.broadcast(b"pong").await.unwrap();
    let msg = timeout(LIMIT, a.receive()).await.unwrap().unwrap();
    assert_eq!(msg.payload, b"pong");

    b.stop();
    timeout(LIMIT, run_b).await.unwrap().unwrap();
    eventually("offline", async || {
        a.registry().get(&addr(2)).await.unwrap().state == PeerState::Offline
    })
    .await;
    a.stop();
    timeout(LIMIT, run_a).await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn node_can_be_stopped_and_restarted() {
    let net = MockNetwork::new();
    let (a, b) = (join(&net, 1, quiet()), Arc::new(join(&net, 2, quiet())));
    b.stop(); // Not running yet: no effect on later runs
    for round in 0..3u8 {
        assert!(!b.is_running());
        let run = spawn(&b);
        eventually("start", async || b.is_running()).await;
        a.send(addr(2), &[round]).await.unwrap();
        let msg = timeout(LIMIT, b.receive()).await.unwrap().unwrap();
        assert_eq!(msg.payload, [round]);

        // A second `run` returns instead of competing for packets
        timeout(LIMIT, b.run()).await.unwrap();
        assert!(b.is_running());

        b.stop();
        timeout(LIMIT, run).await.unwrap().unwrap();
        b.stop();
    }
}

#[tokio::test]
async fn dropping_the_run_future_stops_the_node() {
    let node = join(&MockNetwork::new(), 1, quiet());
    assert!(
        timeout(Duration::from_millis(20), node.run())
            .await
            .is_err()
    );
    assert!(!node.is_running());
}

/// A transport whose `receive` always fails at once.
struct BrokenTransport(AtomicU32);

impl Transport for BrokenTransport {
    type Error = TransportError;
    fn capabilities(&self) -> TransportCapabilities {
        TransportCapabilities::default()
    }
    fn local_address(&self) -> PeerAddress {
        addr(1)
    }
    async fn send(&self, _: PeerAddress, _: &[u8]) -> Result<()> {
        Err(TransportError::SendFailed.into())
    }
    async fn broadcast(&self, _: &[u8]) -> Result<()> {
        Err(TransportError::SendFailed.into())
    }
    async fn receive(&self) -> Result<ReceivedData> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Err(TransportError::ReceiveFailed.into())
    }
    fn try_receive(&self) -> Option<ReceivedData> {
        None
    }
    async fn register_peer(&self, _: PeerAddress) -> Result<()> {
        Ok(())
    }
    async fn unregister_peer(&self, _: PeerAddress) -> Result<()> {
        Ok(())
    }
    fn is_peer_registered(&self, _: PeerAddress) -> bool {
        true
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn broken_transport_does_not_spin_or_prevent_stop() {
    let node = Arc::new(MeshNode::new_insecure(
        BrokenTransport(AtomicU32::new(0)),
        quiet(),
    ));
    let run = spawn(&node);
    eventually("retry", async || {
        node.transport().0.load(Ordering::SeqCst) >= 2
    })
    .await;
    sleep(Duration::from_millis(200)).await;
    node.stop();
    timeout(LIMIT, run)
        .await
        .expect("stop must get through")
        .unwrap();
    let attempts = node.transport().0.load(Ordering::SeqCst);
    assert!(attempts < 200, "{attempts} attempts");
}
