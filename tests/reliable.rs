//! Messages that are sent until the receiver confirms them.
mod common;

use std::time::Duration;

use common::*;
use r3l1nk_client::error::{Error, SecurityError};
use r3l1nk_client::prelude::*;
use r3l1nk_client::transport::mock::{Fate, MockNetwork};
use tokio::time::{sleep, timeout};

/// Retries quickly, to keep the tests fast.
fn persistent() -> MeshNodeConfig {
    quiet().reliable(ReliableConfig {
        ack_timeout_ms: 5,
        max_attempts: 20,
    })
}

/// Run both nodes until `test` is done.
async fn with_running<R>(a: &Node, b: &Node, test: impl Future<Output = R>) -> R {
    tokio::select! {
        result = timeout(Duration::from_secs(30), test) => result.expect("timed out"),
        _ = a.run() => unreachable!(),
        _ = b.run() => unreachable!(),
    }
}

/// Lose some percent of all packets.
fn lossy(net: &MockNetwork, percent: u32) {
    let mut rng = 4242u32;
    net.set_filter(move |_| {
        rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
        if (rng >> 16) % 100 < percent {
            Fate::Drop
        } else {
            Fate::Deliver
        }
    });
}

/// Send many messages from `a` to `b`, and check that each arrives once and in order.
async fn check_delivery(a: &Node, b: &Node, count: usize) {
    let message = |i: usize| {
        let mut data = pattern(4 + (i * 397) % (a.max_message_size() - 4));
        data[..4].copy_from_slice(&(i as u32).to_le_bytes());
        data
    };
    let send = async {
        for i in 0..count {
            a.send_reliable(b.local_address(), &message(i))
                .await
                .unwrap_or_else(|e| panic!("message {i}: {e}"));
        }
    };
    let receive = async {
        for i in 0..count {
            assert_eq!(b.receive().await.unwrap().payload, message(i));
        }
    };
    tokio::join!(send, receive);
    sleep(Duration::from_millis(50)).await;
    assert!(b.try_receive().is_none(), "duplicate");
    assert_eq!(b.dropped_messages(), 0);
}

#[tokio::test]
async fn every_message_arrives_once_despite_heavy_loss() {
    let net = MockNetwork::new();
    let (a, b) = (join(&net, 1, persistent()), join(&net, 2, persistent()));
    lossy(&net, 30);
    with_running(&a, &b, check_delivery(&a, &b, 100)).await;
}

#[tokio::test]
async fn works_with_security_and_while_keys_are_renewed() {
    let net = MockNetwork::new();
    let node = |n| {
        let mut security = security(n);
        security.rekey_interval_ms = 1500;
        let config = persistent().heartbeat(HeartbeatConfig::fast());
        secure_with(&net, n, config, security)
    };
    let (a, b) = (node(1), node(2));
    with_running(&a, &b, async {
        let too_early = a.send_reliable(addr(2), b"x").await;
        assert_eq!(
            too_early,
            Err(Error::Security(SecurityError::NotAuthenticated))
        );
        while a.next_event().await != PeerEvent::Authenticated(addr(2)) {}
        lossy(&net, 10);
        for _ in 0..4 {
            check_delivery(&a, &b, 40).await;
            sleep(Duration::from_millis(500)).await;
        }
    })
    .await;
}

#[tokio::test]
async fn lost_confirmations_do_not_cause_duplicates() {
    let net = MockNetwork::new();
    let (a, b) = (join(&net, 1, persistent()), join(&net, 2, persistent()));
    let mut lost = 0;
    net.set_filter(move |p| {
        if p.from == addr(2) && lost < 4 {
            lost += 1;
            return Fate::Drop;
        }
        Fate::Deliver
    });
    with_running(&a, &b, check_delivery(&a, &b, 1)).await;
}

#[tokio::test]
async fn missing_peers_cause_a_timeout() {
    let net = MockNetwork::new();
    let config = quiet().reliable(ReliableConfig {
        ack_timeout_ms: 5,
        max_attempts: 3,
    });
    let (a, b) = (join(&net, 1, config), join(&net, 2, quiet()));
    with_running(&a, &b, async {
        assert_eq!(a.send_reliable(addr(9), b"x").await, Err(Error::Timeout));
        net.set_filter(|p| {
            if p.to == addr(2) {
                Fate::Drop
            } else {
                Fate::Deliver
            }
        });
        assert_eq!(a.send_reliable(addr(2), b"x").await, Err(Error::Timeout));
        let too_large = a.send_reliable(addr(2), &[0; 5000]).await;
        assert!(matches!(too_large, Err(Error::Fragmentation(_))));
    })
    .await;
}

#[tokio::test]
async fn confirmed_messages_are_never_displaced() {
    let net = MockNetwork::new();
    let config = persistent().max_message_age_ms(10);
    let (a, b) = (join(&net, 1, persistent()), join(&net, 2, config));
    with_running(&a, &b, async {
        for i in 0..16 {
            a.send_reliable(addr(2), &[i]).await.unwrap();
        }
        for _ in 0..20 {
            a.send(addr(2), b"noise").await.unwrap();
        }
        // The peer's queue is full, but not the one for urgent messages
        let urgent = a.send_reliable_with_priority(addr(2), b"stop", Priority::High);
        urgent.await.unwrap();
        let waits = a.send_reliable(addr(2), &[16]);
        let reads = async {
            sleep(Duration::from_millis(50)).await;
            assert_eq!(b.receive().await.unwrap().payload, b"stop");
            for i in 0..17 {
                assert_eq!(b.receive().await.unwrap().payload, [i]);
            }
        };
        let (result, _) = tokio::join!(waits, reads);
        result.unwrap();
        assert_eq!(b.dropped_messages(), 20);
    })
    .await;
}

#[tokio::test]
async fn messages_after_a_reboot_are_not_mistaken_for_duplicates() {
    let net = MockNetwork::new();
    let b = join(&net, 2, quiet());
    for text in [&b"before"[..], b"after"] {
        // Uses the same message IDs each time
        let a = join(&net, 1, quiet());
        with_running(&a, &b, async {
            // Handshakes acknowledge ID 0, so it must not be used
            assert_eq!(a.send_reliable(addr(2), text).await, Ok(1));
            assert_eq!(b.receive().await.unwrap().payload, text);
        })
        .await;
    }
}

#[tokio::test]
async fn secure_nodes_start_with_random_message_ids() {
    let net = MockNetwork::new();
    let ids = [1, 2, 3].map(|n| secure(&net, n).next_message_id());
    assert!(ids[0] != ids[1] || ids[1] != ids[2]);
    let chosen = quiet().initial_message_id(77);
    let node = secure_with(&net, 1, chosen, security(1));
    assert_eq!(node.next_message_id(), 77);
}

#[tokio::test]
async fn many_messages_can_be_sent_at_once() {
    let net = MockNetwork::new();
    let (a, b) = (join(&net, 1, persistent()), join(&net, 2, persistent()));
    lossy(&net, 20);
    with_running(&a, &b, async {
        let a = &a;
        let sends = std::array::from_fn::<_, 12, _>(|i| async move {
            a.send_reliable(addr(2), &[i as u8]).await
        });
        for result in embassy_futures::join::join_array(sends).await {
            result.unwrap();
        }
        let mut received = inbox(&b);
        received.sort();
        assert_eq!(received, (0..12).map(|i| vec![i]).collect::<Vec<_>>());
    })
    .await;
}
