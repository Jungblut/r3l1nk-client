//! Notifications about peers.
mod common;

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use common::*;
use r3l1nk_client::error::{CertificateError, SecurityError};
use r3l1nk_client::prelude::*;
use r3l1nk_client::transport::mock::MockNetwork;

#[tokio::test]
async fn liveness_changes_are_reported_once() {
    let net = MockNetwork::new();
    let (a, b) = (join(&net, 1, quiet()), join(&net, 2, quiet()));
    for now in [0, 500] {
        b.send_heartbeat(now).await.unwrap();
        pump(&a, now).await;
    }
    assert_eq!(events(&a), [PeerEvent::Discovered(addr(2))]);

    a.send_heartbeat(2500).await.unwrap();
    assert_eq!(events(&a), [], "only degraded");
    a.send_heartbeat(3500).await.unwrap();
    a.send_heartbeat(4500).await.unwrap();
    assert_eq!(events(&a), [PeerEvent::Offline(addr(2))]);

    b.send_heartbeat(5000).await.unwrap();
    b.send_heartbeat(5000).await.unwrap();
    pump(&a, 5000).await;
    assert_eq!(events(&a), [PeerEvent::Online(addr(2))]);
    assert_eq!(a.missed_events(), 0);
}

#[tokio::test]
async fn sessions_are_reported_but_not_their_renewal() {
    let net = MockNetwork::new();
    let short = |n| {
        let mut security = security(n);
        security.rekey_interval_ms = 2000;
        secure_with(&net, n, quiet(), security)
    };
    let (a, b) = (short(1), short(2));
    advance(&[&a, &b], 0, 10_000).await;
    for (node, peer) in [(&a, addr(2)), (&b, addr(1))] {
        assert_eq!(
            events(node),
            [PeerEvent::Authenticated(peer), PeerEvent::Discovered(peer)]
        );
    }
    let serial = b"\x01".to_vec();
    a.set_revoked_serials(vec![serial]).await;
    assert_eq!(events(&a), [], "somebody else's certificate");
}

#[tokio::test]
async fn expired_certificate_ends_the_session() {
    static TIME: AtomicU64 = AtomicU64::new(NOW);
    let net = MockNetwork::new();
    let mut config = security(1);
    config.unix_time = || Some(TIME.load(Ordering::SeqCst));
    let (a, b) = (secure_with(&net, 1, quiet(), config), secure(&net, 2));
    advance(&[&a, &b], 0, 1000).await;
    events(&a);
    TIME.store(NOW + 200 * YEAR, Ordering::SeqCst);
    a.poll_security(1000).await;
    assert_eq!(events(&a), [PeerEvent::SessionEnded(addr(2))]);
}

#[tokio::test]
async fn rejected_peer_is_reported_with_the_reason() {
    let net = MockNetwork::new();
    let mut config = security(1);
    config.revoked_serials = vec![serial(2)];
    let (a, b) = (secure_with(&net, 1, quiet(), config), secure(&net, 2));
    advance(&[&a, &b], 0, 5000).await;
    let expected = PeerEvent::AuthenticationFailed {
        peer: addr(2),
        reason: SecurityError::Certificate(CertificateError::Revoked),
    };
    assert_eq!(events(&a), [expected]);
    assert_eq!(events(&b), [], "it isn't told");
}

#[tokio::test(flavor = "multi_thread")]
async fn waiting_tasks_are_woken() {
    let net = MockNetwork::new();
    let (a, b) = (join(&net, 1, quiet()), join(&net, 2, quiet()));
    let c = join(&net, 3, quiet());
    let send = async {
        tokio::time::sleep(Duration::from_millis(20)).await;
        b.send_heartbeat(0).await.unwrap();
        c.send_heartbeat(0).await.unwrap();
        pump(&a, 0).await;
        std::future::pending::<()>().await;
    };
    let both = async { tokio::join!(a.next_event(), a.next_event()) };
    tokio::select! {
        (x, y) = both => {
            let found = [x, y];
            assert!(found.contains(&PeerEvent::Discovered(addr(2))));
            assert!(found.contains(&PeerEvent::Discovered(addr(3))));
        }
        _ = send => unreachable!(),
        _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("not woken"),
    }
}

#[tokio::test]
async fn revocation_ends_the_session() {
    let net = MockNetwork::new();
    let (a, b) = (secure(&net, 1), secure(&net, 2));
    advance(&[&a, &b], 0, 1000).await;
    events(&a);
    a.set_revoked_serials(vec![serial(2)]).await;
    assert_eq!(events(&a), [PeerEvent::SessionEnded(addr(2))]);
}

#[tokio::test]
async fn rebooted_peer_does_not_interrupt_the_session() {
    let net = MockNetwork::new();
    let (a, b) = (secure(&net, 1), secure(&net, 2));
    advance(&[&a, &b], 0, 2000).await;
    events(&a);
    drop(b);
    let b = secure(&net, 2);
    advance(&[&a, &b], 2000, 5000).await;
    assert_eq!(events(&a), []);
    let expected = [
        PeerEvent::Authenticated(addr(1)),
        PeerEvent::Discovered(addr(1)),
    ];
    assert_eq!(events(&b), expected);
}

#[tokio::test]
async fn unread_events_are_limited_and_counted() {
    let net = MockNetwork::new();
    let a = join(&net, 100, quiet());
    for n in 1..=20 {
        join(&net, n, quiet()).send_heartbeat(0).await.unwrap();
    }
    pump(&a, 0).await;
    a.send_heartbeat(5000).await.unwrap();
    assert_eq!(a.missed_events(), 8);
    let events = events(&a);
    assert_eq!(events.len(), 32);
    assert_eq!(events[0], PeerEvent::Discovered(addr(9)));
    assert_eq!(events[31], PeerEvent::Offline(addr(20)));
}
