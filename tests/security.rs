//! Certificate validation, and authenticated nodes under attack.
//!
//! The certificates in `tests/fixtures` were issued by OpenSSL.
mod common;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use r3l1nk_client::error::{CertificateError, Error, FragmentationError, SecurityError};
use r3l1nk_client::message::EnvelopeContent;
use r3l1nk_client::prelude::*;
use r3l1nk_client::security::verify_certificate;
use r3l1nk_client::transport::TransportCapabilities;
use r3l1nk_client::transport::mock::{Fate, MockNetwork, MockTransport};

macro_rules! fixture {
    ($name:expr) => {
        include_bytes!(concat!("fixtures/", $name, ".der")).as_slice()
    };
}

/// 2030-01-01, within the validity of all test certificates.
const NOW: u64 = 1_893_456_000;
const YEAR: u64 = 31_557_600;

fn random(buf: &mut [u8]) {
    getrandom::fill(buf).unwrap();
}

fn identity(n: u8) -> NodeIdentity {
    let (certificate, key) = match n {
        1 => (fixture!("robot1.crt"), fixture!("robot1.key")),
        2 => (fixture!("robot2.crt"), fixture!("robot2.key")),
        _ => (fixture!("robot3.crt"), fixture!("robot3.key")),
    };
    NodeIdentity::from_der(certificate, key).unwrap()
}

fn ca() -> TrustAnchor {
    TrustAnchor::from_der(fixture!("ca.crt")).unwrap()
}

fn security(n: u8) -> SecurityConfig {
    SecurityConfig::new(identity(n), ca(), random, || Some(NOW))
}

/// The serial number of a certificate, as an operator would revoke it.
fn serial(certificate: &[u8], n: u8) -> Vec<u8> {
    verify_certificate(certificate, &[ca()], &[], addr(n), NOW)
        .unwrap()
        .serial
}

fn secure_with(net: &MockNetwork, n: u8, config: MeshNodeConfig, security: SecurityConfig) -> Node {
    MeshNode::new(net.join(addr(n)), config, security).unwrap()
}

fn secure(net: &MockNetwork, n: u8) -> Node {
    secure_with(net, n, quiet(), security(n))
}

/// Let time pass from `from` to `to` ms for all nodes, with heartbeats every second.
async fn advance(nodes: &[&Node], from: u64, to: u64) {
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

async fn connected(a: &Node, b: &Node) -> bool {
    a.is_authenticated(&b.local_address()).await && b.is_authenticated(&a.local_address()).await
}

/// Sender, receiver and contents of packets.
type PacketLog = Arc<Mutex<Vec<(PeerAddress, PeerAddress, Vec<u8>)>>>;

/// Record every packet on the network.
fn record(net: &MockNetwork) -> PacketLog {
    let log = Arc::new(Mutex::new(Vec::new()));
    let sink = log.clone();
    net.set_filter(move |p| {
        sink.lock().unwrap().push((p.from, p.to, p.data.to_vec()));
        Fate::Deliver
    });
    log
}

const NOT_AUTHENTICATED: Error = Error::Security(SecurityError::NotAuthenticated);

// ---- Certificates

fn check(der: &[u8]) -> std::result::Result<(), CertificateError> {
    verify_certificate(der, &[ca()], &[], addr(2), NOW).map(|_| ())
}

#[test]
fn valid_certificate_is_accepted() {
    assert_eq!(check(fixture!("robot2.crt")), Ok(()));
    assert_eq!(identity(2).address(), addr(2));
}

#[test]
fn unsuitable_certificates_are_rejected() {
    use CertificateError::*;
    for (name, der, expected) in [
        ("other robot", fixture!("robot3.crt"), WrongAddress),
        (
            "CA with same name",
            fixture!("forged2.crt"),
            InvalidSignature,
        ),
        (
            "other algorithm",
            fixture!("wrong-algorithm.crt"),
            UnsupportedAlgorithm,
        ),
        ("CA as robot", fixture!("leaf-is-ca.crt"), InvalidUsage),
        ("the CA itself", fixture!("ca.crt"), InvalidUsage),
        ("wrong usage", fixture!("wrong-usage.crt"), InvalidUsage),
        ("no usage", fixture!("no-usage.crt"), InvalidUsage),
        ("no address", fixture!("no-address.crt"), InvalidAddress),
        (
            "two addresses",
            fixture!("two-addresses.crt"),
            InvalidAddress,
        ),
        (
            "unknown critical extension",
            fixture!("unknown-critical.crt"),
            UnknownCriticalExtension,
        ),
        ("unknown issuer", fixture!("not-a-ca.crt"), UnknownIssuer),
        ("empty", &[], Malformed),
    ] {
        assert_eq!(check(der), Err(expected), "{name}");
    }
}

#[test]
fn certificates_are_only_valid_in_their_period() {
    let at = |time| {
        verify_certificate(fixture!("robot2.crt"), &[ca()], &[], addr(2), time).map(|c| c.not_after)
    };
    assert_eq!(at(0).unwrap_err(), CertificateError::NotYetValid);
    let not_after = at(NOW).unwrap();
    assert!(not_after > NOW + 90 * YEAR);
    assert!(at(not_after).is_ok());
    assert_eq!(at(not_after + 1).unwrap_err(), CertificateError::Expired);
}

#[test]
fn certificate_can_be_valid_for_a_shorter_time_than_its_ca() {
    let (start, end) = (1_830_297_600, 2_019_686_400); // 2028-01-01 and 2034-01-01
    let at = |time| {
        verify_certificate(fixture!("short-lived.crt"), &[ca()], &[], addr(2), time)
            .map(|c| c.not_after)
    };
    assert_eq!(at(start - 1).err(), Some(CertificateError::NotYetValid));
    assert_eq!(at(start), Ok(end));
    assert_eq!(at(end), Ok(end));
    assert_eq!(at(end + 1).err(), Some(CertificateError::Expired));
}

#[test]
fn revoked_certificates_are_rejected() {
    let robot2 = serial(fixture!("robot2.crt"), 2);
    let check = |revoked: Vec<u8>| {
        verify_certificate(fixture!("robot2.crt"), &[ca()], &[revoked], addr(2), NOW).map(|_| ())
    };
    let with_leading_zero = [&[0], robot2.as_slice()].concat();
    assert_eq!(check(robot2), Err(CertificateError::Revoked));
    assert_eq!(check(with_leading_zero), Err(CertificateError::Revoked));
    assert_eq!(check(serial(fixture!("robot3.crt"), 3)), Ok(()));
}

#[test]
fn any_modification_breaks_a_certificate() {
    let der = fixture!("robot2.crt");
    for i in (0..der.len()).step_by(37) {
        let mut bad = der.to_vec();
        bad[i] ^= 1;
        assert!(check(&bad).is_err(), "byte {i}");
    }
    assert!(check(&der[..der.len() - 1]).is_err());
    assert!(check(&[der, &[0]].concat()).is_err());
}

#[test]
fn ca_with_replaced_key_is_supported() {
    let old = TrustAnchor::from_der(fixture!("same-name-ca.crt")).unwrap();
    let anchors = [old, ca()];
    for der in [fixture!("robot2.crt"), fixture!("forged2.crt")] {
        assert!(verify_certificate(der, &anchors, &[], addr(2), NOW).is_ok());
    }
}

#[test]
fn trust_anchor_must_be_a_ca() {
    for name in [fixture!("not-a-ca.crt"), fixture!("robot1.crt")] {
        assert_eq!(
            TrustAnchor::from_der(name).err(),
            Some(CertificateError::InvalidUsage)
        );
    }
    // Issued by another CA, although it claims to be one
    let result = TrustAnchor::from_der(fixture!("leaf-is-ca.crt"));
    assert_eq!(result.err(), Some(CertificateError::UnknownIssuer));
}

#[test]
fn identity_needs_the_matching_key() {
    let load = |key: &[u8]| NodeIdentity::from_der(fixture!("robot1.crt"), key).err();
    assert_eq!(
        load(fixture!("robot2.key")),
        Some(CertificateError::KeyMismatch)
    );
    assert_eq!(load(b"junk"), Some(CertificateError::InvalidKey));

    // The short form of RFC 9881, which contains only the seed
    let seed = &fixture!("robot1.key")[30..62];
    let mut key = vec![
        0x30, 52, 2, 1, 0, 0x30, 11, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, 17,
    ];
    key.extend([4, 34, 0x80, 32]);
    key.extend(seed);
    assert_eq!(load(&key), None);
}

#[test]
fn unusable_configuration_is_reported_at_startup() {
    let start = |n, security| MeshNode::new(MockTransport::new(addr(n)), quiet(), security).err();
    let certificate = |e| Some(Error::Security(SecurityError::Certificate(e)));
    assert_eq!(
        start(2, security(1)),
        certificate(CertificateError::WrongAddress)
    );
    let mut expired = security(1);
    expired.unix_time = || Some(NOW + 200 * YEAR);
    assert_eq!(start(1, expired), certificate(CertificateError::Expired));

    let caps = TransportCapabilities {
        mtu: 100,
        ..Default::default()
    };
    let transport = MockTransport::with_capabilities(addr(1), caps);
    assert_eq!(
        MeshNode::new(transport, quiet(), security(1)).err(),
        Some(Error::Fragmentation(FragmentationError::MtuTooSmall))
    );
}

// ---- Nodes

#[tokio::test]
async fn authenticated_peers_exchange_messages() {
    let net = MockNetwork::new();
    let nodes = [secure(&net, 1), secure(&net, 2), secure(&net, 3)];
    let [a, b, c] = &nodes;
    assert_eq!(a.send(addr(2), b"too early").await, Err(NOT_AUTHENTICATED));
    advance(&[a, b, c], 0, 1000).await;
    assert!(connected(a, b).await && connected(a, c).await && connected(b, c).await);

    let max = a.max_message_size();
    assert_eq!(max, 3072);
    for len in [0, 1, 191, 192, 193, max] {
        a.send(addr(2), &pattern(len)).await.unwrap();
        pump(b, 1000).await;
        b.broadcast(&pattern(len)).await.unwrap();
        for node in [a, c] {
            pump(node, 1000).await;
            assert_eq!(inbox(node), [pattern(len)], "length {len}");
        }
        assert_eq!(inbox(b), [pattern(len)], "length {len}");
    }
    assert!(a.send(addr(2), &pattern(max + 1)).await.is_err());
}

#[tokio::test]
async fn messages_are_encrypted_on_the_air() {
    let net = MockNetwork::new();
    let (a, b) = (secure(&net, 1), secure(&net, 2));
    advance(&[&a, &b], 0, 500).await;
    let log = record(&net);
    a.send(addr(2), b"a secret message").await.unwrap();
    let packets = log.lock().unwrap();
    assert_eq!(packets.len(), 1);
    assert!(!packets[0].2.windows(6).any(|w| w == b"secret"));
}

#[tokio::test]
async fn handshake_survives_heavy_packet_loss() {
    let net = MockNetwork::new();
    let (a, b) = (secure(&net, 1), secure(&net, 2));
    let mut rng = 99u32;
    net.set_filter(move |_| {
        rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
        if (rng >> 16) % 100 < 30 {
            Fate::Drop
        } else {
            Fate::Deliver
        }
    });
    advance(&[&a, &b], 0, 10_000).await;
    assert!(connected(&a, &b).await);
}

#[tokio::test]
async fn peer_without_valid_certificate_is_kept_out() {
    let net = MockNetwork::new();
    let a = secure(&net, 1);
    // Has a certificate for this address, but from another CA with the same name
    let forged = NodeIdentity::from_der(fixture!("forged2.crt"), fixture!("forged2.key")).unwrap();
    let mut config = SecurityConfig::new(forged, ca(), random, || Some(NOW));
    config
        .trust_anchors
        .push(TrustAnchor::from_der(fixture!("same-name-ca.crt")).unwrap());
    let b = secure_with(&net, 2, quiet(), config);
    // The attacker accepts everyone, and initiates towards 3 as well
    let c = secure(&net, 3);
    advance(&[&a, &b, &c], 0, 15_000).await;
    for victim in [&a, &c] {
        assert!(!victim.is_authenticated(&addr(2)).await);
        assert!(victim.registry().get(&addr(2)).await.is_none());
        assert!(!victim.transport().is_peer_registered(addr(2)));
        assert_eq!(
            b.send(victim.local_address(), b"x").await,
            Err(NOT_AUTHENTICATED)
        );
    }
    assert!(connected(&a, &c).await, "others are not affected");
}

#[tokio::test]
async fn stolen_certificate_without_key_is_useless() {
    // Run a complete handshake, then replay the peer's packets to a rebooted node
    let net = MockNetwork::new();
    let (a, b) = (secure(&net, 1), secure(&net, 2));
    let log = record(&net);
    advance(&[&a, &b], 0, 1000).await;
    assert!(connected(&a, &b).await);
    drop(a);
    let packets = log.lock().unwrap().clone();

    for victim in [1, 2] {
        let net = MockNetwork::new();
        let node = secure(&net, victim);
        let attacker = net.join(addr(3 - victim));
        attacker.register_peer(addr(victim)).await.unwrap();
        for (_, _, data) in packets.iter().filter(|p| p.1 == addr(victim)) {
            attacker.send(addr(victim), data).await.unwrap();
            pump(&node, 0).await;
        }
        assert!(node.all_peers().await.is_empty(), "victim {victim}");
        assert!(inbox(&node).is_empty());
    }
}

#[tokio::test]
async fn forged_replayed_and_plain_packets_are_ignored() {
    let net = MockNetwork::new();
    let (a, b) = (secure(&net, 1), secure(&net, 2));
    advance(&[&a, &b], 0, 500).await;
    let log = record(&net);
    a.send(addr(2), b"drive").await.unwrap();
    pump(&b, 500).await;
    assert_eq!(inbox(&b), [b"drive"]);
    let sealed = log.lock().unwrap()[0].2.clone();

    // The attacker can send with any radio address
    let mut attempts = vec![sealed.clone()];
    for i in 18..sealed.len() {
        let mut bad = sealed.clone();
        bad[i] ^= 1;
        attempts.push(bad);
    }
    let plain = Envelope::complete(addr(1), 9, MessageKind::Data, b"stop").unwrap();
    attempts.push(plain.to_bytes().unwrap().to_vec());
    let fragment = Envelope::fragment(addr(1), 9, 0, 1, b"stop").unwrap();
    attempts.push(fragment.to_bytes().unwrap().to_vec());
    for bytes in attempts {
        let result = b.process_received(packet(addr(1), &bytes), 500).await;
        assert!(matches!(result, Ok(None)));
    }
    assert!(inbox(&b).is_empty());

    // Sent back to its sender, and sent on to somebody else
    assert!(
        a.process_received(packet(addr(2), &sealed), 500)
            .await
            .unwrap()
            .is_none()
    );
    a.send(addr(2), b"on").await.unwrap();
    pump(&b, 500).await;
    assert_eq!(inbox(&b), [b"on"], "the session still works");
}

#[tokio::test]
async fn plain_nodes_and_secure_nodes_do_not_mix() {
    let net = MockNetwork::new();
    let (secure, plain) = (secure(&net, 1), join(&net, 2, MeshNodeConfig::default()));
    for now in (0..3000).step_by(1000) {
        plain.send_heartbeat(now).await.unwrap();
        plain.broadcast(b"hi").await.unwrap();
        advance(&[&secure, &plain], now, now + 1000).await;
    }
    assert!(inbox(&secure).is_empty());
    assert!(secure.all_peers().await.is_empty());
}

#[tokio::test]
async fn rebooted_peer_reconnects() {
    for rebooting in [1, 2] {
        let net = MockNetwork::new();
        let mut nodes = [secure(&net, 1), secure(&net, 2)];
        advance(&[&nodes[0], &nodes[1]], 0, 2000).await;
        assert!(connected(&nodes[0], &nodes[1]).await);

        nodes[rebooting as usize - 1] = secure(&net, rebooting);
        advance(&[&nodes[0], &nodes[1]], 2000, 5000).await;
        assert!(connected(&nodes[0], &nodes[1]).await);
        for (from, to) in [(0, 1), (1, 0)] {
            nodes[from]
                .send(nodes[to].local_address(), b"back")
                .await
                .unwrap();
            pump(&nodes[to], 5000).await;
            assert_eq!(inbox(&nodes[to]), [b"back"], "{rebooting} rebooted");
        }
    }
}

#[tokio::test]
async fn attacker_cannot_replace_an_existing_session() {
    let net = MockNetwork::new();
    let (a, b) = (secure(&net, 1), secure(&net, 2));
    advance(&[&a, &b], 0, 2000).await;
    // Unauthenticated packets that ask for, or start, a new handshake
    let hello = EnvelopeContent::Hello {
        needs_session: true,
    };
    let start = EnvelopeContent::Handshake {
        handshake: 7,
        message: 1,
        index: 0,
        total: 6,
        data: heapless::Vec::from_slice(&[1; 200]).unwrap(),
    };
    for (victim, source, content) in [(&a, 2, hello), (&b, 1, start)] {
        let forged = Envelope {
            version: Envelope::VERSION,
            source: addr(source),
            message_id: 0,
            content,
        };
        let bytes = forged.to_bytes().unwrap();
        victim
            .process_received(packet(addr(source), &bytes), 2000)
            .await
            .unwrap();
    }
    a.send(addr(2), b"still here").await.unwrap();
    pump(&b, 2000).await;
    assert_eq!(inbox(&b), [b"still here"]);
}

#[tokio::test]
async fn keys_are_renewed_without_losing_messages() {
    let net = MockNetwork::new();
    let short = |n| {
        let mut security = security(n);
        security.rekey_interval_ms = 5000;
        security
    };
    let a = secure_with(&net, 1, quiet(), short(1));
    let b = secure_with(&net, 2, quiet(), short(2));
    advance(&[&a, &b], 0, 1000).await;
    let log = record(&net);
    let mut sent = Vec::new();
    for i in 0..200u64 {
        let now = 1000 + i * 100;
        a.send(addr(2), &i.to_le_bytes()).await.unwrap();
        sent.push(i.to_le_bytes().to_vec());
        advance(&[&a, &b], now, now + 100).await;
        if i % 10 == 9 {
            assert_eq!(inbox(&b), std::mem::take(&mut sent));
        }
    }
    let mut sessions: Vec<u32> = log
        .lock()
        .unwrap()
        .iter()
        .filter_map(|p| match Envelope::from_bytes(&p.2)?.content {
            EnvelopeContent::Sealed { session, .. } => Some(session),
            _ => None,
        })
        .collect();
    sessions.sort();
    sessions.dedup();
    assert!(
        (4..=6).contains(&sessions.len()),
        "{} sessions in 20 s",
        sessions.len()
    );
}

#[tokio::test]
async fn revocation_ends_the_session_and_prevents_a_new_one() {
    let net = MockNetwork::new();
    let (a, b) = (secure(&net, 1), secure(&net, 2));
    advance(&[&a, &b], 0, 1000).await;
    assert!(connected(&a, &b).await);
    a.set_revoked_serials(vec![serial(fixture!("robot2.crt"), 2)])
        .await;
    assert!(!a.is_authenticated(&addr(2)).await);
    b.send(addr(1), b"x").await.unwrap();
    advance(&[&a, &b], 1000, 15_000).await;
    assert!(!a.is_authenticated(&addr(2)).await);
    assert!(inbox(&a).is_empty());
}

#[tokio::test]
async fn sessions_end_when_the_certificate_expires() {
    static TIME: AtomicU64 = AtomicU64::new(NOW);
    let net = MockNetwork::new();
    let with_clock = |n| {
        let mut security = security(n);
        security.unix_time = || Some(TIME.load(Ordering::SeqCst));
        secure_with(&net, n, quiet(), security)
    };
    let (a, b) = (with_clock(1), with_clock(2));
    advance(&[&a, &b], 0, 1000).await;
    assert!(connected(&a, &b).await);
    TIME.store(NOW + 200 * YEAR, Ordering::SeqCst);
    advance(&[&a, &b], 1000, 5000).await;
    assert!(!a.is_authenticated(&addr(2)).await && !b.is_authenticated(&addr(1)).await);
}

#[tokio::test]
async fn nobody_is_trusted_while_the_time_is_unknown() {
    let net = MockNetwork::new();
    let mut no_clock = security(1);
    no_clock.unix_time = || None;
    let a = secure_with(&net, 1, quiet(), no_clock);
    let b = secure(&net, 2);
    advance(&[&a, &b], 0, 5000).await;
    assert!(!a.is_authenticated(&addr(2)).await && !b.is_authenticated(&addr(1)).await);
}

#[tokio::test]
async fn random_packets_never_panic_or_authenticate() {
    let net = MockNetwork::new();
    let (a, b) = (secure(&net, 1), secure(&net, 2));
    let log = record(&net);
    advance(&[&a, &b], 0, 500).await;
    let samples: Vec<_> = log.lock().unwrap().iter().map(|p| p.2.clone()).collect();
    let victim = secure(&MockNetwork::new(), 3);
    let mut rng = 5u32;
    let mut next = move || {
        rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
        (rng >> 16) as usize
    };
    for i in 0..20_000u64 {
        let mut bytes = samples[next() % samples.len()].clone();
        // Keep the source consistent, so that packets get past the first check
        let source = 1 + (i % 2) as u8;
        bytes[1..7].fill(source);
        let at = 18 + next() % (bytes.len() - 18);
        bytes[at] = next() as u8;
        let _ = victim
            .process_received(packet(addr(source), &bytes), i)
            .await;
        victim.poll_security(i).await;
    }
    assert!(victim.all_peers().await.is_empty());
    assert!(inbox(&victim).is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn secure_nodes_work_in_real_time() {
    let net = MockNetwork::new();
    let start = |n, name| {
        let config = MeshNodeConfig::with_name(name).heartbeat(HeartbeatConfig::fast());
        let node = Arc::new(secure_with(&net, n, config, security(n)));
        let task = node.clone();
        tokio::spawn(async move { task.run().await });
        node
    };
    let (a, b) = (start(1, "alice"), start(2, "bob"));
    let named = async |node: &Node, n, name: &[u8]| {
        let peer = node.registry().get(&addr(n)).await;
        peer.is_some_and(|p| p.name.as_deref() == Some(name))
    };
    tokio::time::timeout(Duration::from_secs(20), async {
        while !(named(&a, 2, b"bob").await && named(&b, 1, b"alice").await) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        b.send(addr(1), &pattern(3000)).await.unwrap();
        assert_eq!(a.receive().await.unwrap().payload, pattern(3000));
    })
    .await
    .expect("nodes must connect and talk");
    a.stop();
    b.stop();
}
