//! The complete protocol over real sockets, on the loopback interface.
mod common;

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::{addr, pattern, quiet, security};
use r3l1nk_client::error::{Error, TransportError};
use r3l1nk_client::prelude::*;
use r3l1nk_client::transport::udp::UdpTransport;
use tokio::time::{sleep, timeout};

const ANY_PORT: &str = "127.0.0.1:0";

fn bind(n: u8) -> UdpTransport {
    UdpTransport::bind(addr(n), ANY_PORT, &[]).unwrap()
}

/// Two transports that hear each other's broadcasts.
fn pair() -> (UdpTransport, UdpTransport) {
    let (mut a, mut b) = (bind(1), bind(2));
    a.set_broadcast_to(&[b.socket_addr().unwrap()]);
    b.set_broadcast_to(&[a.socket_addr().unwrap()]);
    (a, b)
}

async fn receive(transport: &UdpTransport) -> (PeerAddress, Vec<u8>) {
    let data = timeout(Duration::from_secs(5), transport.receive()).await;
    let data = data.expect("nothing received").unwrap();
    (data.source, data.payload.to_vec())
}

fn config() -> MeshNodeConfig {
    quiet()
        .heartbeat(HeartbeatConfig::fast())
        .reliable(ReliableConfig {
            ack_timeout_ms: 10,
            max_attempts: 20,
        })
}

fn node(n: u8, transport: UdpTransport) -> MeshNode<UdpTransport> {
    MeshNode::new(transport, config(), security(n)).unwrap()
}

async fn authenticated(node: &MeshNode<UdpTransport>, n: u8) {
    while node.next_event().await != PeerEvent::Authenticated(addr(n)) {}
}

async fn with_running(
    a: &MeshNode<UdpTransport>,
    b: &MeshNode<UdpTransport>,
    test: impl Future<Output = ()>,
) {
    tokio::select! {
        result = timeout(Duration::from_secs(30), test) => result.expect("timed out"),
        _ = a.run() => unreachable!(),
        _ = b.run() => unreachable!(),
    }
}

#[tokio::test]
async fn peers_are_reachable_once_heard() {
    let (a, b) = pair();
    let unknown = Err(Error::Transport(TransportError::NotConnected));
    assert_eq!(a.register_peer(addr(2)).await, unknown);
    b.broadcast(b"here").await.unwrap();
    assert_eq!(receive(&a).await, (addr(2), b"here".to_vec()));

    assert!(a.send(addr(2), b"x").await.is_err(), "not registered");
    a.register_peer(addr(2)).await.unwrap();
    assert!(a.is_peer_registered(addr(2)));
    a.send(addr(2), &[7; 250]).await.unwrap();
    assert_eq!(receive(&b).await, (addr(1), vec![7; 250]));
    assert!(a.send(addr(2), &[7; 251]).await.is_err(), "too long");
    a.unregister_peer(addr(2)).await.unwrap();
    assert!(!a.is_peer_registered(addr(2)));
}

#[tokio::test]
async fn foreign_and_malformed_datagrams_are_ignored() {
    let a = bind(1);
    let target = a.socket_addr().unwrap();
    let stranger = UdpSocket::bind(ANY_PORT).unwrap();
    let too_long = [&b"R3\x01\x02"[..], &[0; 251]].concat();
    for datagram in [
        &b""[..],
        b"R",
        b"R3",
        b"GET / HTTP/1.1",
        b"R3\x00no address",
        b"R3\x06\x02\x02",
        b"R3\x11seventeen bytes..and data",
        b"R3\xFF\x02\x02",
        b"R3\x06\x01\x01\x01\x01\x01\x01our own address",
        &too_long,
    ] {
        stranger.send_to(datagram, target).unwrap();
    }
    stranger
        .send_to(b"R3\x06\x02\x02\x02\x02\x02\x02ok", target)
        .unwrap();
    assert_eq!(receive(&a).await, (addr(2), b"ok".to_vec()));
}

#[tokio::test]
async fn active_peers_can_not_be_redirected() {
    let (a, b) = pair();
    b.broadcast(b"real").await.unwrap();
    receive(&a).await;
    a.register_peer(addr(2)).await.unwrap();
    let attacker = UdpSocket::bind(ANY_PORT).unwrap();
    let forged = b"R3\x06\x02\x02\x02\x02\x02\x02forged";
    attacker.send_to(forged, a.socket_addr().unwrap()).unwrap();
    b.broadcast(b"real").await.unwrap();
    assert_eq!(receive(&a).await.1, b"real");
    a.send(addr(2), b"for b").await.unwrap();
    assert_eq!(receive(&b).await.1, b"for b");
}

#[tokio::test]
async fn silent_peers_can_move() {
    let (a, b) = pair();
    b.broadcast(b"old place").await.unwrap();
    receive(&a).await;
    a.register_peer(addr(2)).await.unwrap();
    drop(b);
    sleep(Duration::from_millis(3100)).await;
    let mut b = bind(2);
    b.set_broadcast_to(&[a.socket_addr().unwrap()]);
    b.broadcast(b"new place").await.unwrap();
    assert_eq!(receive(&a).await.1, b"new place");
    a.send(addr(2), b"found you").await.unwrap();
    assert_eq!(receive(&b).await.1, b"found you");
}

#[test]
fn port_is_free_after_dropping_the_transport() {
    let first = bind(1);
    let socket = first.socket_addr().unwrap();
    assert!(UdpTransport::bind(addr(1), socket, &[]).is_err());
    drop(first);
    UdpTransport::bind(addr(1), socket, &[]).unwrap();
}

#[tokio::test]
async fn secure_nodes_talk_and_notice_departure() {
    let (a, b) = pair();
    let (a, b) = (node(1, a), node(2, b));
    let test = async {
        tokio::join!(authenticated(&a, 2), authenticated(&b, 1));
        let max = pattern(a.max_message_size());
        a.send_reliable(addr(2), &max).await.unwrap();
        assert_eq!(b.receive().await.unwrap().payload, max);
        b.broadcast_with_priority(b"stop", Priority::High)
            .await
            .unwrap();
        let msg = a.receive().await.unwrap();
        assert_eq!(
            (&msg.payload[..], msg.priority),
            (&b"stop"[..], Priority::High)
        );
        b.stop();
        while a.next_event().await != PeerEvent::Offline(addr(2)) {}
        a.stop();
    };
    let all = async { tokio::join!(a.run(), b.run(), test) };
    timeout(Duration::from_secs(30), all)
        .await
        .expect("timed out");
}

/// Forwards datagrams between two sockets, and loses some.
struct LossyLink {
    stop: Arc<AtomicBool>,
}

impl LossyLink {
    /// `a` and `b` have to send to the returned addresses to reach each other.
    fn new(a: SocketAddr, b: SocketAddr, percent: u8) -> (Self, SocketAddr, SocketAddr) {
        let near_a = UdpSocket::bind(ANY_PORT).unwrap();
        let near_b = UdpSocket::bind(ANY_PORT).unwrap();
        let addresses = (near_a.local_addr().unwrap(), near_b.local_addr().unwrap());
        let stop = Arc::new(AtomicBool::new(false));
        for (seed, input, output, target) in [
            (1u32, near_a.try_clone(), near_b.try_clone(), b),
            (2, near_b.try_clone(), near_a.try_clone(), a),
        ] {
            let (input, output, stop) = (input.unwrap(), output.unwrap(), stop.clone());
            input
                .set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            std::thread::spawn(move || {
                let (mut rng, mut buffer) = (seed, [0; 1500]);
                while !stop.load(Ordering::SeqCst) {
                    let Ok((len, _)) = input.recv_from(&mut buffer) else {
                        continue;
                    };
                    rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
                    if (rng >> 16) % 100 >= percent as u32 {
                        let _ = output.send_to(&buffer[..len], target);
                    }
                }
            });
        }
        (Self { stop }, addresses.0, addresses.1)
    }
}

impl Drop for LossyLink {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

#[tokio::test]
async fn reliable_messages_survive_a_lossy_network() {
    let (mut a, mut b) = (bind(1), bind(2));
    let (_link, near_a, near_b) =
        LossyLink::new(a.socket_addr().unwrap(), b.socket_addr().unwrap(), 20);
    a.set_broadcast_to(&[near_a]);
    b.set_broadcast_to(&[near_b]);
    let (a, b) = (node(1, a), node(2, b));
    with_running(&a, &b, async {
        tokio::join!(authenticated(&a, 2), authenticated(&b, 1));
        let message = |i: usize| pattern(1 + i * 61);
        let send = async {
            for i in 0..50 {
                a.send_reliable(addr(2), &message(i)).await.unwrap();
            }
        };
        let receive = async {
            for i in 0..50 {
                assert_eq!(b.receive().await.unwrap().payload, message(i));
            }
        };
        tokio::join!(send, receive);
        sleep(Duration::from_millis(100)).await;
        assert!(b.try_receive().is_none(), "duplicate");
    })
    .await;
}
