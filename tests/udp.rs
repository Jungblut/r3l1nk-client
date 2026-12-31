//! The complete protocol over real sockets, on the loopback interface.
mod common;

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::{URGENT, addr, pattern, quiet, security};
use r3l1nk_client::error::{CertificateError, Error, SecurityError, TransportError};
use r3l1nk_client::prelude::*;
use r3l1nk_client::transport::udp::{Discovery, Pacing, UdpTransport};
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
    a.send(addr(2), &[7; 1200]).await.unwrap();
    assert_eq!(receive(&b).await, (addr(1), vec![7; 1200]));
    assert!(a.send(addr(2), &[7; 1201]).await.is_err(), "too long");
    a.unregister_peer(addr(2)).await.unwrap();
    assert!(!a.is_peer_registered(addr(2)));
}

#[tokio::test]
async fn foreign_and_malformed_datagrams_are_ignored() {
    let a = bind(1);
    let target = a.socket_addr().unwrap();
    let stranger = UdpSocket::bind(ANY_PORT).unwrap();
    let too_long = [&b"R3\x01\x02"[..], &[0; 1201]].concat();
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
        b.broadcast_with(b"stop", URGENT).await.unwrap();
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

#[tokio::test]
async fn broadcast_reaches_several_peers() {
    let mut transports = [1, 2, 3].map(bind);
    let sockets = transports.each_ref().map(|t| t.socket_addr().unwrap());
    for (i, transport) in transports.iter_mut().enumerate() {
        let others: Vec<_> = (0..3).filter(|j| *j != i).map(|j| sockets[j]).collect();
        transport.set_broadcast_to(&others);
    }
    let [a, b, c] = transports;
    let (a, b, c) = (node(1, a), node(2, b), node(3, c));
    let test = async {
        for _ in 0..2 {
            let event = a.next_event();
            let PeerEvent::Authenticated(_) = event.await else {
                panic!("other event")
            };
            // Followed by its discovery
            while !matches!(a.next_event().await, PeerEvent::Discovered(_)) {}
        }
        a.broadcast(b"hi all").await.unwrap();
        for node in [&b, &c] {
            let msg = node.receive().await.unwrap();
            assert_eq!((msg.source, &msg.payload[..]), (addr(1), &b"hi all"[..]));
        }
    };
    with_running(&a, &b, async {
        tokio::select! {
            _ = test => {}
            _ = c.run() => unreachable!(),
        }
    })
    .await;
}

#[tokio::test]
async fn revoked_peer_is_kept_out() {
    let (a, b) = pair();
    let mut strict = security(1);
    strict.revoked_serials = vec![common::serial(2)];
    let a = MeshNode::new(a, config(), strict).unwrap();
    let b = node(2, b);
    with_running(&a, &b, async {
        let event = a.next_event().await;
        let expected = SecurityError::Certificate(CertificateError::Revoked);
        assert!(
            matches!(&event, PeerEvent::AuthenticationFailed { reason, .. } if *reason == expected),
            "{event:?}"
        );
        assert!(a.send(addr(2), b"x").await.is_err());
        assert!(b.send(addr(1), b"x").await.is_err());
        sleep(Duration::from_millis(200)).await;
        assert!(a.try_receive().is_none() && a.all_peers().await.is_empty());
    })
    .await;
}

#[tokio::test]
async fn restarted_program_reconnects() {
    let (a, b) = pair();
    let (socket_a, socket_b) = (a.socket_addr().unwrap(), b.socket_addr().unwrap());
    let a = node(1, a);
    let first = node(2, b);
    with_running(&a, &first, async {
        tokio::join!(authenticated(&a, 2), authenticated(&first, 1));
        // A young session can't be replaced yet
        sleep(Duration::from_millis(1100)).await;
    })
    .await;
    drop(first);
    let second = node(
        2,
        UdpTransport::bind(addr(2), socket_b, &[socket_a]).unwrap(),
    );
    with_running(&a, &second, async {
        authenticated(&second, 1).await;
        second.send_reliable(addr(1), b"back").await.unwrap();
        assert_eq!(a.receive().await.unwrap().payload, b"back");
        a.send_reliable(addr(2), b"welcome").await.unwrap();
        assert_eq!(second.receive().await.unwrap().payload, b"welcome");
    })
    .await;
}

#[tokio::test]
async fn transfers_survive_a_hostile_network() {
    let (a, b) = pair();
    let targets = [a.socket_addr().unwrap(), b.socket_addr().unwrap()];
    let (a, b) = (node(1, a), node(2, b));
    let attacker = UdpSocket::bind(ANY_PORT).unwrap();
    let attack = async {
        let mut rng = 3u32;
        loop {
            for target in targets {
                rng = rng.wrapping_mul(1664525).wrapping_add(1013904223);
                // Claims to be one of the two, or somebody else
                let sender = 1 + (rng >> 16) as u8 % 3;
                let mut datagram = [&b"R3\x06"[..], &[sender; 6]].concat();
                let envelope = Envelope::complete(addr(sender), 1, MessageKind::Data, b"forged");
                datagram.extend_from_slice(&envelope.to_bytes().unwrap());
                let at = (rng >> 8) as usize % datagram.len();
                datagram[at] ^= (rng >> 24) as u8 & 1;
                attacker.send_to(&datagram, target).unwrap();
            }
            sleep(Duration::from_millis(1)).await;
        }
    };
    with_running(&a, &b, async {
        tokio::join!(authenticated(&a, 2), authenticated(&b, 1));
        let transfer = async {
            for i in 0..100usize {
                a.send_reliable(addr(2), &pattern(i * 20)).await.unwrap();
                assert_eq!(b.receive().await.unwrap().payload, pattern(i * 20));
            }
        };
        tokio::select! {
            _ = transfer => {}
            _ = attack => {}
        }
        assert!(a.try_receive().is_none() && b.try_receive().is_none());
    })
    .await;
}

#[tokio::test]
async fn works_over_ipv6() {
    let Ok(mut a) = UdpTransport::bind(addr(1), "[::1]:0", &[]) else {
        eprintln!("skipped: no IPv6 on this computer");
        return;
    };
    let b = UdpTransport::bind(addr(2), "[::1]:0", &[a.socket_addr().unwrap()]).unwrap();
    a.set_broadcast_to(&[b.socket_addr().unwrap()]);
    let (a, b) = (node(1, a), node(2, b));
    with_running(&a, &b, async {
        authenticated(&a, 2).await;
        a.send_reliable(addr(2), &pattern(2000)).await.unwrap();
        assert_eq!(b.receive().await.unwrap().payload, pattern(2000));
    })
    .await;
}

/// Discovery on the loopback interface, so that tests don't talk to the network.
///
/// Every test needs its own number, to not find the nodes of others. The port also depends on
/// the process, because several test runs can be active at once.
fn local_discovery(number: u16) -> Discovery {
    assert!(number < 10);
    let port = 10_000 + (std::process::id() % 2000) as u16 * 10 + number;
    let default = Discovery::default();
    Discovery {
        group: SocketAddrV4::new(*default.group.ip(), port),
        interface: Ipv4Addr::LOCALHOST,
        ..default
    }
}

fn discover(n: u8, number: u16) -> UdpTransport {
    UdpTransport::discover(addr(n), local_discovery(number)).unwrap()
}

#[tokio::test]
async fn nodes_find_each_other_without_configuration() {
    let [a, b, c] = [1, 2, 3].map(|n| node(n, discover(n, 0)));
    let test = async {
        let mut found = Vec::new();
        while found.len() < 2 {
            if let PeerEvent::Authenticated(peer) = a.next_event().await {
                found.push(peer);
            }
        }
        // Direct messages reach the right one, although they share a port for discovery
        for (peer, n) in [(&b, 2), (&c, 3)] {
            a.send_reliable(addr(n), &[n; 5000]).await.unwrap();
            assert_eq!(peer.receive().await.unwrap().payload, [n; 5000]);
        }
        assert!(b.try_receive().is_none() && c.try_receive().is_none());
    };
    with_running(&a, &b, async {
        tokio::select! {
            _ = test => {}
            _ = c.run() => unreachable!(),
        }
    })
    .await;
}

#[tokio::test]
async fn plain_nodes_get_each_broadcast_once() {
    let [a, b] = [1, 2].map(|n| MeshNode::new_insecure(discover(n, 1), config()));
    with_running(&a, &b, async {
        while a.next_event().await != PeerEvent::Discovered(addr(2)) {}
        for i in 0..10 {
            a.broadcast(&[i]).await.unwrap();
            assert_eq!(b.receive().await.unwrap().payload, [i]);
        }
        sleep(Duration::from_millis(50)).await;
        assert!(a.try_receive().is_none() && b.try_receive().is_none());
    })
    .await;
}

#[tokio::test]
async fn groups_are_separate() {
    let a = discover(1, 2);
    let other_port = discover(2, 3);
    let mut discovery = local_discovery(2);
    discovery.group.set_ip(Ipv4Addr::new(239, 255, 73, 14));
    let other_group = UdpTransport::discover(addr(3), discovery).unwrap();
    for other in [&other_port, &other_group] {
        other.broadcast(b"other fleet").await.unwrap();
    }
    sleep(Duration::from_millis(100)).await;
    assert!(a.try_receive().is_none());
    discover(4, 2).broadcast(b"same").await.unwrap();
    assert_eq!(receive(&a).await, (addr(4), b"same".to_vec()));
}

#[tokio::test]
async fn restarted_program_is_found_again() {
    let a = node(1, discover(1, 4));
    for round in 0..2u8 {
        // Gets another port each time
        let b = node(2, discover(2, 4));
        with_running(&a, &b, async {
            authenticated(&b, 1).await;
            b.send_reliable(addr(1), &[round]).await.unwrap();
            assert_eq!(a.receive().await.unwrap().payload, [round]);
        })
        .await;
    }
}

#[tokio::test]
async fn packets_are_paced() {
    let (mut a, b) = pair();
    a.set_pacing(Pacing {
        burst: 10,
        packets_per_second: 1000,
    });
    let start = std::time::Instant::now();
    for i in 0..110u8 {
        a.broadcast(&[i]).await.unwrap();
        if i == 9 {
            let elapsed = start.elapsed();
            assert!(
                elapsed < Duration::from_millis(50),
                "burst took {elapsed:?}"
            );
        }
    }
    let elapsed = start.elapsed();
    assert!(elapsed >= Duration::from_millis(99), "took {elapsed:?}");
    for i in 0..110 {
        assert_eq!(receive(&b).await.1, [i]);
    }
}

#[tokio::test]
async fn large_messages_arrive_without_repetition() {
    // Best effort, so every lost packet would show. All packets together fit into the queue, so
    // that it doesn't matter how fast this computer is.
    const COUNT: usize = 12;
    let [a, b] = [1, 2].map(|n| node(n, discover(n, 5)));
    with_running(&a, &b, async {
        authenticated(&a, 2).await;
        let data = pattern(a.max_message_size());
        assert!(data.len() > 18_000);
        let send = async {
            for _ in 0..COUNT {
                a.send(addr(2), &data).await.unwrap();
            }
        };
        let receive = async {
            for i in 0..COUNT {
                assert_eq!(b.receive().await.unwrap().payload, data, "message {i}");
            }
        };
        tokio::join!(send, receive);
        assert_eq!(b.transport().dropped_packets(), 0);
    })
    .await;
}

#[tokio::test]
async fn overload_is_counted_and_reliable_messages_survive_it() {
    let (mut a, b) = pair();
    a.set_pacing(Pacing {
        burst: 1000,
        packets_per_second: 1_000_000,
    });
    let (a, b) = (node(1, a), node(2, b));
    with_running(&a, &b, async {
        tokio::join!(authenticated(&a, 2), authenticated(&b, 1));
        // Doesn't let `b` run in between, so its queue overflows
        for _ in 0..40 {
            for _ in 0..16 {
                a.transport().send(addr(2), &[0; 1200]).await.unwrap();
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        a.send_reliable(addr(2), &pattern(18_000)).await.unwrap();
        assert_eq!(b.receive().await.unwrap().payload, pattern(18_000));
        assert!(b.transport().dropped_packets() > 0);
    })
    .await;
}

/// Robots of a group with certificates from the same authority.
fn group(number: u16, members: std::ops::RangeInclusive<u8>) -> Vec<MeshNode<UdpTransport>> {
    let authority = common::authority::Authority::new("UDP group");
    let robot = |n| {
        let security = authority.security(addr(n), n as u32);
        MeshNode::new(discover(n, number), config(), security).unwrap()
    };
    members.map(robot).collect()
}

#[tokio::test]
async fn group_finds_each_other_and_everyone_talks_to_everyone() {
    const COUNT: u8 = 5;
    let nodes = group(6, 1..=6);
    let everyone = async {
        all(nodes.iter().map(|node| async {
            for _ in 0..5 {
                while !matches!(node.next_event().await, PeerEvent::Authenticated(_)) {}
            }
        }))
        .await;
        let send = all(nodes.iter().map(|node| async {
            let from = node.local_address();
            for i in 0..COUNT {
                for other in nodes.iter().filter(|n| n.local_address() != from) {
                    let mut data = pattern(1 + i as usize * 1000);
                    data[0] = i;
                    let to = other.local_address();
                    node.send_reliable(to, &data).await.unwrap();
                }
            }
        }));
        let receive = all(nodes.iter().map(|node| async {
            let mut next = [0; 7];
            for _ in 0..5 * COUNT {
                let message = node.receive().await.unwrap();
                let next = &mut next[message.source.as_bytes()[0] as usize];
                assert_eq!(message.payload[0], *next, "lost, repeated or out of order");
                assert!(message.payload[1..] == pattern(1 + *next as usize * 1000)[1..]);
                *next += 1;
            }
        }));
        tokio::join!(send, receive);
        for node in &nodes {
            assert!(node.try_receive().is_none());
        }
    };
    tokio::select! {
        result = timeout(Duration::from_secs(30), everyone) => result.expect("timed out"),
        _ = all(nodes.iter().map(|n| n.run())) => unreachable!(),
    }
}

/// Wait for all futures.
async fn all<F: Future>(futures: impl Iterator<Item = F>) {
    let mut futures: Vec<_> = futures.map(Box::pin).collect();
    std::future::poll_fn(|cx| {
        futures.retain_mut(|f| f.as_mut().poll(cx).is_pending());
        match futures.is_empty() {
            true => std::task::Poll::Ready(()),
            false => std::task::Poll::Pending,
        }
    })
    .await
}

#[tokio::test]
async fn strangers_can_not_crowd_out_the_peers() {
    let (a, b) = pair();
    let target = b.socket_addr().unwrap();
    let (a, b) = (node(1, a), node(2, b));
    with_running(&a, &b, async {
        tokio::join!(authenticated(&a, 2), authenticated(&b, 1));
        // Many more invented addresses than anyone remembers
        let stranger = UdpSocket::bind(ANY_PORT).unwrap();
        for i in 0..500u16 {
            let [high, low] = i.to_be_bytes();
            let datagram = [b'R', b'3', 6, 9, 9, 9, 9, high, low, 1, 2, 3];
            stranger.send_to(&datagram, target).unwrap();
            if i % 50 == 0 {
                sleep(Duration::from_millis(5)).await;
            }
        }
        b.send_reliable(addr(1), b"still there?").await.unwrap();
        a.send_reliable(addr(2), b"yes").await.unwrap();
        assert_eq!(a.receive().await.unwrap().payload, b"still there?");
        assert_eq!(b.receive().await.unwrap().payload, b"yes");
        assert_eq!(b.active_peers().await.len(), 1);
    })
    .await;
}
