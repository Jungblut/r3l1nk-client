//! Two robots find out how far their clocks are apart, over UDP on this computer.
//!
//! ```sh
//! cargo run --example clock_sync
//! ```
//!
//! This works like NTP. Bob sends a request at `t0` on his clock. Alice receives it at `t1`
//! and answers at `t2` on hers, and the answer arrives at `t3` on Bob's. If both directions
//! take equally long, Alice's clock is ahead by `((t1 - t0) + (t2 - t3)) / 2`. The error is at
//! most half the round trip, so Bob asks several times and trusts the fastest one.
//!
//! Use the result to compare sensor data or to move together. Don't use it for
//! `SecurityConfig::unix_time`: a peer could then make expired certificates look valid.
//!
//! Clocks also drift apart, typically by up to 0.1 ms per second, so real robots have to
//! repeat this regularly.

use std::error::Error;
use std::time::{Duration, Instant, UNIX_EPOCH};

use r3l1nk_client::prelude::*;
use r3l1nk_client::transport::udp::UdpTransport;
use serde::{Deserialize, Serialize};
use tokio::time::timeout;

type Node = MeshNode<UdpTransport>;

const ROUNDS: u32 = 20;
/// How far Alice's clock is ahead, which Bob has to find out.
const TRUE_OFFSET_US: i64 = 1_234_567;

// Public test certificates. Every real robot needs its own, with a secret key.
const CA: &[u8] = include_bytes!("../tests/fixtures/ca.crt.der");
const ALICE: (&[u8], &[u8]) = (
    include_bytes!("../tests/fixtures/robot1.crt.der"),
    include_bytes!("../tests/fixtures/robot1.key.der"),
);
const BOB: (&[u8], &[u8]) = (
    include_bytes!("../tests/fixtures/robot2.crt.der"),
    include_bytes!("../tests/fixtures/robot2.key.der"),
);

/// All times are in microseconds, on the clock of whoever measured them.
#[derive(Serialize, Deserialize)]
enum Message {
    Request { round: u32 },
    Answer { round: u32, t1: i64, t2: i64 },
}

/// A clock that started at an arbitrary time, like the uptime of a robot.
#[derive(Clone, Copy)]
struct Clock {
    start: Instant,
    offset_us: i64,
}

impl Clock {
    fn now(&self) -> i64 {
        self.start.elapsed().as_micros() as i64 + self.offset_us
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    // On separate computers, broadcast to the local network instead; see `UdpTransport`
    let (mut alice, mut bob) = (transport(ALICE)?, transport(BOB)?);
    alice.set_broadcast_to(&[bob.socket_addr()?]);
    bob.set_broadcast_to(&[alice.socket_addr()?]);
    let alice = robot(alice, "alice", ALICE)?;
    let bob = robot(bob, "bob", BOB)?;

    let start = Instant::now();
    let clock = |offset_us| Clock { start, offset_us };
    tokio::select! {
        result = synchronize(&bob, clock(0), alice.local_address()) => {
            let (offset, uncertainty) = result?;
            println!("Alice's clock is ahead by {offset} us, give or take {uncertainty} us");
            println!("The truth is {TRUE_OFFSET_US} us");
            if (offset - TRUE_OFFSET_US).abs() > uncertainty {
                return Err("the estimate is wrong".into());
            }
            Ok(())
        }
        result = answer(&alice, clock(TRUE_OFFSET_US)) => result,
        _ = alice.run() => Err("alice stopped".into()),
        _ = bob.run() => Err("bob stopped".into()),
    }
}

/// Open a UDP socket on a free port.
fn transport((certificate, key): (&[u8], &[u8])) -> Result<UdpTransport, Box<dyn Error>> {
    // The certificate says which address the robot has
    let address = NodeIdentity::from_der(certificate, key)?.address();
    Ok(UdpTransport::bind(address, "127.0.0.1:0", &[])?)
}

fn robot(
    transport: UdpTransport,
    name: &'static str,
    (certificate, key): (&[u8], &[u8]),
) -> Result<Node, Box<dyn Error>> {
    let security = SecurityConfig::new(
        NodeIdentity::from_der(certificate, key)?,
        TrustAnchor::from_der(CA)?,
        |buf| getrandom::fill(buf).expect("no random numbers"),
        || UNIX_EPOCH.elapsed().ok().map(|t| t.as_secs()),
    );
    let config = MeshNodeConfig::with_name(name);
    Ok(MeshNode::new(transport, config, security)?)
}

/// Measure how far the peer's clock is ahead. Returns that and the largest possible error.
async fn synchronize(
    node: &Node,
    clock: Clock,
    peer: PeerAddress,
) -> Result<(i64, i64), Box<dyn Error>> {
    let authenticated =
        async { while node.next_event().await != PeerEvent::Authenticated(peer) {} };
    timeout(Duration::from_secs(10), authenticated).await?;

    let mut best: Option<(i64, i64)> = None;
    for round in 0..ROUNDS {
        let request = postcard::to_allocvec(&Message::Request { round })?;
        let t0 = clock.now();
        // Not `send_reliable`: a repeated request would arrive late, so rather start over.
        // High priority, to wait for other messages as little as possible.
        node.send_with_priority(peer, &request, Priority::High)
            .await?;
        let answer = receive_answer(node, clock, peer, round);
        let Ok((t1, t2, t3)) = timeout(Duration::from_millis(200), answer).await else {
            continue; // Lost
        };
        let round_trip = (t3 - t0) - (t2 - t1);
        let offset = ((t1 - t0) + (t2 - t3)) / 2;
        // Rounded up, plus the resolution of the clocks
        let uncertainty = round_trip / 2 + 2;
        println!("Round {round}: {offset} us, round trip {round_trip} us");
        if best.is_none_or(|(_, best)| uncertainty < best) {
            best = Some((offset, uncertainty));
        }
    }
    best.ok_or_else(|| "no answers".into())
}

/// Wait for the answer of this round, and ignore late ones of previous rounds.
async fn receive_answer(
    node: &Node,
    clock: Clock,
    peer: PeerAddress,
    current: u32,
) -> (i64, i64, i64) {
    loop {
        let Ok(message) = node.receive().await else {
            continue;
        };
        let t3 = clock.now();
        if let Ok(Message::Answer { round, t1, t2 }) = postcard::from_bytes(&message.payload)
            && message.source == peer
            && round == current
        {
            return (t1, t2, t3);
        }
    }
}

/// Tell everyone who asks what time it is.
async fn answer(node: &Node, clock: Clock) -> Result<(), Box<dyn Error>> {
    loop {
        let message = node.receive().await?;
        let t1 = clock.now();
        if let Ok(Message::Request { round }) = postcard::from_bytes(&message.payload) {
            let t2 = clock.now();
            let answer = postcard::to_allocvec(&Message::Answer { round, t1, t2 })?;
            node.send_with_priority(message.source, &answer, Priority::High)
                .await?;
        }
    }
}
