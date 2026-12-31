//! Two robots authenticate each other, then play ping pong.
//!
//! Runs on a desktop, over an in-memory network:
//!
//! ```sh
//! cargo run --example ping_pong
//! ```
//!
//! On real robots only the transport and the certificates differ; see `examples/esp32`.

use std::error::Error;
use std::time::{Duration, Instant, UNIX_EPOCH};

use r3l1nk_client::prelude::*;
use r3l1nk_client::transport::mock::{MockNetwork, MockTransport};
use tokio::time::{sleep, timeout};

const ROUNDS: u32 = 5;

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

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let network = MockNetwork::new();
    let alice = robot(&network, "alice", ALICE)?;
    let bob = robot(&network, "bob", BOB)?;

    // `run` drives a node: it finds peers, authenticates them and receives messages.
    // It only returns when stopped, so the game decides when we are done.
    tokio::select! {
        result = ping(&alice, bob.local_address()) => result,
        result = pong(&bob) => result,
        _ = alice.run() => Err("alice stopped".into()),
        _ = bob.run() => Err("bob stopped".into()),
    }
}

/// Create a node from its certificate and private key.
fn robot(
    network: &MockNetwork,
    name: &'static str,
    (certificate, key): (&[u8], &[u8]),
) -> Result<MeshNode<MockTransport>, Box<dyn Error>> {
    let identity = NodeIdentity::from_der(certificate, key)?;
    // The certificate says which address the robot has
    let transport = network.join(identity.address());
    let security = SecurityConfig::new(
        identity,
        TrustAnchor::from_der(CA)?,
        |buf| getrandom::fill(buf).expect("no random numbers"),
        || UNIX_EPOCH.elapsed().ok().map(|t| t.as_secs()),
    );
    let config = MeshNodeConfig::with_name(name);
    Ok(MeshNode::new(transport, config, security)?)
}

/// Send pings and wait for each answer.
async fn ping(node: &MeshNode<MockTransport>, peer: PeerAddress) -> Result<(), Box<dyn Error>> {
    let start = Instant::now();
    while !node.is_authenticated(&peer).await {
        if start.elapsed() > Duration::from_secs(10) {
            return Err("peer did not authenticate".into());
        }
        sleep(Duration::from_millis(10)).await;
    }
    println!("Authenticated after {:.0?}", start.elapsed());

    for round in 1..=ROUNDS {
        let sent = Instant::now();
        node.send(peer, format!("ping {round}").as_bytes()).await?;

        // Delivery is best effort, so always limit how long you wait for an answer
        let reply = timeout(Duration::from_secs(1), node.receive()).await??;
        let text = String::from_utf8(reply.payload)?;
        if text != format!("pong {round}") {
            return Err(format!("unexpected answer: {text}").into());
        }
        println!("ping {round} -> {text} in {:.0?}", sent.elapsed());
    }
    Ok(())
}

/// Answer every ping.
async fn pong(node: &MeshNode<MockTransport>) -> Result<(), Box<dyn Error>> {
    loop {
        let message = node.receive().await?;
        let text = String::from_utf8_lossy(&message.payload);
        if let Some(round) = text.strip_prefix("ping ") {
            let answer = format!("pong {round}");
            node.send(message.source, answer.as_bytes()).await?;
        }
    }
}
