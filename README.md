# r3l1nk-client
R3L1nk is a peer-to-peer communication library for robots in direct range of each other.
Messages are not relayed between peers.

## Quick start

Two programs that find each other and say hello, on one computer or in the same network:

```sh
cargo new hello-robot && cd hello-robot
cargo add r3l1nk-client --features udp,std
cargo add tokio --features macros,rt,time
```

Paste this into `src/main.rs`:

```rust,no_run
use std::time::Duration;

use r3l1nk_client::prelude::*;
use r3l1nk_client::transport::udp::{Discovery, UdpTransport};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let name = std::env::args().nth(1).expect("usage: cargo run -- <name>");
    // Every robot needs its own address of up to 16 bytes, so here the name will do
    let address = PeerAddress::new(name.as_bytes()).expect("name is too long");
    let transport = UdpTransport::discover(address, Discovery::default())?;
    // Trusts everyone in the network! See "Security" below before you use this on a robot.
    let node = MeshNode::new_insecure(transport, MeshNodeConfig::default());

    let say_hello = async {
        loop {
            if let Err(e) = node.broadcast(format!("Hello from {name}!").as_bytes()).await {
                eprintln!("Failed to send: {e}");
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    };
    let listen = async {
        while let Ok(message) = node.receive().await {
            println!("{}", String::from_utf8_lossy(&message.payload));
        }
    };
    // `run` does the work in the background: it finds peers and receives messages
    tokio::join!(node.run(), say_hello, listen);
    Ok(())
}
```

Then start it in two terminals, and each prints the greetings of the other:

```sh
cargo run -- alice
cargo run -- bob
```

To authenticate and encrypt, give each robot a certificate and use `MeshNode::new` instead, as in
[`examples/ping_pong.rs`](examples/ping_pong.rs).

## Examples

- `cargo run --example ping_pong`: two robots authenticate and exchange messages, on a desktop
  without any hardware.
- `cargo run --example clock_sync`: two robots measure how far their clocks are apart, over UDP.
- [`examples/esp32`](examples/esp32): robots that find each other over ESP-NOW.

## Messages

- `send` and `broadcast` are best effort. `send_reliable` repeats a message until the peer confirms
  that it has it, and delivers it once.
- `send_with` and its siblings take a priority. Urgent messages, like an emergency stop, overtake
  others that the receiver has not read yet.
- `send_typed`, `send_reliable_typed` and `broadcast_typed` send your own types:

  ```rust,no_run
  use r3l1nk_client::prelude::*;
  use serde::{Deserialize, Serialize};

  #[derive(Serialize, Deserialize)]
  struct Drive {
      left: f32,
      right: f32,
  }

  impl Message for Drive {
      const CHANNEL: Channel = 1; // Different for every type
  }

  async fn follow<T: Transport>(node: &MeshNode<T>, peer: PeerAddress) -> Result<()> {
      node.send_reliable_typed(peer, &Drive { left: 0.5, right: 0.5 }).await?;
      let order = node.receive_typed::<Drive>().await?; // Leaves other types in the queue
      println!("{:?}: {} {}", order.source, order.value.left, order.value.right);
      Ok(())
  }
  ```
- If the application reads too slowly, the oldest unconfirmed messages are dropped. Set
  `max_message_age_ms` to also drop outdated ones.
- `next_event` tells when a peer appears, goes offline, is authenticated or is rejected.

## Transports

- ESP-NOW between ESP32 chips: feature `esp-idf`.
- UDP between computers in a local network: feature `udp`, on a desktop together with `std`.
  `UdpTransport::discover` finds peers by itself. Where multicast is blocked, use
  `UdpTransport::bind` with their addresses.
- Others: implement the `Transport` trait.

## Security

Nodes created with `MeshNode::new` authenticate each other with X.509 certificates
(ML-DSA-44), agree on keys with ML-KEM-768, and encrypt every packet with ChaCha20-Poly1305.
Nodes created with `MeshNode::new_insecure` trust everyone in range.

On small microcontrollers, enable the `low-memory` feature: handshakes then need as little as 58 KB of stack
instead of 132 KB.
See the documentation of the `security` module.

`examples/esp32` is a complete program for ESP32 chips, including a script that issues a
certificate for each robot.

`tests/fixtures/generate.sh` shows how to issue certificates with OpenSSL 3.5 or newer. Each
certificate names the robot's radio address, e.g. `subjectAltName=URI:r3l1nk:a1b2c3d4e5f6`.
The keys in `tests/fixtures` are public: never use them on a robot.

## Development

`cargo test` runs everything, including the integration tests in `tests/` and the code above.
[DEVELOPMENT.md](DEVELOPMENT.md) explains how to publish a new version.
