# r3l1nk-client
R3L1nk is a peer-to-peer communication library for robots in direct range of each other.
Messages are not relayed between peers.

`cargo test` runs everything, including the integration tests in `tests/`.

## Examples

- `cargo run --example ping_pong`: two robots authenticate and exchange messages, on a desktop
  without any hardware.
- `cargo run --example clock_sync`: two robots measure how far their clocks are apart, over UDP.
- [`examples/esp32`](examples/esp32): robots that find each other over ESP-NOW.

## Messages

- `send` and `broadcast` are best effort. `send_reliable` repeats a message until the peer confirms
  that it has it, and delivers it once.
- `send_with_priority` and its siblings let urgent messages, like an emergency stop, overtake
  others that the receiver has not read yet.
- If the application reads too slowly, the oldest unconfirmed messages are dropped. Set
  `max_message_age_ms` to also drop outdated ones.
- `next_event` tells when a peer appears, goes offline, is authenticated or is rejected.

## Transports

- ESP-NOW between ESP32 chips: feature `esp-idf`.
- UDP between computers in a local network: feature `udp`, on a desktop together with `std`.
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
