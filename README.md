# r3l1nk-client
R3L1nk is a peer-to-peer communication library for robots in direct range of each other.
Messages are not relayed between peers.

`cargo test` runs everything, including the integration tests in `tests/`.

## Examples

- `cargo run --example ping_pong`: two robots authenticate and exchange messages, on a desktop
  without any hardware.
- [`examples/esp32`](examples/esp32): robots that find each other over ESP-NOW.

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
