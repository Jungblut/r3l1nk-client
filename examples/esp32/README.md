# ESP32 example

Robots find and authenticate each other over ESP-NOW, and say hello every two seconds.
You need at least two boards.

> **Not tested on hardware yet.** The handshake needs about 136 KB of stack (measured on a
> PC), in one piece, plus up to about 100 KB of heap while it runs. That is tight next to
> Wi-Fi: expect to need a chip with 512 KB of SRAM or PSRAM. The original ESP32 is
> unlikely to work. The limit is the `ml-dsa` crate, not post-quantum cryptography as such.

## Setup

The project is configured for the ESP32-C3, which is the variant that has been compiled. On Linux or macOS:

```sh
cargo install ldproxy espflash
```

You also need OpenSSL 3.5 or newer, Python 3 and git. The first build downloads ESP-IDF
(several GB) into `.embuild`.

## Build and flash

Repeat this for each board, with only that board connected:

```sh
espflash board-info                          # prints the MAC address
./issue-certificate.sh a0:b1:c2:d3:e4:f5     # with that address
cargo run --release                          # builds, flashes and shows the log
```

Each board gets its own certificate, so each needs its own build. All of them are issued by
the CA in `certs/`, which is created on the first run. Don't lose or publish `certs/ca.key`.

Once two boards are running, their logs show:

```text
Authenticated PeerAddress { ... }
Said hello #3 to 1 robots
[a0, b1, c2, d3, e4, f5] says: hello #3
```

## Other chips

Change `target` and `MCU` in `.cargo/config.toml`:

| Chip     | `target`                  | `MCU`     |
|----------|---------------------------|-----------|
| ESP32-C3 | `riscv32imc-esp-espidf`   | `esp32c3` |
| ESP32-C6 | `riscv32imac-esp-espidf`  | `esp32c6` |
| ESP32-S3 | `xtensa-esp32s3-espidf`   | `esp32s3` |
| ESP32    | `xtensa-esp32-espidf`     | `esp32`   |

The last two need Espressif's Rust: run `cargo install espup && espup install`, and set
`channel = "esp"` in `rust-toolchain.toml`.
