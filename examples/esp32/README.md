# ESP32 example

Robots find and authenticate each other over ESP-NOW, and say hello every two seconds.
You need at least two boards.

> **Not tested on hardware yet.** Two nodes completed a handshake in Espressif's ESP32
> emulator, using 65 KB of stack, but without Wi-Fi, which needs memory too.

## Setup

The project is configured for the original ESP32, e.g. an ESP32 NodeMCU or DevKitC. On Linux
or macOS:

```sh
cargo install espup ldproxy espflash
espup install
. ~/export-esp.sh        # in every new terminal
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
[a0, b1, c2, d3, e4, f5] says: hello #3 (-42 dBm)
```

## Other chips

Change `target` and `MCU` in `.cargo/config.toml`:

| Chip     | `target`                  | `MCU`     |
|----------|---------------------------|-----------|
| ESP32    | `xtensa-esp32-espidf`     | `esp32`   |
| ESP32-S3 | `xtensa-esp32s3-espidf`   | `esp32s3` |
| ESP32-C3 | `riscv32imc-esp-espidf`   | `esp32c3` |
| ESP32-C6 | `riscv32imac-esp-espidf`  | `esp32c6` |

The last two are RISC-V chips. For them, install the C compiler with
`espup install --esp-riscv-gcc`, and use this `rust-toolchain.toml`:

```toml
[toolchain]
# Some later versions (e.g. 2026-12-30) can't build std for ESP-IDF
channel = "nightly-2026-10-01"
components = ["rust-src", "rustfmt"] # esp-idf-sys needs rustfmt
```
