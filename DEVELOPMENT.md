# Development

## Everyday commands

| Command      | What it does                                              |
|--------------|-----------------------------------------------------------|
| `make test`  | All unit, integration and documentation tests             |
| `make lint`  | Clippy, with warnings as errors                           |
| `make fmt`   | Format the code                                           |
| `make ci`    | Everything CI checks, except building the ESP32 example   |

The ESP32 example needs Espressif's toolchain, see [its README](examples/esp32/README.md). CI
builds it on every push, so let CI pass before a release.

## Publish a new version

### Once per computer

1. Sign in to [crates.io](https://crates.io) with GitHub, and confirm your email address in
   **Account Settings > Profile**.
2. Create a token in **Account Settings > API Tokens**, with the scopes `publish-new` and
   `publish-update`.
3. Run `cargo login` and paste the token. Never commit it or share it.

### Every time

1. Choose the version. While it starts with `0.`, increase the
   - **second number** if existing programs may need changes, or if robots with the old version
     no longer understand the new one (0.1.0 to 0.2.0),
   - **third number** for everything else (0.1.0 to 0.1.1).
2. Change it, and commit and push the result. Skip this for the very first release.

   ```sh
   make bump VERSION=0.2.0
   git commit -am "Release 0.2.0"
   git push
   ```
3. Wait until [CI](https://github.com/Jungblut/r3l1nk-client/actions) has passed, including the
   ESP32 example.
4. Run `make publish`. It repeats the checks, asks for confirmation, publishes to crates.io and
   pushes the tag `v0.2.0`. `make publish-check` does only the checks.
5. Look at [crates.io](https://crates.io/crates/r3l1nk-client) and
   [docs.rs](https://docs.rs/r3l1nk-client). The documentation appears after a few minutes.

### If something goes wrong

- **A published version is broken.** It can't be changed or deleted. Publish a fixed one, then run
  `cargo yank --version 0.2.0`, so that new projects don't use the broken one.
- **Published, but the tag is missing**, e.g. because the network failed. Don't publish again, just
  tag the released commit: `git tag -a v0.2.0 -m "Version 0.2.0" && git push origin v0.2.0`
- **The token has leaked.** Revoke it on crates.io at once, and create a new one.

## Compatibility between robots

Robots with different versions should understand each other. `packet_format_is_stable` in
`tests/wire.rs` fails if existing packets change. If that is on purpose, increase
`Envelope::VERSION`, and the second number of the crate's version.
