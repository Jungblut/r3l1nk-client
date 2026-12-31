.PHONY: build release test clean fmt lint check doc ci bump publish-check publish

# Build in debug mode
build:
	cargo build

# Build in release mode
release:
	cargo build --release

# Run tests
test:
	cargo test

# Clean build artifacts
clean:
	cargo clean

# Format code
fmt:
	cargo fmt

# Run clippy linter
lint:
	cargo clippy --all-targets -- -D warnings

# Check compilation without building
check:
	cargo check

# Generate documentation
doc:
	cargo doc --open

# Everything that CI checks, except the ESP32 example
ci:
	cargo fmt --all -- --check
	cargo clippy --locked --all-targets -- -D warnings
	cargo clippy --locked --all-targets --features low-memory -- -D warnings
	cargo test --locked
	cargo test --locked --features low-memory
	cargo run --locked --example ping_pong
	cargo run --locked --example clock_sync
	RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --features mock,std,udp

# How to release: see DEVELOPMENT.md
CURRENT = $(shell sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)

# Change the version, e.g. `make bump VERSION=0.2.0`. Commit the result yourself.
bump:
	@echo "$(VERSION)" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+$$' || { echo "usage: make bump VERSION=1.2.3"; exit 1; }
	sed -i.bak '1,/^version = /s/^version = .*/version = "$(VERSION)"/' Cargo.toml && rm Cargo.toml.bak
	cargo update --workspace
	cd examples/esp32 && cargo +stable update r3l1nk-client
	@git diff --stat

# Check that the current commit can be released, without publishing anything
publish-check:
	@test -z "$$(git status --porcelain)" || { echo "There are uncommitted changes"; exit 1; }
	@test "$$(git branch --show-current)" = main || { echo "Not on main"; exit 1; }
	@git fetch --quiet --tags origin
	@test "$$(git rev-parse HEAD)" = "$$(git rev-parse origin/main)" || { echo "main differs from GitHub"; exit 1; }
	@! git rev-parse --quiet --verify "refs/tags/v$(CURRENT)" >/dev/null || { echo "v$(CURRENT) is already released, use make bump"; exit 1; }
	$(MAKE) ci
	cargo publish --locked --dry-run
	@echo "Version $(CURRENT) is ready. Check that CI has passed on GitHub too, then: make publish"

# Publish to crates.io and tag the commit. This can't be undone!
publish: publish-check
	@printf "Publish version $(CURRENT) to crates.io for good? Type the version to confirm: "; \
		read answer; test "$$answer" = "$(CURRENT)" || { echo "Cancelled"; exit 1; }
	cargo publish --locked
	git tag -a "v$(CURRENT)" -m "Version $(CURRENT)"
	git push origin "v$(CURRENT)"
