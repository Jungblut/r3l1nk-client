.PHONY: build release test clean fmt lint check doc

# Build in debug mode
build:
	cargo build

# Build in release mode
release:
	cargo build --release

# Run tests
test:
	cargo test --lib --features mock

# Clean build artifacts
clean:
	cargo clean

# Format code
fmt:
	cargo fmt

# Run clippy linter
lint:
	cargo clippy --features mock -- -D warnings

# Check compilation without building
check:
	cargo check

# Generate documentation
doc:
	cargo doc --open

