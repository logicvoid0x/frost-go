# frost-go. The Go packages link libfrostgo.a, built from source with the local Rust
# toolchain (Rust 1.85+), through cgo with zig cc as the C compiler (zig 0.15.x).
GO ?= go
ZIG ?= zig
HOST := $(shell $(GO) env GOOS)_$(shell $(GO) env GOARCH)
ZIG_TARGET_windows_amd64 := x86_64-windows-gnu
ZIG_TARGET_linux_amd64 := x86_64-linux-gnu
ZIG_TARGET_linux_arm64 := aarch64-linux-gnu
export CGO_ENABLED := 1
export CC := $(ZIG) cc -target $(ZIG_TARGET_$(HOST))

.PHONY: lib test lint rust-test

# Build internal/zf/lib/<goos>_<goarch>/libfrostgo.a for this machine.
lib:
	$(GO) run ./cmd/frostgo-lib -out internal/zf/lib/$(HOST)

# Go tests (all packages) and the Rust crate's own tests.
test: lib rust-test
	$(GO) test -count=1 ./...

lint:
	$(GO) vet ./...
	@out=$$(gofmt -l .); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

rust-test:
	cd internal/zf/rust && CARGO_TARGET_DIR=$(CURDIR)/build/zf-target cargo test --locked
