// Package rust embeds the source of the frost-go Rust crate (a C ABI over the Zcash
// Foundation FROST crates), so cmd/frostgo-lib can build the static library from a
// read-only Go module cache.
package rust

import "embed"

// Source holds Cargo.toml, Cargo.lock and src/.
//
//go:embed Cargo.toml Cargo.lock src
var Source embed.FS
