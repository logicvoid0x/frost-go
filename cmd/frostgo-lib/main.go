// Command frostgo-lib builds frost-go's static library, libfrostgo.a, from source with
// the Rust toolchain installed on this machine (Rust 1.85 or newer, with the target
// for the platform you build for). The Go packages link it through cgo.
//
// In a project that depends on frost-go:
//
//	go run github.com/logicvoid0x/frost-go/cmd/frostgo-lib@<version>
//	export CGO_LDFLAGS="-L<the directory it prints>"
//
// In a frost-go checkout, `make lib` builds it into internal/zf/lib/<goos>_<goarch>,
// where the package finds it without CGO_LDFLAGS.
//
// The Rust source is embedded in this command, so it works from the read-only Go
// module cache: it is written to a cache directory and built there with
// `cargo build --release --locked`, which downloads the pinned crates from crates.io.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"

	"github.com/logicvoid0x/frost-go/internal/zf/rust"
)

// targets maps a Go platform to the Rust target the library is built for.
var targets = map[string]string{
	"windows/amd64": "x86_64-pc-windows-gnu",
	"linux/amd64":   "x86_64-unknown-linux-gnu",
	"linux/arm64":   "aarch64-unknown-linux-gnu",
}

func main() {
	goos := flag.String("goos", runtime.GOOS, "target operating system (as GOOS)")
	goarch := flag.String("goarch", runtime.GOARCH, "target architecture (as GOARCH)")
	out := flag.String("out", "", "directory to write libfrostgo.a to (default: a per-version directory in the user cache)")
	flag.Parse()
	if err := run(*goos, *goarch, *out); err != nil {
		fmt.Fprintln(os.Stderr, "frostgo-lib:", err)
		os.Exit(1)
	}
}

func run(goos, goarch, out string) error {
	plat := goos + "/" + goarch
	triple, ok := targets[plat]
	if !ok {
		return fmt.Errorf("unsupported platform %s (supported: windows/amd64, linux/amd64, linux/arm64)", plat)
	}
	if _, err := exec.LookPath("cargo"); err != nil {
		return errors.New("cargo not found: install Rust 1.85 or newer from https://rustup.rs")
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		return err
	}
	base := filepath.Join(cache, "frost-go")
	if out == "" {
		out = filepath.Join(base, version(), goos+"_"+goarch)
	}
	if out, err = filepath.Abs(out); err != nil {
		return err
	}

	src, err := writeSource(base)
	if err != nil {
		return fmt.Errorf("writing the Rust source: %w", err)
	}
	targetDir := filepath.Join(base, "target")
	cmd := exec.Command("cargo", "build", "--release", "--locked", "--target", triple,
		"--manifest-path", filepath.Join(src, "Cargo.toml"), "--target-dir", targetDir)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	fmt.Fprintf(os.Stderr, "building libfrostgo.a for %s (%s)\n", plat, triple)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("cargo build failed (%v); if the target is missing, run: rustup target add %s", err, triple)
	}

	built := filepath.Join(targetDir, triple, "release", "libfrostgo.a")
	if err := copyFile(built, filepath.Join(out, "libfrostgo.a")); err != nil {
		return err
	}
	dir := filepath.ToSlash(out)
	if strings.ContainsRune(dir, ' ') {
		dir = `'` + dir + `'`
	}
	fmt.Fprintf(os.Stderr, "wrote %s\n", filepath.Join(out, "libfrostgo.a"))
	fmt.Printf("CGO_LDFLAGS=-L%s\n", dir)
	return nil
}

// version is the frost-go module version this command was built from ("devel" in a
// checkout).
func version() string {
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return "devel"
}

// writeSource writes the embedded crate to base/src-<hash of its content>, once.
func writeSource(base string) (string, error) {
	h := sha256.New()
	err := fs.WalkDir(rust.Source, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := rust.Source.ReadFile(p)
		if err != nil {
			return err
		}
		fmt.Fprintf(h, "%s\x00%d\x00", p, len(b))
		h.Write(b)
		return nil
	})
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "src-"+hex.EncodeToString(h.Sum(nil))[:16])
	if _, err := os.Stat(filepath.Join(dir, "Cargo.toml")); err == nil {
		return dir, nil
	}
	if err := os.MkdirAll(base, 0o755); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(base, "src-tmp-")
	if err != nil {
		return "", err
	}
	err = fs.WalkDir(rust.Source, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		dst := filepath.Join(tmp, filepath.FromSlash(p))
		if d.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		b, err := rust.Source.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, b, 0o644)
	})
	if err != nil {
		_ = os.RemoveAll(tmp)
		return "", err
	}
	if err := os.Rename(tmp, dir); err != nil {
		_ = os.RemoveAll(tmp)
		if _, statErr := os.Stat(filepath.Join(dir, "Cargo.toml")); statErr == nil {
			return dir, nil // written concurrently by another run
		}
		return "", err
	}
	return dir, nil
}

func copyFile(from, to string) error {
	if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
		return err
	}
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(to), ".libfrostgo-*.a")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), to)
}
