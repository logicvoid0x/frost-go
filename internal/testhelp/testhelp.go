// Package testhelp has helpers shared by frost-go's tests.
package testhelp

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/logicvoid0x/frost-go/group"
)

// Unhex decodes a hex string.
func Unhex(t testing.TB, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

// Scalar decodes a hex scalar.
func Scalar(t testing.TB, s string) group.Scalar {
	t.Helper()
	v, err := group.ParseScalar(Unhex(t, s))
	require.NoError(t, err)
	return v
}

// Point decodes a hex compressed point.
func Point(t testing.TB, s string) group.Point {
	t.Helper()
	p, err := group.ParsePoint(Unhex(t, s))
	require.NoError(t, err)
	return p
}

// Ser encodes a point as hex.
func Ser(t testing.TB, p group.Point) string {
	t.Helper()
	b, err := group.SerializePoint(p)
	require.NoError(t, err)
	return hex.EncodeToString(b[:])
}

// Hex encodes a scalar as hex.
func Hex(s group.Scalar) string {
	b := s.Bytes()
	return hex.EncodeToString(b[:])
}

// HexBytes encodes bytes as hex.
func HexBytes(b []byte) string { return hex.EncodeToString(b) }

// LoadJSON reads testdata/<path> at the repository root into v.
func LoadJSON(t testing.TB, path string, v any) {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	root := filepath.Join(filepath.Dir(file), "..", "..")
	bz, err := os.ReadFile(filepath.Join(root, "testdata", path))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(bz, v))
}

// FixedReader yields deterministic bytes derived from Seed (each pass over the seed is
// XORed with the pass number), for reproducible tests. It is not random.
type FixedReader struct {
	Seed []byte
	pos  int
}

// Read fills p from the cycled seed.
func (r *FixedReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.Seed[r.pos%len(r.Seed)] ^ byte(r.pos/len(r.Seed))
		r.pos++
	}
	return len(p), nil
}
