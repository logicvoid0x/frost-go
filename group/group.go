// FLAG FOR AUDIT: group element and scalar encodings (SEC 1 compressed points, 32-byte
// big-endian scalars, as in frost-secp256k1).

// Package group holds the secp256k1 types and encodings shared by frost-go's signing
// (sign) and key generation (dkg, dealer) packages, and the KeyShare that key generation
// produces and signing consumes. It is public and deterministic: no randomness, no I/O.
package group

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/btcec/v2"
)

// Point is a secp256k1 group element.
type Point = btcec.JacobianPoint

// Scalar is an integer modulo the group order.
type Scalar = btcec.ModNScalar

var (
	// ErrPoint is a malformed group element encoding.
	ErrPoint = errors.New("frost: malformed group element")
	// ErrIdentity is the identity element where a proper element is required.
	ErrIdentity = errors.New("frost: identity element")
	// ErrScalar is a malformed scalar encoding (wrong length or not below the order).
	ErrScalar = errors.New("frost: malformed scalar")
)

// MaxID is the largest participant identifier (frost-core identifiers are 16-bit).
const MaxID = 0xFFFF

// Identifier returns id as frost-core's 16-bit identifier; ids run from 1 to MaxID.
func Identifier(id uint32) (uint16, error) {
	if id == 0 || id > MaxID {
		return 0, fmt.Errorf("frost: identifier %d out of range 1..%d", id, MaxID)
	}
	return uint16(id), nil
}

// ParsePoint decodes a 33-byte compressed point (never the identity).
func ParsePoint(b []byte) (Point, error) {
	var p Point
	if len(b) != 33 {
		return p, ErrPoint
	}
	pk, err := btcec.ParsePubKey(b)
	if err != nil {
		return p, ErrPoint
	}
	pk.AsJacobian(&p)
	return p, nil
}

// SerializePoint encodes p as 33 bytes; the identity cannot be encoded.
func SerializePoint(p Point) ([33]byte, error) {
	var out [33]byte
	p.ToAffine()
	if IsIdentity(p) {
		return out, ErrIdentity
	}
	copy(out[:], btcec.NewPublicKey(&p.X, &p.Y).SerializeCompressed())
	return out, nil
}

// ParseScalar decodes a 32-byte big-endian scalar below the group order.
func ParseScalar(b []byte) (Scalar, error) {
	var s Scalar
	if len(b) != 32 || s.SetByteSlice(b) {
		return s, ErrScalar
	}
	return s, nil
}

// ScalarFromHash interprets a 32-byte digest as a big-endian integer modulo the order.
func ScalarFromHash(b [32]byte) Scalar {
	var s Scalar
	s.SetBytes(&b)
	return s
}

// IsIdentity reports whether p is the identity element.
func IsIdentity(p Point) bool {
	return p.Z.IsZero() || (p.X.IsZero() && p.Y.IsZero())
}

// NegPoint is −p.
func NegPoint(p Point) Point {
	p.ToAffine()
	p.Y.Normalize()
	p.Y.Negate(1).Normalize()
	return p
}

// AddPoints is a + b.
func AddPoints(a, b Point) Point {
	var r Point
	btcec.AddNonConst(&a, &b, &r)
	return r
}

// MulPoint is k·P. Variable time (FLAG FOR AUDIT where k is secret).
func MulPoint(k *Scalar, p Point) Point {
	var r Point
	btcec.ScalarMultNonConst(k, &p, &r)
	return r
}

// MulBase is k·G. Variable time; the decred library has no constant-time scalar
// multiplication (FLAG FOR AUDIT where k is secret).
func MulBase(k *Scalar) Point {
	var r Point
	btcec.ScalarBaseMultNonConst(k, &r)
	return r
}

// EqualPoints reports whether a and b are the same element.
func EqualPoints(a, b Point) bool {
	a.ToAffine()
	b.ToAffine()
	if IsIdentity(a) || IsIdentity(b) {
		return IsIdentity(a) && IsIdentity(b)
	}
	return a.X.Equals(&b.X) && a.Y.Equals(&b.Y)
}

// XOnly is the 32-byte x coordinate of p.
func XOnly(p Point) [32]byte {
	p.ToAffine()
	p.X.Normalize()
	return *p.X.Bytes()
}

// TaggedHash is the BIP-340 tagged hash SHA256(SHA256(tag) ‖ SHA256(tag) ‖ m).
func TaggedHash(tag string, m ...[]byte) [32]byte {
	th := sha256.Sum256([]byte(tag))
	h := sha256.New()
	h.Write(th[:])
	h.Write(th[:])
	for _, b := range m {
		h.Write(b)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// TapTweak is the BIP-341 tweak scalar t = H_TapTweak(x(P) ‖ root) as 32 bytes (root
// empty for a key-path-only output, as in BIP-86). Pass it to sign.NewKey.
func TapTweak(p Point, root []byte) []byte {
	x := XOnly(p)
	h := TaggedHash("TapTweak", x[:], root)
	return h[:]
}
