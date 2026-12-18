// FLAG FOR AUDIT: DKG secret operations: dealer polynomials, proofs of knowledge
// (frost-core, internal/zf), share encryption and DLEQ proofs for complaints.

// Package secret holds the DKG's secret operations: it draws randomness (crypto/rand
// by default) and handles polynomials and encryption keys, so it is kept apart from
// the public, deterministic dkg package. dkg/participant uses it to run one member.
package secret

import (
	"crypto/rand"
	"errors"
	"io"

	"github.com/logicvoid0x/frost-go/dkg"
	"github.com/logicvoid0x/frost-go/group"
	"github.com/logicvoid0x/frost-go/internal/zf"
)

func reader(r io.Reader) io.Reader {
	if r == nil {
		return rand.Reader
	}
	return r
}

// RandomScalar draws a uniformly random nonzero scalar from r (crypto/rand when nil),
// for example an encryption key.
func RandomScalar(r io.Reader) (group.Scalar, error) {
	var b [32]byte
	for {
		if _, err := io.ReadFull(reader(r), b[:]); err != nil {
			return group.Scalar{}, err
		}
		var s group.Scalar
		if s.SetBytes(&b) == 0 && !s.IsZero() {
			return s, nil
		}
	}
}

// NewPolynomial draws a dealer's t random coefficients a_0..a_{t−1}.
func NewPolynomial(r io.Reader, t uint32) ([]group.Scalar, error) {
	if t == 0 || t > group.MaxID {
		return nil, errors.New("dkg: threshold out of range")
	}
	poly := make([]group.Scalar, t)
	for j := range poly {
		s, err := RandomScalar(r)
		if err != nil {
			return nil, err
		}
		poly[j] = s
	}
	return poly, nil
}

// EvalPolynomial is f(x) by frost-core `SigningShare::from_coefficients`; x is an
// identifier (1..MaxID).
func EvalPolynomial(poly []group.Scalar, x uint32) (group.Scalar, error) {
	id, err := group.Identifier(x)
	if err != nil {
		return group.Scalar{}, err
	}
	coeffs := make([][32]byte, len(poly))
	for j := range poly {
		coeffs[j] = poly[j].Bytes()
	}
	b, err := zf.EvalPolynomial(coeffs, id)
	clear(coeffs)
	if err != nil {
		return group.Scalar{}, err
	}
	return group.ParseScalar(b[:])
}

// Commitments are a_j·G for each coefficient (C_0 first).
func Commitments(poly []group.Scalar) []group.Point {
	out := make([]group.Point, len(poly))
	for j := range poly {
		out[j] = group.MulBase(&poly[j])
	}
	return out
}

// pokRandom is the randomness handed to the proof-of-knowledge nonce: 32 bytes per
// draw, with room for frost-core's rejection sampling.
const pokRandom = 128

// ProofOfKnowledge proves knowledge of a_0 for C_0 = a_0·G (64 bytes: x-only R ‖ μ):
// frost-core `compute_proof_of_knowledge` with the challenge over ctx (k from
// frost-secp256k1-tr `generate_nonce`, R at even y, μ = k + a_0·c).
func ProofOfKnowledge(r io.Reader, ctx []byte, id uint32, a0 group.Scalar) ([]byte, error) {
	short, err := group.Identifier(id)
	if err != nil {
		return nil, err
	}
	rnd := make([]byte, pokRandom)
	if _, err := io.ReadFull(reader(r), rnd); err != nil {
		return nil, err
	}
	p, err := zf.ProveKnowledge(ctx, short, a0.Bytes(), rnd)
	if err != nil {
		return nil, err
	}
	return p[:], nil
}

// SealShare encrypts share for a recipient under key with a random nonce.
func SealShare(r io.Reader, key, ad []byte, share group.Scalar) ([]byte, error) {
	nonce := make([]byte, dkg.ShareNonceLen)
	if _, err := io.ReadFull(reader(r), nonce); err != nil {
		return nil, err
	}
	return dkg.SealShareWithNonce(key, ad, nonce, share)
}

// ProveDLEQ returns S = x·B and a proof c ‖ z that log_G(x·G) = log_B(S), with the
// challenge tag of domain d (dkg.VerifyDLEQ checks it).
func ProveDLEQ(r io.Reader, d dkg.Domain, x group.Scalar, b group.Point) (group.Point, []byte, error) {
	k, err := RandomScalar(r)
	if err != nil {
		return group.Point{}, nil, err
	}
	a := group.MulBase(&x)
	s := group.MulPoint(&x, b)
	c, err := dkg.DLEQChallenge(d, a, b, s, group.MulBase(&k), group.MulPoint(&k, b))
	if err != nil {
		return group.Point{}, nil, err
	}
	z := x
	z.Mul(&c).Add(&k)
	k.Zero()
	cb, zb := c.Bytes(), z.Bytes()
	return s, append(cb[:], zb[:]...), nil
}
