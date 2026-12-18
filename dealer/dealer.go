// FLAG FOR AUDIT: trusted-dealer key generation (frost-core share evaluation).

// Package dealer generates a t-of-n FROST key with a trusted dealer: one process
// draws the secret and hands out the shares. Use it for tests, development networks,
// or setups that already trust one party; otherwise use the distributed key generation
// in dkg/participant, where no party ever knows the whole key.
package dealer

import (
	"errors"
	"io"

	"github.com/logicvoid0x/frost-go/dkg/secret"
	"github.com/logicvoid0x/frost-go/group"
)

// Split shares secret over participants 1..n with threshold t = len(coeffs) + 1 and
// the higher coefficients a_1..a_{t−1}: s_i = f(i) (frost-core
// `SigningShare::from_coefficients`, as `split` computes it). It returns the shares and
// the commitments a_j·G (C_0 is the group key).
func Split(s group.Scalar, coeffs []group.Scalar, n uint32) ([]group.KeyShare, []group.Point, error) {
	t := uint32(len(coeffs) + 1)
	if t > n || n > group.MaxID {
		return nil, nil, errors.New("frost: need 1 <= t <= n <= 65535")
	}
	poly := append([]group.Scalar{s}, coeffs...)
	commits := secret.Commitments(poly)
	out := make([]group.KeyShare, 0, n)
	for id := uint32(1); id <= n; id++ {
		si, err := secret.EvalPolynomial(poly, id)
		if err != nil {
			return nil, nil, err
		}
		out = append(out, group.KeyShare{ID: id, Secret: si, VerifyingShare: group.MulBase(&si), GroupKey: commits[0], Threshold: t})
	}
	return out, commits, nil
}

// Generate draws a fresh t-of-n key from r (crypto/rand when nil). With evenY (the
// BIP-340 / Taproot convention) every coefficient is negated when the group key has
// odd y, so the group key and the shares come out already normalized.
func Generate(r io.Reader, n, t uint32, evenY bool) (groupKey group.Point, shares []group.KeyShare, err error) {
	if t == 0 || t > n || n > group.MaxID {
		return group.Point{}, nil, errors.New("frost: need 1 <= t <= n <= 65535")
	}
	poly := make([]group.Scalar, t)
	for j := range poly {
		if poly[j], err = secret.RandomScalar(r); err != nil {
			return group.Point{}, nil, err
		}
	}
	defer clear(poly)
	gk, err := group.SerializePoint(group.MulBase(&poly[0]))
	if err != nil {
		return group.Point{}, nil, err
	}
	if evenY && gk[0] == 0x03 {
		for j := range poly {
			poly[j].Negate()
		}
	}
	shares, commits, err := Split(poly[0], poly[1:], n)
	if err != nil {
		return group.Point{}, nil, err
	}
	return commits[0], shares, nil
}
