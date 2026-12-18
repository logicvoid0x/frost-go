package dkg_test

import (
	"encoding/hex"
	"encoding/json"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/logicvoid0x/frost-go/dkg"
	"github.com/logicvoid0x/frost-go/dkg/secret"
	"github.com/logicvoid0x/frost-go/group"
	th "github.com/logicvoid0x/frost-go/internal/testhelp"
	"github.com/logicvoid0x/frost-go/sign"
)

type dkgParticipant struct {
	Identifier     uint32            `json:"identifier"`
	SigningKey     string            `json:"signing_key"`
	Coefficient    string            `json:"coefficient"`
	VSSCommitments []string          `json:"vss_commitments"`
	Proof          string            `json:"proof_of_knowledge"`
	SigningShares  map[string]string `json:"signing_shares"`
	VerifyingShare string            `json:"verifying_share"`
	SigningShare   string            `json:"signing_share"`
}

// TestDKGVectors runs frost-core's check_dkg_keygen: each participant checks the
// others' proofs of knowledge and shares, and derives its signing share, verifying
// share and the group key. For the Taproot suite, part3 applies post_dkg (even y,
// then the BIP-86 tweak t0 = H_TapTweak(x(P))), so the expected values are tweaked.
func TestDKGVectors(t *testing.T) {
	var raw struct {
		Inputs map[string]json.RawMessage `json:"inputs"`
	}
	th.LoadJSON(t, "secp256k1-tr/vectors_dkg.json", &raw)
	var vk string
	require.NoError(t, json.Unmarshal(raw.Inputs["verifying_key"], &vk))
	parts := map[uint32]dkgParticipant{}
	for k, m := range raw.Inputs {
		if k == "verifying_key" {
			continue
		}
		var p dkgParticipant
		require.NoError(t, json.Unmarshal(m, &p))
		parts[p.Identifier] = p
	}
	require.Len(t, parts, 3)
	commits := map[uint32][]group.Point{}
	for id, p := range parts {
		cs := secret.Commitments([]group.Scalar{th.Scalar(t, p.SigningKey), th.Scalar(t, p.Coefficient)})
		for j, c := range p.VSSCommitments {
			require.Equal(t, c, th.Ser(t, cs[j]))
		}
		commits[id] = cs
	}
	var gp group.Point
	for id := uint32(1); id <= 3; id++ {
		gp = group.AddPoints(gp, commits[id][0])
	}
	for id := uint32(1); id <= 3; id++ {
		p := parts[id]
		s, err := secret.EvalPolynomial([]group.Scalar{th.Scalar(t, p.SigningKey), th.Scalar(t, p.Coefficient)}, id)
		require.NoError(t, err)
		for other := uint32(1); other <= 3; other++ {
			if other == id {
				continue
			}
			proof := th.Unhex(t, parts[other].Proof)
			require.True(t, dkg.VerifyProofOfKnowledge(nil, other, commits[other][0], proof))
			require.False(t, dkg.VerifyProofOfKnowledge(nil, id, commits[other][0], proof))
			require.NoError(t, dkg.VerifyCommitment(nil, other, 2, dkg.Commitment{Coefficients: commits[other], Proof: proof}))
			f := th.Scalar(t, p.SigningShares[strconv.Itoa(int(other))])
			require.True(t, dkg.CheckShare(f, commits[other], id))
			s.Add(&f)
		}
		gk, err := group.SerializePoint(gp)
		require.NoError(t, err)
		// post_dkg: P' = g_P·P, t0 = H_TapTweak(x(P)), share g_P·s + t0, key P' + t0·G.
		pp := gp
		if gk[0] == 0x03 {
			s.Negate()
			pp = group.NegPoint(pp)
		}
		t0b := group.TapTweak(gp, nil)
		t0, err := group.ParseScalar(t0b)
		require.NoError(t, err)
		s.Add(&t0)
		require.Equal(t, vk, th.Ser(t, group.AddPoints(pp, group.MulBase(&t0))))
		// The library's key for (P, t0) is the same x-only key.
		key, err := sign.NewKey(gk[:], t0b)
		require.NoError(t, err)
		x := key.XOnly()
		require.Equal(t, vk[2:], hex.EncodeToString(x[:]))
		require.Equal(t, p.SigningShare, th.Hex(s))
		require.Equal(t, p.VerifyingShare, th.Ser(t, group.MulBase(&s)))
	}
}
