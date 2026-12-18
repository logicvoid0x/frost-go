package sign_test

import (
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/logicvoid0x/frost-go/dealer"
	"github.com/logicvoid0x/frost-go/group"
	th "github.com/logicvoid0x/frost-go/internal/testhelp"
	"github.com/logicvoid0x/frost-go/sign"
	"github.com/logicvoid0x/frost-go/sign/secret"
)

type signVectors struct {
	Config struct {
		MaxParticipants string `json:"MAX_PARTICIPANTS"`
	} `json:"config"`
	Inputs struct {
		GroupSecretKey    string   `json:"group_secret_key"`
		VerifyingKey      string   `json:"verifying_key_key"`
		Message           string   `json:"message"`
		Coefficients      []string `json:"share_polynomial_coefficients"`
		ParticipantShares []struct {
			Identifier uint32 `json:"identifier"`
			Share      string `json:"participant_share"`
		} `json:"participant_shares"`
	} `json:"inputs"`
	RoundOne struct {
		Outputs []struct {
			Identifier         uint32 `json:"identifier"`
			HidingRandomness   string `json:"hiding_nonce_randomness"`
			BindingRandomness  string `json:"binding_nonce_randomness"`
			HidingNonce        string `json:"hiding_nonce"`
			BindingNonce       string `json:"binding_nonce"`
			HidingCommitment   string `json:"hiding_nonce_commitment"`
			BindingCommitment  string `json:"binding_nonce_commitment"`
			BindingFactorInput string `json:"binding_factor_input"`
			BindingFactor      string `json:"binding_factor"`
		} `json:"outputs"`
	} `json:"round_one_outputs"`
	RoundTwo struct {
		Outputs []struct {
			Identifier uint32 `json:"identifier"`
			SigShare   string `json:"sig_share"`
		} `json:"outputs"`
	} `json:"round_two_outputs"`
	Final struct {
		Sig string `json:"sig"`
	} `json:"final_output"`
}

// TestSignVectors runs frost-core's check_sign_with_test_vectors through the ZF
// library: shares from the given coefficients, nonces from the given randomness,
// binding factors, signature shares and the aggregate signature.
func TestSignVectors(t *testing.T) {
	for _, file := range []string{"secp256k1-tr/vectors.json", "secp256k1-tr/vectors-big-identifier.json"} {
		t.Run(file, func(t *testing.T) {
			var v signVectors
			th.LoadJSON(t, file, &v)
			n, err := strconv.Atoi(v.Config.MaxParticipants)
			require.NoError(t, err)

			// Key generation: split the group secret with the given coefficients.
			var coeffs []group.Scalar
			for _, c := range v.Inputs.Coefficients {
				coeffs = append(coeffs, th.Scalar(t, c))
			}
			shares, commits, err := dealer.Split(th.Scalar(t, v.Inputs.GroupSecretKey), coeffs, uint32(n))
			require.NoError(t, err)
			require.Equal(t, v.Inputs.VerifyingKey, th.Ser(t, commits[0]))
			byID := map[uint32]group.KeyShare{}
			for _, s := range shares {
				require.NoError(t, s.Check())
				byID[s.ID] = s
			}
			for _, ps := range v.Inputs.ParticipantShares {
				require.Equal(t, ps.Share, th.Hex(byID[ps.Identifier].Secret), "share %d", ps.Identifier)
			}

			key, err := sign.NewKey(th.Unhex(t, v.Inputs.VerifyingKey), nil)
			require.NoError(t, err)
			msg := th.Unhex(t, v.Inputs.Message)

			// Round one: nonces from the given randomness, commitments.
			nonces := map[uint32]secret.Nonces{}
			var cs []sign.Commitment
			for _, o := range v.RoundOne.Outputs {
				share := byID[o.Identifier].Secret
				var hr, br [32]byte
				copy(hr[:], th.Unhex(t, o.HidingRandomness))
				copy(br[:], th.Unhex(t, o.BindingRandomness))
				n := secret.Nonces{Hiding: secret.NonceGenerate(hr, share), Binding: secret.NonceGenerate(br, share)}
				require.Equal(t, o.HidingNonce, th.Hex(n.Hiding))
				require.Equal(t, o.BindingNonce, th.Hex(n.Binding))
				d, e, err := n.Commitment()
				require.NoError(t, err)
				require.Equal(t, o.HidingCommitment, th.HexBytes(d[:]))
				require.Equal(t, o.BindingCommitment, th.HexBytes(e[:]))
				c, err := sign.ParseCommitment(o.Identifier, d[:], e[:])
				require.NoError(t, err)
				cs = append(cs, c)
				nonces[o.Identifier] = n
			}
			sg, err := sign.NewSigning(key, msg, cs)
			require.NoError(t, err)
			for _, o := range v.RoundOne.Outputs {
				in, err := sg.BindingFactorInput(o.Identifier)
				require.NoError(t, err)
				require.Equal(t, o.BindingFactorInput, th.HexBytes(in))
				rho, err := sg.BindingFactor(o.Identifier)
				require.NoError(t, err)
				require.Equal(t, o.BindingFactor, th.Hex(rho))
			}

			// Round two: shares, per-signer verification, aggregation.
			var zs []group.Scalar
			for _, o := range v.RoundTwo.Outputs {
				s := byID[o.Identifier]
				z, err := secret.Sign(sg, o.Identifier, s.Secret, nonces[o.Identifier])
				require.NoError(t, err)
				require.Equal(t, o.SigShare, th.Hex(z), "share of %d", o.Identifier)
				require.True(t, sg.VerifyShares([]uint32{o.Identifier}, []group.Point{s.VerifyingShare}, z))
				var bad group.Scalar
				bad.SetInt(1)
				bad.Add(&z)
				require.False(t, sg.VerifyShares([]uint32{o.Identifier}, []group.Point{s.VerifyingShare}, bad))
				zs = append(zs, z)
			}
			sig, err := sg.Aggregate(zs)
			require.NoError(t, err)
			require.Equal(t, v.Final.Sig, th.HexBytes(sig))
			require.True(t, sign.Verify(key, msg, sig))
			sig[len(sig)-1] ^= 1
			require.False(t, sign.Verify(key, msg, sig))
		})
	}
}
