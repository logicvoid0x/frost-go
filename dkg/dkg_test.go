package dkg_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/logicvoid0x/frost-go/dkg"
	"github.com/logicvoid0x/frost-go/dkg/secret"
	"github.com/logicvoid0x/frost-go/group"
)

const domain = dkg.Domain("frost-go-test")

func rnd(t *testing.T) group.Scalar {
	t.Helper()
	s, err := secret.RandomScalar(nil)
	require.NoError(t, err)
	return s
}

func TestDomainLabels(t *testing.T) {
	require.Equal(t, "Keystone/dleq", dkg.Domain("Keystone").DLEQTag())
	require.Equal(t, "Keystone/dkg-share", dkg.Domain("Keystone").ShareKeyInfo())
}

func TestProofOfKnowledgeWithContext(t *testing.T) {
	ctx := dkg.PoKContext("chain-1", 1)
	for i := 0; i < 20; i++ {
		a0 := rnd(t)
		proof, err := secret.ProofOfKnowledge(nil, ctx, 3, a0)
		require.NoError(t, err)
		c0 := group.MulBase(&a0)
		require.True(t, dkg.VerifyProofOfKnowledge(ctx, 3, c0, proof))
		require.False(t, dkg.VerifyProofOfKnowledge(ctx, 2, c0, proof), "bound to the dealer")
		require.False(t, dkg.VerifyProofOfKnowledge(dkg.PoKContext("chain-1", 2), 3, c0, proof), "bound to the session")
		require.False(t, dkg.VerifyProofOfKnowledge(dkg.PoKContext("chain-2", 1), 3, c0, proof), "bound to the prefix")
		other := rnd(t)
		require.False(t, dkg.VerifyProofOfKnowledge(ctx, 3, group.MulBase(&other), proof), "rogue key")
	}
}

func TestVerifyCommitment(t *testing.T) {
	ctx := dkg.PoKContext("chain-1", 7)
	poly, err := secret.NewPolynomial(nil, 3)
	require.NoError(t, err)
	proof, err := secret.ProofOfKnowledge(nil, ctx, 4, poly[0])
	require.NoError(t, err)
	c := dkg.Commitment{Coefficients: secret.Commitments(poly), Proof: proof}
	require.NoError(t, dkg.VerifyCommitment(ctx, 4, 3, c))
	require.ErrorIs(t, dkg.VerifyCommitment(ctx, 4, 2, c), dkg.ErrBadCommitment)
	require.ErrorIs(t, dkg.VerifyCommitment(ctx, 5, 3, c), dkg.ErrBadCommitment)
	for x := uint32(1); x <= 6; x++ {
		s, err := secret.EvalPolynomial(poly, x)
		require.NoError(t, err)
		require.True(t, dkg.CheckShare(s, c.Coefficients, x))
		require.False(t, dkg.CheckShare(s, c.Coefficients, x+1))
	}
}

func TestDLEQAndShareEncryption(t *testing.T) {
	xr, xd := rnd(t), rnd(t) // recipient and dealer encryption keys
	ar, ad := group.MulBase(&xr), group.MulBase(&xd)

	// The dealer encrypts to the recipient with ECDH(xd, A_r).
	share := rnd(t)
	aad := dkg.ShareAD(1, 2, 3)
	key, err := dkg.ShareKey(domain, dkg.ECDH(&xd, ar), aad)
	require.NoError(t, err)
	ct, err := secret.SealShare(nil, key, aad, share)
	require.NoError(t, err)
	require.Len(t, ct, dkg.ShareCiphertextLen)

	// The recipient reveals S = xr·A_d with a DLEQ proof; anyone can then decrypt.
	s, proof, err := secret.ProveDLEQ(nil, domain, xr, ad)
	require.NoError(t, err)
	require.True(t, dkg.VerifyDLEQ(domain, ar, ad, s, proof))
	k2, err := dkg.ShareKey(domain, s, aad)
	require.NoError(t, err)
	got, err := dkg.OpenShare(k2, aad, ct)
	require.NoError(t, err)
	require.True(t, got.Equals(&share))

	// Wrong statement, tampered proof, wrong associated data, other domain.
	require.False(t, dkg.VerifyDLEQ(domain, ad, ar, s, proof))
	bad := append([]byte{}, proof...)
	bad[63] ^= 1
	require.False(t, dkg.VerifyDLEQ(domain, ar, ad, s, bad))
	_, err = dkg.OpenShare(k2, dkg.ShareAD(1, 2, 4), ct)
	require.Error(t, err)
	other := rnd(t)
	require.False(t, dkg.VerifyDLEQ(domain, ar, ad, dkg.ECDH(&other, ad), proof), "a false ECDH secret does not verify")
	require.False(t, dkg.VerifyDLEQ(dkg.Domain("other-app"), ar, ad, s, proof), "bound to the domain")
	k3, err := dkg.ShareKey(dkg.Domain("other-app"), s, aad)
	require.NoError(t, err)
	_, err = dkg.OpenShare(k3, aad, ct)
	require.Error(t, err, "share keys are bound to the domain")
}

// TestResolveComplaint covers every outcome: a bad share blames the dealer, a good one
// the complainer, a missing or undecryptable one the dealer, and a bad proof is
// rejected.
func TestResolveComplaint(t *testing.T) {
	const session = 9
	const dealerID, recipientID = 2, 5
	xd, xr := rnd(t), rnd(t)
	dk, rk := group.MulBase(&xd), group.MulBase(&xr)
	poly, err := secret.NewPolynomial(nil, 2)
	require.NoError(t, err)
	com := dkg.Commitment{Coefficients: secret.Commitments(poly)}
	seal := func(share group.Scalar) []byte {
		ad := dkg.ShareAD(session, dealerID, recipientID)
		key, err := dkg.ShareKey(domain, dkg.ECDH(&xd, rk), ad)
		require.NoError(t, err)
		ct, err := secret.SealShare(nil, key, ad, share)
		require.NoError(t, err)
		return ct
	}
	s, proof, err := secret.ProveDLEQ(nil, domain, xr, dk)
	require.NoError(t, err)
	c := dkg.Complaint{Dealer: dealerID, Complainer: recipientID, Secret: s, Proof: proof}

	good, err := secret.EvalPolynomial(poly, recipientID)
	require.NoError(t, err)
	wrong := good
	var one group.Scalar
	one.SetInt(1)
	wrong.Add(&one)

	fault, err := dkg.ResolveComplaint(domain, session, rk, dk, com, seal(good), c)
	require.NoError(t, err)
	require.False(t, fault, "good share: the complainer lied")
	fault, err = dkg.ResolveComplaint(domain, session, rk, dk, com, seal(wrong), c)
	require.NoError(t, err)
	require.True(t, fault, "bad share: the dealer is at fault")
	fault, err = dkg.ResolveComplaint(domain, session, rk, dk, com, nil, c)
	require.NoError(t, err)
	require.True(t, fault, "no share: the dealer is at fault")
	garbage := seal(good)
	garbage[20] ^= 1
	fault, err = dkg.ResolveComplaint(domain, session, rk, dk, com, garbage, c)
	require.NoError(t, err)
	require.True(t, fault, "undecryptable share: the dealer is at fault")
	fault, err = dkg.ResolveComplaint(domain, session+1, rk, dk, com, seal(good), c)
	require.NoError(t, err)
	require.True(t, fault, "a ciphertext from another session does not decrypt")

	badProof := c
	badProof.Proof = append([]byte{}, proof...)
	badProof.Proof[0] ^= 1
	_, err = dkg.ResolveComplaint(domain, session, rk, dk, com, seal(good), badProof)
	require.ErrorIs(t, err, dkg.ErrInvalidComplaint)
}

func TestAggregateCommitments(t *testing.T) {
	sawNegated := false
	for i := 0; i < 16; i++ {
		var cs [][]group.Point
		var a0 group.Scalar
		for v := 0; v < 3; v++ {
			poly, err := secret.NewPolynomial(nil, 2)
			require.NoError(t, err)
			a0.Add(&poly[0])
			cs = append(cs, secret.Commitments(poly))
		}
		agg, err := dkg.AggregateCommitments(cs, 2, true)
		require.NoError(t, err)
		gk, err := group.SerializePoint(agg.GroupKey())
		require.NoError(t, err)
		require.Equal(t, byte(0x02), gk[0], "even y")
		if agg.Negated {
			sawNegated = true
			a0.Negate()
		}
		require.True(t, group.EqualPoints(group.MulBase(&a0), agg.GroupKey()))
		raw, err := dkg.AggregateCommitments(cs, 2, false)
		require.NoError(t, err)
		require.False(t, raw.Negated)
	}
	require.True(t, sawNegated, "no odd-y group key drawn")
	_, err := dkg.AggregateCommitments([][]group.Point{{group.MulBase(&group.Scalar{})}}, 2, true)
	require.Error(t, err)
}
