package sign_test

import (
	"bytes"
	"crypto/rand"
	"math/big"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/txscript/v2"
	"github.com/stretchr/testify/require"

	"github.com/logicvoid0x/frost-go/dealer"
	"github.com/logicvoid0x/frost-go/group"
	"github.com/logicvoid0x/frost-go/sign"
	"github.com/logicvoid0x/frost-go/sign/secret"
)

func randInt(t *testing.T, n int) int {
	t.Helper()
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	require.NoError(t, err)
	return int(v.Int64())
}

// TestRandomThresholdSigning: random 3-of-4 keys (both parities), random signer sets of
// size 3 and 4, untweaked, BIP-86 and script-root tweaks. Every share verifies, the
// aggregate is a valid BIP-340 signature for the BIP-341 output key (checked with
// btcd's independent implementation), and a tampered share is caught.
func TestRandomThresholdSigning(t *testing.T) {
	sawOddP, sawOddQ := false, false
	for iter := 0; iter < 60; iter++ {
		evenY := iter%2 == 0
		gp, shares, err := dealer.Generate(nil, 4, 3, evenY)
		require.NoError(t, err)
		gk, err := group.SerializePoint(gp)
		require.NoError(t, err)
		if gk[0] == 0x03 {
			sawOddP = true
		}
		require.False(t, evenY && gk[0] == 0x03, "evenY yields an even group key")
		pk, err := btcec.ParsePubKey(gk[:])
		require.NoError(t, err)

		var tweak []byte
		var want []byte // x(Q) per BIP-341
		switch iter % 3 {
		case 0:
			want = schnorr.SerializePubKey(pk)
		case 1:
			tweak = group.TapTweak(gp, nil)
			want = schnorr.SerializePubKey(txscript.ComputeTaprootKeyNoScript(pk))
		case 2:
			root := make([]byte, 32)
			_, _ = rand.Read(root)
			tweak = group.TapTweak(gp, root)
			want = schnorr.SerializePubKey(txscript.ComputeTaprootOutputKey(pk, root))
		}
		key, err := sign.NewKey(gk[:], tweak)
		require.NoError(t, err)
		x := key.XOnly()
		require.Equal(t, want, x[:])
		if tweak != nil {
			tw, err := group.ParseScalar(tweak)
			require.NoError(t, err)
			p := gp
			if gk[0] == 0x03 {
				p = group.NegPoint(p)
			}
			qb, _ := group.SerializePoint(group.AddPoints(p, group.MulBase(&tw)))
			if qb[0] == 0x03 {
				sawOddQ = true
			}
		}

		// Signer set: 3 or 4 of the 4 shares.
		ids := []uint32{1, 2, 3, 4}
		if iter%4 != 3 {
			drop := randInt(t, 4)
			ids = append(ids[:drop:drop], ids[drop+1:]...)
		}
		msg := make([]byte, 32)
		_, _ = rand.Read(msg)
		var cs []sign.Commitment
		nonces := map[uint32]secret.Nonces{}
		for _, id := range ids {
			n, err := secret.NewNonces(nil, shares[id-1].Secret)
			require.NoError(t, err)
			d, e, err := n.Commitment()
			require.NoError(t, err)
			c, err := sign.ParseCommitment(id, d[:], e[:])
			require.NoError(t, err)
			cs = append(cs, c)
			nonces[id] = n
		}
		sg, err := sign.NewSigning(key, msg, cs)
		require.NoError(t, err)
		var zs []group.Scalar
		for _, id := range ids {
			z, err := secret.Sign(sg, id, shares[id-1].Secret, nonces[id])
			require.NoError(t, err)
			require.True(t, sg.VerifyShares([]uint32{id}, []group.Point{shares[id-1].VerifyingShare}, z))
			// A share computed with the wrong secret fails verification.
			bad, err := secret.Sign(sg, id, shares[id%4].Secret, nonces[id])
			require.NoError(t, err)
			require.False(t, sg.VerifyShares([]uint32{id}, []group.Point{shares[id-1].VerifyingShare}, bad))
			zs = append(zs, z)
		}
		// Combined verification of two signers' summed shares.
		var z01 group.Scalar
		z01.Add(&zs[0]).Add(&zs[1])
		require.True(t, sg.VerifyShares(ids[:2], []group.Point{shares[ids[0]-1].VerifyingShare, shares[ids[1]-1].VerifyingShare}, z01))

		sig, err := sg.Aggregate(zs)
		require.NoError(t, err)
		require.True(t, sign.Verify(key, msg, sig))
		parsed, err := schnorr.ParseSignature(sig)
		require.NoError(t, err)
		xpk, err := schnorr.ParsePubKey(want)
		require.NoError(t, err)
		require.True(t, parsed.Verify(msg, xpk), "iter %d", iter)
		require.False(t, bytes.Equal(sig[:32], make([]byte, 32)))
	}
	require.True(t, sawOddP, "no odd-y group key drawn")
	require.True(t, sawOddQ, "no odd-y output key drawn")
}
