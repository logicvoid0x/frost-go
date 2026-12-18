package keystore_test

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/logicvoid0x/frost-go/dealer"
	"github.com/logicvoid0x/frost-go/group"
	"github.com/logicvoid0x/frost-go/keystore"
)

func TestSealOpen(t *testing.T) {
	e, err := keystore.Seal([]byte("pw"), []byte("hello"), []byte("ad"))
	require.NoError(t, err)
	pt, err := keystore.Open([]byte("pw"), e, []byte("ad"))
	require.NoError(t, err)
	require.Equal(t, "hello", string(pt))

	_, err = keystore.Open([]byte("wrong"), e, []byte("ad"))
	require.ErrorIs(t, err, keystore.ErrDecrypt)
	_, err = keystore.Open([]byte("pw"), e, []byte("other"))
	require.ErrorIs(t, err, keystore.ErrDecrypt)
	e.Ciphertext[0] ^= 1
	_, err = keystore.Open([]byte("pw"), e, []byte("ad"))
	require.ErrorIs(t, err, keystore.ErrDecrypt)
}

func TestSharesFile(t *testing.T) {
	gp, shares, err := dealer.Generate(nil, 4, 3, true)
	require.NoError(t, err)
	gk, err := group.SerializePoint(gp)
	require.NoError(t, err)
	st, err := keystore.FromKeyShare(shares[1])
	require.NoError(t, err)
	in := keystore.Shares{Epoch: 1, GroupKey: gk[:], N: 4, T: 3, Shares: []keystore.Share{st}}

	path := filepath.Join(t.TempDir(), "epoch_1", "shares.json")
	ad := keystore.SharesAD("myapp", 1)
	require.Equal(t, "myapp/shares/epoch_1", string(ad))
	require.NoError(t, keystore.WriteShares(path, []byte("pw"), in, ad))
	out, err := keystore.ReadShares(path, []byte("pw"), 1, ad)
	require.NoError(t, err)
	require.Equal(t, in, out)

	ks, err := out.Shares[0].KeyShare(out.GroupKey, out.T)
	require.NoError(t, err)
	require.Equal(t, shares[1].ID, ks.ID)
	require.True(t, ks.Secret.Equals(&shares[1].Secret))

	_, err = keystore.ReadShares(path, []byte("bad"), 1, ad)
	require.Error(t, err)
	_, err = keystore.ReadShares(path, []byte("pw"), 2, keystore.SharesAD("myapp", 2))
	require.Error(t, err, "bound to the epoch")
	_, err = keystore.ReadShares(path, []byte("pw"), 1, keystore.SharesAD("other", 1))
	require.Error(t, err, "bound to the application")

	bad := out.Shares[0]
	other := shares[2].Secret.Bytes()
	bad.Secret = other[:]
	_, err = bad.KeyShare(out.GroupKey, out.T)
	require.Error(t, err, "secret must match the verifying share")
}
