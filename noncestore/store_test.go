package noncestore_test

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
	bolt "go.etcd.io/bbolt"

	"github.com/logicvoid0x/frost-go/group"
	"github.com/logicvoid0x/frost-go/noncestore"
)

func share(t *testing.T) group.Scalar {
	t.Helper()
	var s group.Scalar
	s.SetInt(12345)
	return s
}

func otherShare(t *testing.T) group.Scalar {
	t.Helper()
	var s group.Scalar
	s.SetInt(54321)
	return s
}

func dbPath(t *testing.T) string { return filepath.Join(t.TempDir(), "nonces.db") }

// shares serves share(t) for every (epoch, index).
func shares(t *testing.T) noncestore.ShareFunc {
	return func(uint64, uint32) (group.Scalar, bool) { return share(t), true }
}

// rawUpdate rewrites the first record of the database at path with f.
func rawUpdate(t *testing.T, path string, f func(v []byte) []byte) {
	t.Helper()
	db, err := bolt.Open(path, 0o600, nil)
	require.NoError(t, err)
	require.NoError(t, db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket([]byte("nonces"))
		k, v := b.Cursor().First()
		return b.Put(bytes.Clone(k), f(bytes.Clone(v)))
	}))
	require.NoError(t, db.Close())
}

func TestCommitIsStableAndPersisted(t *testing.T) {
	path := dbPath(t)
	s, err := noncestore.Open(path, noncestore.Options{})
	require.NoError(t, err)
	require.True(t, s.Fresh, "a missing database is fresh")

	c1, err := s.Commit(1, 2, 7, share(t), nil)
	require.NoError(t, err)
	c2, err := s.Commit(1, 2, 7, share(t), nil)
	require.NoError(t, err)
	require.Equal(t, c1, c2, "the same seq returns the same commitment")
	c3, err := s.Commit(1, 2, 8, share(t), nil)
	require.NoError(t, err)
	require.NotEqual(t, c1.Hiding, c3.Hiding)
	require.NoError(t, s.Close())

	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	}

	s, err = noncestore.Open(path, noncestore.Options{Shares: shares(t)})
	require.NoError(t, err)
	defer s.Close()
	require.False(t, s.Fresh)
	got, ok, err := s.Lookup(1, 2, 7)
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, c1, got)
	c4, err := s.Commit(1, 2, 7, share(t), nil)
	require.NoError(t, err)
	require.Equal(t, c1, c4, "reopened store keeps the nonce")
	_, ok, err = s.Lookup(1, 2, 9)
	require.NoError(t, err)
	require.False(t, ok)
}

func TestBind(t *testing.T) {
	path := dbPath(t)
	s, err := noncestore.Open(path, noncestore.Options{})
	require.NoError(t, err)
	c, err := s.Commit(1, 1, 1, share(t), nil)
	require.NoError(t, err)

	_, err = s.Bind(1, 1, 2, []byte("session-a"), share(t))
	require.ErrorIs(t, err, noncestore.ErrUnknown)

	b1, err := s.Bind(1, 1, 1, []byte("session-a"), share(t))
	require.NoError(t, err)
	require.False(t, b1.Spent)
	d, e, err := b1.Nonces.Commitment()
	require.NoError(t, err)
	require.Equal(t, c.Hiding, d)
	require.Equal(t, c.Binding, e)
	b2, err := s.Bind(1, 1, 1, []byte("session-a"), share(t))
	require.NoError(t, err)
	require.Equal(t, b1, b2, "re-binding to the same session returns the same nonces")
	_, err = s.Bind(1, 1, 1, []byte("session-b"), share(t))
	require.ErrorIs(t, err, noncestore.ErrBoundElsewhere)
	require.NoError(t, s.Close())

	// The binding survives a restart.
	s, err = noncestore.Open(path, noncestore.Options{Shares: shares(t)})
	require.NoError(t, err)
	defer s.Close()
	require.False(t, s.Fresh)
	_, err = s.Bind(1, 1, 1, []byte("session-b"), share(t))
	require.ErrorIs(t, err, noncestore.ErrBoundElsewhere)
	used, err := s.BoundTo(1, 1, 1)
	require.NoError(t, err)
	require.Equal(t, []byte("session-a"), used)
}

// The finding this guards against: a copy of the file plus the share z_i published on
// chain must not reveal the secret share. The file never holds d or e in plaintext, and
// after Spend it does not hold them at all.
func TestRecordsAreEncryptedAndSpendErasesNonces(t *testing.T) {
	path := dbPath(t)
	s, err := noncestore.Open(path, noncestore.Options{})
	require.NoError(t, err)
	_, err = s.Commit(1, 1, 1, share(t), nil)
	require.NoError(t, err)
	b, err := s.Bind(1, 1, 1, []byte("session-a"), share(t))
	require.NoError(t, err)
	d, e := b.Nonces.Hiding.Bytes(), b.Nonces.Binding.Bytes()

	var z group.Scalar
	z.SetInt(777)
	_, err = s.Bind(1, 1, 1, []byte("session-b"), share(t))
	require.ErrorIs(t, err, noncestore.ErrBoundElsewhere)
	require.ErrorIs(t, s.Spend(1, 1, 1, []byte("session-b"), share(t), z), noncestore.ErrBoundElsewhere)
	require.NoError(t, s.Spend(1, 1, 1, []byte("session-a"), share(t), z))
	require.NoError(t, s.Spend(1, 1, 1, []byte("session-a"), share(t), z), "spending again with the same share is a no-op")
	var z2 group.Scalar
	z2.SetInt(778)
	require.Error(t, s.Spend(1, 1, 1, []byte("session-a"), share(t), z2))

	// After Spend, the same session gets the stored share back; no nonces.
	b2, err := s.Bind(1, 1, 1, []byte("session-a"), share(t))
	require.NoError(t, err)
	require.True(t, b2.Spent)
	require.True(t, b2.Z.Equals(&z))
	require.True(t, b2.Nonces.Hiding.IsZero() && b2.Nonces.Binding.IsZero())
	_, err = s.Bind(1, 1, 1, []byte("session-b"), share(t))
	require.ErrorIs(t, err, noncestore.ErrBoundElsewhere)
	require.NoError(t, s.Close())

	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	require.False(t, bytes.Contains(raw, d[:]), "hiding nonce in plaintext")
	require.False(t, bytes.Contains(raw, e[:]), "binding nonce in plaintext")
	zb := z.Bytes()
	require.False(t, bytes.Contains(raw, zb[:]), "signature share in plaintext")

	// The spent record survives a restart and still decrypts.
	s, err = noncestore.Open(path, noncestore.Options{Shares: shares(t)})
	require.NoError(t, err)
	defer s.Close()
	require.False(t, s.Fresh)
	b3, err := s.Bind(1, 1, 1, []byte("session-a"), share(t))
	require.NoError(t, err)
	require.True(t, b3.Spent)
	require.True(t, b3.Z.Equals(&z))
}

func TestWrongShareCannotDecrypt(t *testing.T) {
	path := dbPath(t)
	s, err := noncestore.Open(path, noncestore.Options{})
	require.NoError(t, err)
	_, err = s.Commit(1, 1, 1, share(t), nil)
	require.NoError(t, err)
	_, err = s.Bind(1, 1, 1, []byte("session-a"), otherShare(t))
	require.ErrorIs(t, err, noncestore.ErrCorrupt)
	used, err := s.BoundTo(1, 1, 1)
	require.NoError(t, err)
	require.Empty(t, used, "a failed bind binds nothing")

	// The key also depends on (epoch, index): a record moved to another key fails.
	require.NoError(t, s.Close())
	db, err := bolt.Open(path, 0o600, nil)
	require.NoError(t, err)
	require.NoError(t, db.Update(func(tx *bolt.Tx) error {
		bk := tx.Bucket([]byte("nonces"))
		k, v := bk.Cursor().First()
		k2 := bytes.Clone(k)
		k2[len(k2)-1] = 2 // seq 2
		return bk.Put(k2, bytes.Clone(v))
	}))
	require.NoError(t, db.Close())
	s, err = noncestore.Open(path, noncestore.Options{})
	require.NoError(t, err)
	defer s.Close()
	_, err = s.Bind(1, 1, 2, []byte("session-a"), share(t))
	require.ErrorIs(t, err, noncestore.ErrCorrupt)
}

func TestCorruptDatabaseIsReplaced(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, "nonces.db")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte("not a bolt file, definitely corrupt................................................................"), 0o600))
	s, err := noncestore.Open(path, noncestore.Options{})
	require.NoError(t, err)
	require.True(t, s.Fresh)
	require.False(t, s.Legacy)
	_, ok, err := s.Lookup(1, 1, 1)
	require.NoError(t, err)
	require.False(t, ok)
	require.NoError(t, s.Close())
	aside, err := filepath.Glob(path + ".corrupt-*")
	require.NoError(t, err)
	require.Len(t, aside, 1)
}

func TestTamperedRecordIsCorrupt(t *testing.T) {
	for _, tc := range []struct {
		name string
		at   func(v []byte) int
	}{
		{"commitment", func([]byte) int { return 40 }},
		{"ciphertext", func(v []byte) int { return len(v) - 1 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := dbPath(t)
			s, err := noncestore.Open(path, noncestore.Options{})
			require.NoError(t, err)
			_, err = s.Commit(1, 1, 1, share(t), nil)
			require.NoError(t, err)
			require.NoError(t, s.Close())
			rawUpdate(t, path, func(v []byte) []byte { v[tc.at(v)] ^= 1; return v })

			// With the share at hand Open decrypts every record and replaces the
			// database.
			s, err = noncestore.Open(path, noncestore.Options{Shares: shares(t)})
			require.NoError(t, err)
			defer s.Close()
			require.True(t, s.Fresh)
			_, ok, err := s.Lookup(1, 1, 1)
			require.NoError(t, err)
			require.False(t, ok)
		})
	}

	// Without it, the record is refused when it is used.
	path := dbPath(t)
	s, err := noncestore.Open(path, noncestore.Options{})
	require.NoError(t, err)
	_, err = s.Commit(1, 1, 1, share(t), nil)
	require.NoError(t, err)
	require.NoError(t, s.Close())
	rawUpdate(t, path, func(v []byte) []byte { v[len(v)-1] ^= 1; return v })
	s, err = noncestore.Open(path, noncestore.Options{})
	require.NoError(t, err)
	defer s.Close()
	require.False(t, s.Fresh)
	_, err = s.Bind(1, 1, 1, []byte("session-a"), share(t))
	require.ErrorIs(t, err, noncestore.ErrCorrupt)
}

// Clearing used_for on disk, to get a bound nonce signed for a second session, makes
// the record fail to decrypt instead.
func TestClearedBindingIsCorrupt(t *testing.T) {
	path := dbPath(t)
	s, err := noncestore.Open(path, noncestore.Options{})
	require.NoError(t, err)
	_, err = s.Commit(1, 1, 1, share(t), nil)
	require.NoError(t, err)
	_, err = s.Bind(1, 1, 1, []byte("session-a"), share(t))
	require.NoError(t, err)
	require.NoError(t, s.Close())

	const lenAt = 1 + 1 + 33 + 33
	rawUpdate(t, path, func(v []byte) []byte {
		n := int(v[lenAt])
		require.Equal(t, len("session-a"), n)
		return append(append(v[:lenAt:lenAt], 0), v[lenAt+1+n:]...)
	})
	s, err = noncestore.Open(path, noncestore.Options{})
	require.NoError(t, err)
	defer s.Close()
	_, err = s.Bind(1, 1, 1, []byte("session-b"), share(t))
	require.ErrorIs(t, err, noncestore.ErrCorrupt)
}

// A database from before encryption (record version 1, plaintext nonces) is deleted,
// not moved aside, and the store starts fresh (so the signer revokes).
func TestLegacyDatabaseIsDeleted(t *testing.T) {
	path := dbPath(t)
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	db, err := bolt.Open(path, 0o600, nil)
	require.NoError(t, err)
	require.NoError(t, db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucket([]byte("nonces"))
		if err != nil {
			return err
		}
		v1 := make([]byte, 1+32+32+33+33+1)
		v1[0] = 1
		return b.Put(make([]byte, 20), v1)
	}))
	require.NoError(t, db.Close())

	s, err := noncestore.Open(path, noncestore.Options{})
	require.NoError(t, err)
	defer s.Close()
	require.True(t, s.Fresh)
	require.True(t, s.Legacy)
	aside, err := filepath.Glob(path + ".corrupt-*")
	require.NoError(t, err)
	require.Empty(t, aside, "plaintext nonces are not kept aside")
	_, ok, err := s.Lookup(0, 0, 0)
	require.NoError(t, err)
	require.False(t, ok)
}

func TestPruneAndDeleteEpoch(t *testing.T) {
	s, err := noncestore.Open(dbPath(t), noncestore.Options{})
	require.NoError(t, err)
	defer s.Close()
	for seq := uint64(1); seq <= 6; seq++ {
		_, err := s.Commit(1, 2, seq, share(t), nil)
		require.NoError(t, err)
	}
	_, err = s.Commit(1, 3, 1, share(t), nil)
	require.NoError(t, err)
	_, err = s.Commit(2, 2, 1, share(t), nil)
	require.NoError(t, err)
	have := func(epoch uint64, idx uint32, seq uint64) bool {
		_, ok, err := s.Lookup(epoch, idx, seq)
		require.NoError(t, err)
		return ok
	}

	n, err := s.Prune(1, 2, 5, map[uint64]bool{3: true, 5: true})
	require.NoError(t, err)
	require.Equal(t, 3, n)
	for seq, want := range map[uint64]bool{1: false, 2: false, 3: true, 4: false, 5: true, 6: true} {
		require.Equal(t, want, have(1, 2, seq), "seq %d", seq)
	}
	require.True(t, have(1, 3, 1), "other shares are untouched")
	require.True(t, have(2, 2, 1), "other epochs are untouched")

	n, err = s.DeleteEpoch(1)
	require.NoError(t, err)
	require.Equal(t, 4, n)
	require.False(t, have(1, 2, 6))
	require.False(t, have(1, 3, 1))
	require.True(t, have(2, 2, 1))
}

// Records are keyed with the store's label: a store opened with another label (another
// application) cannot decrypt them.
func TestLabelSeparatesApplications(t *testing.T) {
	path := dbPath(t)
	s, err := noncestore.Open(path, noncestore.Options{Label: "app-a/noncestore/v2"})
	require.NoError(t, err)
	_, err = s.Commit(1, 1, 1, share(t), nil)
	require.NoError(t, err)
	_, err = s.Bind(1, 1, 1, []byte("session-a"), share(t))
	require.NoError(t, err)
	require.NoError(t, s.Close())

	s, err = noncestore.Open(path, noncestore.Options{Label: "app-b/noncestore/v2"})
	require.NoError(t, err)
	defer s.Close()
	_, err = s.Bind(1, 1, 1, []byte("session-a"), share(t))
	require.ErrorIs(t, err, noncestore.ErrCorrupt)
}
