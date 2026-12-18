// FLAG FOR AUDIT: nonce safety. A nonce bound to two sessions leaks the share, and so
// does a used nonce read together with the signature share computed from it (which is
// usually public): records are encrypted under a key derived from the share, and a
// nonce is erased as soon as its share is computed.

// Package noncestore is a FROST signer's nonce database: a bbolt file, mode 0600,
// fsynced on every write. It keeps, per (epoch, share index, seq), the public
// commitments (D, E), the session the nonces were bound to and, encrypted, either the
// secret nonces (d, e) or, once the signature share is computed, that share z_i in
// place of the nonces. Records whose nonces can no longer be used are deleted (Prune,
// DeleteEpoch).
//
// The rules it implements, which a signer must follow:
//
//  1. Generate and persist before publishing: Commit writes the nonces (fsync) before
//     their commitment is returned; the same seq always returns the same commitment.
//  2. Bind before signing: Bind atomically binds a nonce to one session id (fsync) and
//     refuses any other session (ErrBoundElsewhere: raise an alarm, never sign).
//  3. Erase after signing: Spend replaces the nonces with the computed share z_i, so a
//     restart re-sends the same share and the nonces never stay on disk.
//  4. Never restore this file from a backup: a rolled-back store can reuse nonces.
//     When it is lost or corrupt (Open sets Fresh), have the coordinator discard every
//     unconsumed commitment of this signer.
//
// Each record's key is HKDF-SHA256 of the epoch's secret share (with the store's
// label, epoch and share index), so a copy of this file is worth no more than a copy
// of the shares, and an epoch's records become unreadable once its share is deleted.
package noncestore

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/logicvoid0x/frost-go/group"
	"github.com/logicvoid0x/frost-go/sign/secret"
)

// DefaultLabel is the key-derivation label used when Options.Label is empty.
const DefaultLabel = "frost-go/noncestore/v2"

// Options configure Open.
type Options struct {
	// Label separates this application's record keys from other applications' (HKDF
	// info prefix); DefaultLabel when empty. It must stay the same for the life of a
	// store.
	Label string
	// Shares, if set, lets Open decrypt and check every record whose share it returns;
	// otherwise only the structure of the records is checked at Open, and their
	// contents when they are used.
	Shares ShareFunc
}

var bucketNonces = []byte("nonces")

// ErrBoundElsewhere means the nonce is already bound to a different session. The
// caller must not sign and should raise an alarm.
var ErrBoundElsewhere = errors.New("nonce already bound to another session")

// ErrUnknown means the store has no nonce for the requested (epoch, share, seq).
var ErrUnknown = errors.New("no such nonce")

// ErrCorrupt means a record does not decrypt under the given share or does not match
// its commitments. The caller must not sign with it.
var ErrCorrupt = errors.New("nonce record is corrupt or belongs to another share")

// errLegacy marks a database written by a version that stored nonces in plaintext.
var errLegacy = errors.New("nonce database has plaintext (version 1) records")

// Commitment is a stored nonce's public part.
type Commitment struct {
	Epoch   uint64
	Share   uint32
	Seq     uint64
	Hiding  [33]byte
	Binding [33]byte
}

// ShareFunc returns the secret share of (epoch, index), or false when this node does
// not hold it. Open uses it to decrypt and check every record it can.
type ShareFunc func(epoch uint64, index uint32) (group.Scalar, bool)

// Store is an open nonce database. Methods are safe for one process; bbolt holds an
// exclusive file lock.
type Store struct {
	db    *bolt.DB
	label string
	// Fresh reports that the database was missing or corrupt at Open and was
	// recreated: the signer must have its unconsumed commitments discarded (rule 4).
	Fresh bool
	// Legacy reports that the replaced database held plaintext nonces and was deleted
	// rather than moved aside.
	Legacy bool
}

// Open opens (or creates) the database at path. A missing file, or one that fails to
// open or whose records fail the integrity check, is replaced by an empty database
// and Fresh is set. A corrupt database is renamed aside; one with plaintext (version
// 1) records is deleted, so the old nonces do not stay on disk.
func Open(path string, opts Options) (*Store, error) {
	label := opts.Label
	if label == "" {
		label = DefaultLabel
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	_, statErr := os.Stat(path)
	fresh := errors.Is(statErr, os.ErrNotExist)
	db, err := open(path)
	if err == nil && !fresh {
		if cerr := check(db, label, opts.Shares); cerr != nil {
			_ = db.Close()
			err = cerr
		}
	}
	legacy := false
	if err != nil {
		if fresh {
			return nil, err
		}
		if errors.Is(err, errLegacy) {
			legacy = true
			if rerr := os.Remove(path); rerr != nil {
				return nil, fmt.Errorf("nonce db %s holds plaintext nonces and cannot be deleted: %w", path, rerr)
			}
		} else {
			aside := fmt.Sprintf("%s.corrupt-%d", path, time.Now().UnixNano())
			if rerr := os.Rename(path, aside); rerr != nil {
				return nil, fmt.Errorf("nonce db %s is corrupt (%v) and cannot be moved aside: %w", path, err, rerr)
			}
		}
		fresh = true
		if db, err = open(path); err != nil {
			return nil, err
		}
	}
	return &Store{db: db, label: label, Fresh: fresh, Legacy: legacy}, nil
}

func open(path string) (*bolt.DB, error) {
	db, err := bolt.Open(path, 0o600, &bolt.Options{Timeout: 5 * time.Second})
	if err != nil {
		return nil, err
	}
	if err := db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists(bucketNonces)
		return err
	}); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// check decodes every record, checks that its commitments are curve points and, for the
// records whose share shares returns, decrypts it and checks it against its commitments.
func check(db *bolt.DB, label string, shares ShareFunc) error {
	return db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketNonces).ForEach(func(k, v []byte) error {
			if len(k) != keyLen {
				return fmt.Errorf("bad key length %d", len(k))
			}
			if len(v) > 0 && v[0] == 1 {
				return errLegacy
			}
			r, err := decode(v)
			if err != nil {
				return err
			}
			if _, err := group.ParsePoint(r.hiding[:]); err != nil {
				return fmt.Errorf("nonce record commitment: %w", err)
			}
			if _, err := group.ParsePoint(r.binding[:]); err != nil {
				return fmt.Errorf("nonce record commitment: %w", err)
			}
			if shares == nil {
				return nil
			}
			epoch, idx, _ := splitKey(k)
			sh, ok := shares(epoch, idx)
			if !ok {
				return nil
			}
			_, err = r.open(label, k, sh)
			return err
		})
	})
}

// Close closes the database.
func (s *Store) Close() error { return s.db.Close() }

const keyLen = 8 + 4 + 8

func key(epoch uint64, share uint32, seq uint64) []byte {
	k := make([]byte, keyLen)
	binary.BigEndian.PutUint64(k[0:], epoch)
	binary.BigEndian.PutUint32(k[8:], share)
	binary.BigEndian.PutUint64(k[12:], seq)
	return k
}

func splitKey(k []byte) (epoch uint64, share uint32, seq uint64) {
	return binary.BigEndian.Uint64(k[0:]), binary.BigEndian.Uint32(k[8:]), binary.BigEndian.Uint64(k[12:])
}

// Record format, version 2:
//
//	version(1) = 2 ‖ state(1) ‖ D(33) ‖ E(33) ‖ len(used_for)(1) ‖ used_for ‖ gcm_nonce(12) ‖ ciphertext
//
// The ciphertext is AES-256-GCM of d ‖ e (state unspent) or of z_i (state spent),
// under key(share, epoch, index), with the record's bolt key and everything before
// gcm_nonce as associated data: a changed commitment, binding or state fails to
// decrypt.
const (
	recVersion = 2

	stateUnspent byte = 0
	stateSpent   byte = 1

	headerFixed = 1 + 1 + 33 + 33 + 1
	gcmNonceLen = 12
	gcmTagLen   = 16
)

type record struct {
	state   byte
	hiding  [33]byte
	binding [33]byte
	usedFor []byte // session id, empty when unbound
	nonce   []byte // GCM nonce
	sealed  []byte // ciphertext ‖ tag
}

// contents is a record's secret part.
type contents struct {
	nonces secret.Nonces // unspent
	z      group.Scalar  // spent
}

func (r record) header() []byte {
	out := make([]byte, 0, headerFixed+len(r.usedFor))
	out = append(out, recVersion, r.state)
	out = append(out, r.hiding[:]...)
	out = append(out, r.binding[:]...)
	out = append(out, byte(len(r.usedFor)))
	return append(out, r.usedFor...)
}

func (r record) encode() []byte {
	out := r.header()
	out = append(out, r.nonce...)
	return append(out, r.sealed...)
}

func plainLen(state byte) int {
	if state == stateSpent {
		return 32
	}
	return 64
}

func decode(v []byte) (record, error) {
	var r record
	if len(v) < headerFixed || v[0] != recVersion {
		return r, errors.New("malformed nonce record")
	}
	r.state = v[1]
	if r.state != stateUnspent && r.state != stateSpent {
		return r, errors.New("malformed nonce record state")
	}
	copy(r.hiding[:], v[2:35])
	copy(r.binding[:], v[35:68])
	n := int(v[68])
	if len(v) != headerFixed+n+gcmNonceLen+plainLen(r.state)+gcmTagLen {
		return r, errors.New("malformed nonce record length")
	}
	if r.state == stateSpent && n == 0 {
		return r, errors.New("spent nonce record without a session")
	}
	r.usedFor = bytes.Clone(v[headerFixed : headerFixed+n])
	r.nonce = bytes.Clone(v[headerFixed+n : headerFixed+n+gcmNonceLen])
	r.sealed = bytes.Clone(v[headerFixed+n+gcmNonceLen:])
	return r, nil
}

// recordAEAD is AES-256-GCM under HKDF-SHA256(share, info = label ‖ epoch ‖ index).
func recordAEAD(label string, k []byte, share group.Scalar) (cipher.AEAD, error) {
	sb := share.Bytes()
	defer clear(sb[:])
	epoch, idx, _ := splitKey(k)
	info := make([]byte, 0, len(label)+12)
	info = append(info, label...)
	info = binary.BigEndian.AppendUint64(info, epoch)
	info = binary.BigEndian.AppendUint32(info, idx)
	ek, err := hkdf.Key(sha256.New, sb[:], nil, string(info), 32)
	if err != nil {
		return nil, err
	}
	defer clear(ek)
	block, err := aes.NewCipher(ek)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func ad(k []byte, r record) []byte { return append(bytes.Clone(k), r.header()...) }

// seal encrypts c into r under share, with a fresh GCM nonce.
func (r *record) seal(label string, k []byte, share group.Scalar, c contents) error {
	g, err := recordAEAD(label, k, share)
	if err != nil {
		return err
	}
	var pt []byte
	if r.state == stateSpent {
		z := c.z.Bytes()
		pt = z[:]
	} else {
		d, e := c.nonces.Hiding.Bytes(), c.nonces.Binding.Bytes()
		pt = append(d[:], e[:]...)
	}
	defer clear(pt)
	r.nonce = make([]byte, gcmNonceLen)
	if _, err := rand.Read(r.nonce); err != nil {
		return err
	}
	r.sealed = g.Seal(nil, r.nonce, pt, ad(k, *r))
	return nil
}

// open decrypts r under share and, for unspent nonces, checks them against the stored
// commitments.
func (r record) open(label string, k []byte, share group.Scalar) (contents, error) {
	g, err := recordAEAD(label, k, share)
	if err != nil {
		return contents{}, err
	}
	pt, err := g.Open(nil, r.nonce, r.sealed, ad(k, r))
	if err != nil {
		return contents{}, ErrCorrupt
	}
	defer clear(pt)
	var c contents
	if r.state == stateSpent {
		if c.z, err = group.ParseScalar(pt); err != nil {
			return contents{}, ErrCorrupt
		}
		return c, nil
	}
	if c.nonces.Hiding, err = group.ParseScalar(pt[:32]); err != nil {
		return contents{}, ErrCorrupt
	}
	if c.nonces.Binding, err = group.ParseScalar(pt[32:]); err != nil {
		return contents{}, ErrCorrupt
	}
	d, e, err := c.nonces.Commitment()
	if err != nil || d != r.hiding || e != r.binding {
		return contents{}, ErrCorrupt
	}
	return c, nil
}

// Commit returns the commitment for (epoch, share, seq), generating and persisting
// fresh nonces first if the store has none (rule 1: persisted before it is
// published; the same seq always returns the same commitment). rng is crypto/rand
// when nil; it only draws the nonces.
func (s *Store) Commit(epoch uint64, share uint32, seq uint64, secretShare group.Scalar, rng io.Reader) (Commitment, error) {
	c := Commitment{Epoch: epoch, Share: share, Seq: seq}
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketNonces)
		k := key(epoch, share, seq)
		if v := b.Get(k); v != nil {
			r, err := decode(v)
			if err != nil {
				return err
			}
			c.Hiding, c.Binding = r.hiding, r.binding
			return nil
		}
		n, err := secret.NewNonces(rng, secretShare)
		if err != nil {
			return err
		}
		defer zeroNonces(&n)
		d, e, err := n.Commitment()
		if err != nil {
			return err
		}
		c.Hiding, c.Binding = d, e
		r := record{state: stateUnspent, hiding: d, binding: e}
		if err := r.seal(s.label, k, secretShare, contents{nonces: n}); err != nil {
			return err
		}
		return b.Put(k, r.encode())
	})
	return c, err
}

// Lookup returns the stored commitment for (epoch, share, seq), if any.
func (s *Store) Lookup(epoch uint64, share uint32, seq uint64) (Commitment, bool, error) {
	c := Commitment{Epoch: epoch, Share: share, Seq: seq}
	found := false
	err := s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(bucketNonces).Get(key(epoch, share, seq))
		if v == nil {
			return nil
		}
		r, err := decode(v)
		if err != nil {
			return err
		}
		c.Hiding, c.Binding, found = r.hiding, r.binding, true
		return nil
	})
	return c, found, err
}

// Bound is the result of Bind: either the secret nonces to sign with, or, when the
// signature share for this session was already computed (Spend), that share.
type Bound struct {
	Nonces secret.Nonces
	Spent  bool
	Z      group.Scalar
}

// Bind binds (epoch, share, seq) to sessionID and returns its secret nonces (rule
// 2), decrypted with secretShare. The binding is committed (fsync) before Bind returns.
// Binding again to the same session returns the same nonces, or the stored signature
// share once Spend has erased them; binding to a different session fails with
// ErrBoundElsewhere, and a record that does not decrypt or match its commitments with
// ErrCorrupt.
func (s *Store) Bind(epoch uint64, share uint32, seq uint64, sessionID []byte, secretShare group.Scalar) (Bound, error) {
	if len(sessionID) == 0 || len(sessionID) > 255 {
		return Bound{}, errors.New("bad session id")
	}
	var out Bound
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketNonces)
		k := key(epoch, share, seq)
		v := b.Get(k)
		if v == nil {
			return ErrUnknown
		}
		r, err := decode(v)
		if err != nil {
			return err
		}
		if len(r.usedFor) != 0 && !bytes.Equal(r.usedFor, sessionID) {
			return fmt.Errorf("%w: epoch %d share %d seq %d is bound to %x, not %x", ErrBoundElsewhere, epoch, share, seq, r.usedFor, sessionID)
		}
		c, err := r.open(s.label, k, secretShare)
		if err != nil {
			return fmt.Errorf("epoch %d share %d seq %d: %w", epoch, share, seq, err)
		}
		if r.state == stateSpent {
			out = Bound{Spent: true, Z: c.z}
			return nil
		}
		if len(r.usedFor) == 0 {
			r.usedFor = bytes.Clone(sessionID)
			if err := r.seal(s.label, k, secretShare, c); err != nil {
				zeroNonces(&c.nonces)
				return err
			}
			if err := b.Put(k, r.encode()); err != nil {
				zeroNonces(&c.nonces)
				return err
			}
		}
		out = Bound{Nonces: c.nonces}
		return nil
	})
	return out, err
}

// Spend records z, the signature share computed with the nonces of (epoch, share,
// seq) for sessionID, and erases those nonces from the record (fsync). The record must
// be bound to sessionID. Spending again with the same z is a no-op.
func (s *Store) Spend(epoch uint64, share uint32, seq uint64, sessionID []byte, secretShare, z group.Scalar) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketNonces)
		k := key(epoch, share, seq)
		v := b.Get(k)
		if v == nil {
			return ErrUnknown
		}
		r, err := decode(v)
		if err != nil {
			return err
		}
		if !bytes.Equal(r.usedFor, sessionID) {
			return fmt.Errorf("%w: epoch %d share %d seq %d is bound to %x, not %x", ErrBoundElsewhere, epoch, share, seq, r.usedFor, sessionID)
		}
		c, err := r.open(s.label, k, secretShare)
		if err != nil {
			return fmt.Errorf("epoch %d share %d seq %d: %w", epoch, share, seq, err)
		}
		if r.state == stateSpent {
			if !c.z.Equals(&z) {
				return fmt.Errorf("epoch %d share %d seq %d: a different share is already recorded", epoch, share, seq)
			}
			return nil
		}
		zeroNonces(&c.nonces)
		r.state = stateSpent
		if err := r.seal(s.label, k, secretShare, contents{z: z}); err != nil {
			return err
		}
		return b.Put(k, r.encode())
	})
}

// BoundTo returns the session (epoch, share, seq) is bound to (nil if unbound).
func (s *Store) BoundTo(epoch uint64, share uint32, seq uint64) ([]byte, error) {
	var used []byte
	err := s.db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket(bucketNonces).Get(key(epoch, share, seq))
		if v == nil {
			return ErrUnknown
		}
		r, err := decode(v)
		used = r.usedFor
		return err
	})
	return used, err
}

// Prune deletes the records of (epoch, share) the coordinator can no longer ask for:
// those with seq ≤ lastRecorded (the highest seq the coordinator has recorded for the
// share) that are not in keep (the share's unconsumed commitments and the seqs
// assigned to its open sessions). Records with seq > lastRecorded were offered but not
// yet recorded and are kept (rule 1). This is only safe if the coordinator never
// assigns a recorded seq that is outside keep. It returns how many records it deleted.
func (s *Store) Prune(epoch uint64, share uint32, lastRecorded uint64, keep map[uint64]bool) (int, error) {
	prefix := key(epoch, share, 0)[:12]
	return s.deleteWhere(prefix, func(k []byte) bool {
		_, _, seq := splitKey(k)
		return seq <= lastRecorded && !keep[seq]
	})
}

// DeleteEpoch deletes every record of an epoch (for example once its key is retired).
func (s *Store) DeleteEpoch(epoch uint64) (int, error) {
	return s.deleteWhere(key(epoch, 0, 0)[:8], func([]byte) bool { return true })
}

// deleteWhere deletes, in one transaction, the records under prefix that del selects.
func (s *Store) deleteWhere(prefix []byte, del func(k []byte) bool) (int, error) {
	n := 0
	err := s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketNonces)
		var keys [][]byte
		c := b.Cursor()
		for k, _ := c.Seek(prefix); k != nil && bytes.HasPrefix(k, prefix); k, _ = c.Next() {
			if del(k) {
				keys = append(keys, bytes.Clone(k))
			}
		}
		for _, k := range keys {
			if err := b.Delete(k); err != nil {
				return err
			}
		}
		n = len(keys)
		return nil
	})
	return n, err
}

func zeroNonces(n *secret.Nonces) {
	n.Hiding.Zero()
	n.Binding.Zero()
}
