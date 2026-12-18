// FLAG FOR AUDIT: DKG share encryption. Public operations: a verifier decrypts a
// disputed share once its ECDH secret is revealed (ResolveComplaint).

package dkg

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/logicvoid0x/frost-go/group"
)

// ShareNonceLen is the AES-GCM nonce length that prefixes each share ciphertext.
const ShareNonceLen = 12

// ShareCiphertextLen is the length of a share ciphertext: nonce ‖ AES-256-GCM(32-byte
// share) with its 16-byte tag.
const ShareCiphertextLen = ShareNonceLen + 32 + 16

// Dealing is one encrypted share, from a dealer to Recipient.
type Dealing struct {
	Recipient  uint32
	Ciphertext []byte
}

// ShareAD is the associated data of a share ciphertext: session (8 bytes) ‖ dealer
// identifier (4) ‖ recipient identifier (4), big-endian. The session number (for
// example a key epoch) keeps ciphertexts of one run from being replayed in another.
func ShareAD(session uint64, dealer, recipient uint32) []byte {
	var ad [16]byte
	binary.BigEndian.PutUint64(ad[0:], session)
	binary.BigEndian.PutUint32(ad[8:], dealer)
	binary.BigEndian.PutUint32(ad[12:], recipient)
	return ad[:]
}

// ECDH is x·P, the shared secret point of encryption key x and public key P.
func ECDH(x *group.Scalar, p group.Point) group.Point { return group.MulPoint(x, p) }

// ShareKey derives the AES-256 key of a share ciphertext from the ECDH secret S:
// HKDF-SHA256 with ikm = compressed S and info = d.ShareKeyInfo() ‖ ad.
func ShareKey(d Domain, s group.Point, ad []byte) ([]byte, error) {
	sb, err := group.SerializePoint(s)
	if err != nil {
		return nil, err
	}
	return hkdf.Key(sha256.New, sb[:], nil, d.ShareKeyInfo()+string(ad), 32)
}

// OpenShare decrypts a share ciphertext (nonce ‖ AES-256-GCM(share)) with the key and
// associated data, and decodes the share scalar.
func OpenShare(key, ad, ct []byte) (group.Scalar, error) {
	if len(ct) < ShareNonceLen {
		return group.Scalar{}, errors.New("dkg: short share ciphertext")
	}
	gcm, err := newGCM(key)
	if err != nil {
		return group.Scalar{}, err
	}
	pt, err := gcm.Open(nil, ct[:ShareNonceLen], ct[ShareNonceLen:], ad)
	if err != nil {
		return group.Scalar{}, err
	}
	return group.ParseScalar(pt)
}

// SealShareWithNonce encrypts a share under key with the given 12-byte nonce. The
// nonce must be fresh and random (dkg/secret.SealShare draws it); this is the
// deterministic part.
func SealShareWithNonce(key, ad, nonce []byte, share group.Scalar) ([]byte, error) {
	if len(nonce) != ShareNonceLen {
		return nil, errors.New("dkg: bad nonce length")
	}
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	sb := share.Bytes()
	return gcm.Seal(append([]byte{}, nonce...), nonce, sb[:], ad), nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
