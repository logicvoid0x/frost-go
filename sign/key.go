// FLAG FOR AUDIT: even-y normalization and the Taproot tweak are frost-secp256k1-tr's
// (`into_even_y`, `Tweak`), applied with the caller's tweak scalar (internal/zf).

package sign

import (
	"github.com/logicvoid0x/frost-go/group"
	"github.com/logicvoid0x/frost-go/internal/zf"
)

// Key is the key a session signs for: group key P (either parity) and an optional
// BIP-341 tweak scalar t. The verifying key is Q = even(P) + t·G (even(P) untweaked),
// as frost-secp256k1-tr `sign_with_tweak` / `aggregate_with_tweak` derive it from
// t = H_TapTweak(x(P) ‖ root); group.TapTweak computes that t.
type Key struct {
	groupKey [33]byte
	tweak    []byte
	vk       [33]byte // 02 ‖ x(Q)
}

// NewKey builds the key for group key P (33 bytes, compressed) and an optional 32-byte
// tweak scalar t (nil: untweaked).
func NewKey(groupKey, tweak []byte) (Key, error) {
	if _, err := group.ParsePoint(groupKey); err != nil {
		return Key{}, err
	}
	var k Key
	copy(k.groupKey[:], groupKey)
	if tweak != nil {
		if _, err := group.ParseScalar(tweak); err != nil {
			return Key{}, err
		}
		k.tweak = append([]byte(nil), tweak...)
	}
	vk, err := zf.Key(k.groupKey, k.tweak)
	if err != nil {
		return Key{}, group.ErrIdentity // Q is the identity
	}
	k.vk = vk
	return k, nil
}

// GroupKey is the 33-byte group key P the key was built from.
func (k Key) GroupKey() [33]byte { return k.groupKey }

// Tweak is the tweak scalar t (nil when untweaked).
func (k Key) Tweak() []byte { return append([]byte(nil), k.tweak...) }

// VerifyingKey is the 33-byte verifying key 02 ‖ x(Q).
func (k Key) VerifyingKey() [33]byte { return k.vk }

// XOnly is x(Q), the BIP-340 public key the signature verifies under.
func (k Key) XOnly() [32]byte {
	var x [32]byte
	copy(x[:], k.vk[1:])
	return x
}
