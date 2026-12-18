// FLAG FOR AUDIT: secret share storage.

package keystore

import (
	"fmt"

	"github.com/logicvoid0x/frost-go/group"
)

// Share is one stored FROST secret share. Secret is the 32-byte scalar s_i (already
// negated if the group key was normalized to even y); VerifyingShare is s_i·G
// (33 bytes, compressed).
type Share struct {
	Index          uint32 `json:"index"`
	Secret         []byte `json:"secret"`
	VerifyingShare []byte `json:"verifying_share"`
}

// Shares is the content of a shares file: the shares one participant holds for one key
// epoch, with the group key (33 bytes), n and t.
type Shares struct {
	Epoch    uint64  `json:"epoch"`
	GroupKey []byte  `json:"group_key"`
	N        uint32  `json:"n"`
	T        uint32  `json:"t"`
	Shares   []Share `json:"shares"`
}

// SharesAD is associated data for a shares file: "<app>/shares/epoch_<n>".
func SharesAD(app string, epoch uint64) []byte {
	return []byte(fmt.Sprintf("%s/shares/epoch_%d", app, epoch))
}

// WriteShares encrypts s to path, bound to ad (for example SharesAD).
func WriteShares(path string, passphrase []byte, s Shares, ad []byte) error {
	return WriteFile(path, passphrase, s, ad)
}

// ReadShares decrypts a shares file written by WriteShares with the same ad, and checks
// that it is for epoch.
func ReadShares(path string, passphrase []byte, epoch uint64, ad []byte) (Shares, error) {
	var s Shares
	err := ReadFile(path, passphrase, &s, ad)
	if err == nil && s.Epoch != epoch {
		err = fmt.Errorf("keystore: shares file is for epoch %d, want %d", s.Epoch, epoch)
	}
	return s, err
}

// FromKeyShare converts a KeyShare (from dkg/participant or dealer) to a stored Share.
func FromKeyShare(k group.KeyShare) (Share, error) {
	y, err := group.SerializePoint(k.VerifyingShare)
	if err != nil {
		return Share{}, err
	}
	sb := k.Secret.Bytes()
	return Share{Index: k.ID, Secret: sb[:], VerifyingShare: y[:]}, nil
}

// KeyShare converts a stored Share back, given the group key and threshold, and checks
// it (VerifyingShare = Secret·G).
func (s Share) KeyShare(groupKey []byte, threshold uint32) (group.KeyShare, error) {
	sec, err := group.ParseScalar(s.Secret)
	if err != nil {
		return group.KeyShare{}, err
	}
	y, err := group.ParsePoint(s.VerifyingShare)
	if err != nil {
		return group.KeyShare{}, err
	}
	gk, err := group.ParsePoint(groupKey)
	if err != nil {
		return group.KeyShare{}, err
	}
	k := group.KeyShare{ID: s.Index, Secret: sec, VerifyingShare: y, GroupKey: gk, Threshold: threshold}
	return k, k.Check()
}
