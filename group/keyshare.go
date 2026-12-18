package group

import "fmt"

// KeyShare is one participant's result of key generation (dkg/participant or dealer)
// and what it signs with (sign/secret.Sign takes Secret).
//
// With EvenY normalization (the BIP-340 / Taproot convention) GroupKey has even y and
// Secret is already negated to match, so every share sums to a key with even y.
type KeyShare struct {
	// ID is the participant identifier (1..MaxID).
	ID uint32
	// Secret is the secret share s_i.
	Secret Scalar
	// VerifyingShare is s_i·G, which others use to verify this participant's
	// signature shares.
	VerifyingShare Point
	// GroupKey is the group public key P.
	GroupKey Point
	// Threshold is the number of shares needed to sign.
	Threshold uint32
}

// Check verifies that VerifyingShare = Secret·G and that the identifier and threshold
// are in range.
func (k KeyShare) Check() error {
	if _, err := Identifier(k.ID); err != nil {
		return err
	}
	if k.Threshold == 0 || k.Threshold > MaxID {
		return fmt.Errorf("frost: threshold %d out of range", k.Threshold)
	}
	if IsIdentity(k.GroupKey) {
		return ErrIdentity
	}
	if !EqualPoints(MulBase(&k.Secret), k.VerifyingShare) {
		return fmt.Errorf("frost: secret share %d does not match its verifying share", k.ID)
	}
	return nil
}
