// FLAG FOR AUDIT: DKG complaint proofs (DLEQ) and their resolution. Public
// operations: any verifier can decide a complaint.

package dkg

import (
	"errors"

	"github.com/logicvoid0x/frost-go/group"
)

// Complaint is a recipient's accusation that a dealer's share is bad: the ECDH secret
// S = x_complainer·D_dealer and a 64-byte DLEQ proof (c ‖ z) that
// log_G(X_complainer) = log_D(S), so a verifier can decrypt the share without the
// complainer's key.
type Complaint struct {
	Dealer     uint32
	Complainer uint32
	Secret     group.Point
	Proof      []byte
}

// ErrInvalidComplaint is a complaint whose DLEQ proof does not verify. Reject it
// outright; it blames nobody.
var ErrInvalidComplaint = errors.New("dkg: invalid complaint proof")

// DLEQChallenge is c = H_tag(A ‖ B ‖ S ‖ R1 ‖ R2) mod n, tag d.DLEQTag(), for the
// statement log_G(A) = log_B(S) (all points compressed).
func DLEQChallenge(d Domain, a, b, s, r1, r2 group.Point) (group.Scalar, error) {
	var pre []byte
	for _, p := range []group.Point{a, b, s, r1, r2} {
		bz, err := group.SerializePoint(p)
		if err != nil {
			return group.Scalar{}, err
		}
		pre = append(pre, bz[:]...)
	}
	return group.ScalarFromHash(group.TaggedHash(d.DLEQTag(), pre)), nil
}

// VerifyDLEQ checks proof = c ‖ z (64 bytes) that log_G(A) = log_B(S): with
// R1 = z·G − c·A and R2 = z·B − c·S, c must equal DLEQChallenge(A, B, S, R1, R2).
func VerifyDLEQ(d Domain, a, b, s group.Point, proof []byte) bool {
	if len(proof) != 64 {
		return false
	}
	c, err := group.ParseScalar(proof[:32])
	if err != nil {
		return false
	}
	z, err := group.ParseScalar(proof[32:])
	if err != nil {
		return false
	}
	r1 := group.AddPoints(group.MulBase(&z), group.NegPoint(group.MulPoint(&c, a)))
	r2 := group.AddPoints(group.MulPoint(&z, b), group.NegPoint(group.MulPoint(&c, s)))
	r1.ToAffine()
	r2.ToAffine()
	if group.IsIdentity(r1) || group.IsIdentity(r2) {
		return false
	}
	want, err := DLEQChallenge(d, a, b, s, r1, r2)
	return err == nil && want.Equals(&c)
}

// ResolveComplaint decides a complaint in a run with the given domain and session.
// complainerKey and dealerKey are the members' encryption public keys, commitment the
// dealer's Commitment and ciphertext the dealer's ciphertext for the complainer (nil if
// the dealer sent none).
//
// It returns ErrInvalidComplaint if the DLEQ proof fails. Otherwise dealerAtFault is
// true when the share is missing, does not decrypt, or does not match the dealer's
// commitment, and false when the share is good (the complainer lied).
func ResolveComplaint(d Domain, session uint64, complainerKey, dealerKey group.Point, commitment Commitment, ciphertext []byte, c Complaint) (dealerAtFault bool, err error) {
	if !VerifyDLEQ(d, complainerKey, dealerKey, c.Secret, c.Proof) {
		return false, ErrInvalidComplaint
	}
	if ciphertext == nil {
		return true, nil
	}
	ad := ShareAD(session, c.Dealer, c.Complainer)
	key, err := ShareKey(d, c.Secret, ad)
	if err != nil {
		return true, nil
	}
	share, err := OpenShare(key, ad, ciphertext)
	if err != nil {
		return true, nil
	}
	return !CheckShare(share, commitment.Coefficients, c.Complainer), nil
}
