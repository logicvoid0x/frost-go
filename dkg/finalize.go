// FLAG FOR AUDIT: DKG finalization (group key, even-y normalization, verifying shares).

package dkg

import (
	"fmt"

	"github.com/logicvoid0x/frost-go/group"
)

// Aggregate is the public result of a DKG run over its qualified dealers.
type Aggregate struct {
	// Commitments are the summed commitments C_j = Σ_{v∈Q} C_{v,j}; C_0 is the group key.
	Commitments []group.Point
	// Negated reports that every C_j was negated so the group key has even y; each
	// member must then negate its secret share too.
	Negated bool
}

// GroupKey is the group public key Y = C_0.
func (a Aggregate) GroupKey() group.Point { return a.Commitments[0] }

// VerifyingShare is member id's verifying share Y_id = Σ_j id^j·C_j.
func (a Aggregate) VerifyingShare(id uint32) (group.Point, error) {
	y := EvalCommitment(a.Commitments, id)
	if group.IsIdentity(y) {
		return y, fmt.Errorf("dkg: cannot compute the verifying share of %d", id)
	}
	return y, nil
}

// AggregateCommitments sums the commitments of the qualified dealers (each with
// threshold coefficients). With evenY (the BIP-340 / Taproot convention), if the group
// key has odd y every summed commitment is negated and Negated is set.
func AggregateCommitments(qualified [][]group.Point, threshold uint32, evenY bool) (Aggregate, error) {
	if len(qualified) == 0 || threshold == 0 {
		return Aggregate{}, fmt.Errorf("dkg: no qualified dealers or zero threshold")
	}
	agg := make([]group.Point, threshold)
	for v, cs := range qualified {
		if len(cs) != int(threshold) {
			return Aggregate{}, fmt.Errorf("dkg: qualified dealer %d has %d coefficients, want %d", v, len(cs), threshold)
		}
		for j := range agg {
			agg[j] = group.AddPoints(agg[j], cs[j])
		}
	}
	gk, err := group.SerializePoint(agg[0])
	if err != nil {
		return Aggregate{}, err
	}
	out := Aggregate{Commitments: agg}
	if evenY && gk[0] == 0x03 {
		for j := range agg {
			agg[j] = group.NegPoint(agg[j])
		}
		out.Negated = true
	}
	return out, nil
}
