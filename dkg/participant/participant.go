// FLAG FOR AUDIT: DKG participant (one member's side of the protocol in package dkg).

// Package participant runs one member of a frost-go DKG (see package dkg for the
// protocol). It produces this member's messages and, at the end, its KeyShare; it does
// not send or receive anything. The caller moves the messages (over a blockchain, a
// coordinator or a broadcast channel), enforces the phase deadlines and decides the
// qualified set of dealers, which every member must agree on.
//
// A run, for member p:
//
//	poly, _ := secret.NewPolynomial(nil, cfg.Threshold) // persist it before step 1
//	p, _ := participant.New(cfg, myID, myEncKey, poly)
//	c, _ := p.Commitment(nil)        // 1. broadcast; check others' with dkg.VerifyCommitment
//	ds, _ := p.Deal(nil)             // 2. send each Dealing to its recipient
//	s, err := p.Open(v, cv, ct)      // 3. for each dealer v; on ErrBadShare:
//	cmp, _ := p.Complain(nil, v)     //    publish; verifiers run dkg.ResolveComplaint
//	ks, _ := p.Finalize(qualified, shares) // 4. the member's KeyShare
//
// The polynomial is this member's secret for the run: persist it before the commitment
// leaves the process (a restart must re-send the same commitment) and delete it once
// the run is finalized.
package participant

import (
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/logicvoid0x/frost-go/dkg"
	"github.com/logicvoid0x/frost-go/dkg/secret"
	"github.com/logicvoid0x/frost-go/group"
)

// Member is one participant of a run: its identifier and its encryption public key,
// to which other members encrypt its shares.
type Member struct {
	ID     uint32
	EncKey group.Point
}

// Config is a run's public parameters, the same for every member.
type Config struct {
	// Domain separates this application's proofs and keys from other applications'.
	Domain dkg.Domain
	// Session numbers the run (for example a key epoch); it is bound into the share
	// ciphertexts so they cannot be replayed in another run.
	Session uint64
	// Context is bound into the proofs of knowledge (for example
	// dkg.PoKContext(chainID, epoch)).
	Context []byte
	// Threshold is the number of shares needed to sign (1..len(Members)).
	Threshold uint32
	// Members are all participants, in strictly increasing ID order.
	Members []Member
	// EvenY normalizes the group key to even y (the BIP-340 / Taproot convention).
	EvenY bool
}

// Validate checks the threshold, the member identifiers and keys.
func (c Config) Validate() error {
	n := len(c.Members)
	if n == 0 || c.Threshold == 0 || int(c.Threshold) > n {
		return fmt.Errorf("dkg: threshold %d out of range for %d members", c.Threshold, n)
	}
	for i, m := range c.Members {
		if _, err := group.Identifier(m.ID); err != nil {
			return err
		}
		if i > 0 && c.Members[i-1].ID >= m.ID {
			return errors.New("dkg: members not in strictly increasing id order")
		}
		if _, err := group.SerializePoint(m.EncKey); err != nil {
			return fmt.Errorf("dkg: member %d encryption key: %w", m.ID, err)
		}
	}
	return nil
}

func (c Config) member(id uint32) (Member, bool) {
	i, ok := slices.BinarySearchFunc(c.Members, id, func(m Member, id uint32) int {
		switch {
		case m.ID < id:
			return -1
		case m.ID > id:
			return 1
		}
		return 0
	})
	if !ok {
		return Member{}, false
	}
	return c.Members[i], true
}

// ErrBadShare is a dealer's share for this member that is missing, does not decrypt, or
// does not match the dealer's commitment: complain about it (Complain).
var ErrBadShare = errors.New("dkg: bad share")

// Participant is one member's side of a run.
type Participant struct {
	cfg    Config
	id     uint32
	encKey group.Scalar
	poly   []group.Scalar
}

// New returns member id's participant, with its encryption key (whose public key must
// be id's EncKey in cfg) and its dealer polynomial (cfg.Threshold coefficients, from
// secret.NewPolynomial).
func New(cfg Config, id uint32, encKey group.Scalar, poly []group.Scalar) (*Participant, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	m, ok := cfg.member(id)
	if !ok {
		return nil, fmt.Errorf("dkg: %d is not a member", id)
	}
	if !group.EqualPoints(group.MulBase(&encKey), m.EncKey) {
		return nil, fmt.Errorf("dkg: encryption key does not match member %d's public key", id)
	}
	if len(poly) != int(cfg.Threshold) {
		return nil, fmt.Errorf("dkg: polynomial has %d coefficients, want %d", len(poly), cfg.Threshold)
	}
	return &Participant{cfg: cfg, id: id, encKey: encKey, poly: slices.Clone(poly)}, nil
}

// ID is this member's identifier.
func (p *Participant) ID() uint32 { return p.id }

// Commitment is step 1: the commitments to this member's polynomial and a proof of
// knowledge of a_0, drawn from r (crypto/rand when nil). Each call makes a new, equally
// valid proof for the same commitments.
func (p *Participant) Commitment(r io.Reader) (dkg.Commitment, error) {
	proof, err := secret.ProofOfKnowledge(r, p.cfg.Context, p.id, p.poly[0])
	if err != nil {
		return dkg.Commitment{}, err
	}
	return dkg.Commitment{Coefficients: secret.Commitments(p.poly), Proof: proof}, nil
}

// shareKey is the key of the share ciphertext between this member and other, with
// dealer → recipient.
func (p *Participant) shareKey(other Member, dealer, recipient uint32) (key, ad []byte, err error) {
	ad = dkg.ShareAD(p.cfg.Session, dealer, recipient)
	key, err = dkg.ShareKey(p.cfg.Domain, dkg.ECDH(&p.encKey, other.EncKey), ad)
	return key, ad, err
}

// Deal is step 2: this member's share for every other member, encrypted to its key,
// in member order. Nonces are drawn from r (crypto/rand when nil).
func (p *Participant) Deal(r io.Reader) ([]dkg.Dealing, error) {
	out := make([]dkg.Dealing, 0, len(p.cfg.Members)-1)
	for _, m := range p.cfg.Members {
		if m.ID == p.id {
			continue
		}
		key, ad, err := p.shareKey(m, p.id, m.ID)
		if err != nil {
			return nil, err
		}
		share, err := secret.EvalPolynomial(p.poly, m.ID)
		if err != nil {
			return nil, err
		}
		ct, err := secret.SealShare(r, key, ad, share)
		share.Zero()
		if err != nil {
			return nil, err
		}
		out = append(out, dkg.Dealing{Recipient: m.ID, Ciphertext: ct})
	}
	return out, nil
}

// Open is step 3: it decrypts dealer's share for this member (ciphertext nil if the
// dealer sent none) and checks it against the dealer's commitment. It returns
// ErrBadShare when the share is missing, does not decrypt or does not check.
func (p *Participant) Open(dealer uint32, c dkg.Commitment, ciphertext []byte) (group.Scalar, error) {
	if dealer == p.id {
		return group.Scalar{}, errors.New("dkg: Open is for other dealers' shares")
	}
	m, ok := p.cfg.member(dealer)
	if !ok {
		return group.Scalar{}, fmt.Errorf("dkg: dealer %d is not a member", dealer)
	}
	if ciphertext == nil {
		return group.Scalar{}, fmt.Errorf("%w: dealer %d sent no share", ErrBadShare, dealer)
	}
	key, ad, err := p.shareKey(m, dealer, p.id)
	if err != nil {
		return group.Scalar{}, err
	}
	share, err := dkg.OpenShare(key, ad, ciphertext)
	if err != nil {
		return group.Scalar{}, fmt.Errorf("%w: dealer %d's share does not decrypt", ErrBadShare, dealer)
	}
	if !dkg.CheckShare(share, c.Coefficients, p.id) {
		return group.Scalar{}, fmt.Errorf("%w: dealer %d's share does not match its commitment", ErrBadShare, dealer)
	}
	return share, nil
}

// Complain is step 3 on a bad share: a complaint against dealer that reveals the ECDH
// secret with a DLEQ proof (randomness from r, crypto/rand when nil). Anyone can
// decide it with dkg.ResolveComplaint.
func (p *Participant) Complain(r io.Reader, dealer uint32) (dkg.Complaint, error) {
	m, ok := p.cfg.member(dealer)
	if !ok || dealer == p.id {
		return dkg.Complaint{}, fmt.Errorf("dkg: cannot complain about %d", dealer)
	}
	s, proof, err := secret.ProveDLEQ(r, p.cfg.Domain, p.encKey, m.EncKey)
	if err != nil {
		return dkg.Complaint{}, err
	}
	return dkg.Complaint{Dealer: dealer, Complainer: p.id, Secret: s, Proof: proof}, nil
}

// Finalize is step 4. qualified holds the commitments of the qualified dealers (which
// all members must agree on; this member's own included if it qualified) and shares
// the shares received from them (from Open). It returns this member's KeyShare:
// s_i = Σ_{v∈Q} f_v(i), negated with the group key under EvenY, checked against the
// verifying share Y_i computed from the summed commitments.
func (p *Participant) Finalize(qualified map[uint32]dkg.Commitment, shares map[uint32]group.Scalar) (group.KeyShare, error) {
	dealers := make([]uint32, 0, len(qualified))
	for v := range qualified {
		dealers = append(dealers, v)
	}
	slices.Sort(dealers)
	var s group.Scalar
	cs := make([][]group.Point, 0, len(dealers))
	for _, v := range dealers {
		if _, ok := p.cfg.member(v); !ok {
			return group.KeyShare{}, fmt.Errorf("dkg: qualified dealer %d is not a member", v)
		}
		c := qualified[v]
		cs = append(cs, c.Coefficients)
		var share group.Scalar
		if v == p.id {
			own, err := secret.EvalPolynomial(p.poly, p.id)
			if err != nil {
				return group.KeyShare{}, err
			}
			share = own
		} else {
			got, ok := shares[v]
			if !ok {
				return group.KeyShare{}, fmt.Errorf("dkg: no share from qualified dealer %d", v)
			}
			if !dkg.CheckShare(got, c.Coefficients, p.id) {
				return group.KeyShare{}, fmt.Errorf("%w: qualified dealer %d", ErrBadShare, v)
			}
			share = got
		}
		s.Add(&share)
		share.Zero()
	}
	agg, err := dkg.AggregateCommitments(cs, p.cfg.Threshold, p.cfg.EvenY)
	if err != nil {
		return group.KeyShare{}, err
	}
	if agg.Negated {
		s.Negate()
	}
	y, err := agg.VerifyingShare(p.id)
	if err != nil {
		return group.KeyShare{}, err
	}
	ks := group.KeyShare{ID: p.id, Secret: s, VerifyingShare: y, GroupKey: agg.GroupKey(), Threshold: p.cfg.Threshold}
	if err := ks.Check(); err != nil {
		return group.KeyShare{}, err
	}
	return ks, nil
}
