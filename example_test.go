package frostgo_test

import (
	"crypto/rand"
	"fmt"

	"github.com/logicvoid0x/frost-go/dkg"
	"github.com/logicvoid0x/frost-go/dkg/participant"
	dkgsecret "github.com/logicvoid0x/frost-go/dkg/secret"
	"github.com/logicvoid0x/frost-go/group"
	"github.com/logicvoid0x/frost-go/sign"
	"github.com/logicvoid0x/frost-go/sign/secret"
)

// Example runs a 2-of-3 distributed key generation in one process, then signs a
// message with two of the resulting shares under a BIP-86 Taproot key. In a real
// deployment each member runs on its own machine and the messages travel over the
// network; the steps are the same.
func Example() {
	ids := []uint32{1, 2, 3}
	cfg := participant.Config{
		Domain:    "example-app",                    // unique per application
		Session:   1,                                // numbers this run
		Context:   dkg.PoKContext("example-app", 1), // bound into the proofs
		Threshold: 2,
		EvenY:     true, // BIP-340 / Taproot convention
	}

	// Each member has an encryption key pair; the public keys are known to all.
	encKeys := map[uint32]group.Scalar{}
	for _, id := range ids {
		x, _ := dkgsecret.RandomScalar(nil)
		encKeys[id] = x
		cfg.Members = append(cfg.Members, participant.Member{ID: id, EncKey: group.MulBase(&x)})
	}

	// Step 1: every member commits to a fresh polynomial.
	members := map[uint32]*participant.Participant{}
	commits := map[uint32]dkg.Commitment{}
	for _, id := range ids {
		poly, _ := dkgsecret.NewPolynomial(nil, cfg.Threshold) // persist before sending
		p, err := participant.New(cfg, id, encKeys[id], poly)
		if err != nil {
			panic(err)
		}
		members[id] = p
		c, _ := p.Commitment(nil)
		if err := dkg.VerifyCommitment(cfg.Context, id, cfg.Threshold, c); err != nil {
			panic(err)
		}
		commits[id] = c
	}

	// Step 2: every member deals an encrypted share to every other member.
	inbox := map[uint32]map[uint32][]byte{} // recipient → dealer → ciphertext
	for _, id := range ids {
		ds, _ := members[id].Deal(nil)
		for _, d := range ds {
			if inbox[d.Recipient] == nil {
				inbox[d.Recipient] = map[uint32][]byte{}
			}
			inbox[d.Recipient][id] = d.Ciphertext
		}
	}

	// Steps 3 and 4: each member checks its shares (a bad one would be a complaint)
	// and derives its key share. All dealers qualified.
	keys := map[uint32]group.KeyShare{}
	for _, id := range ids {
		shares := map[uint32]group.Scalar{}
		for dealer, ct := range inbox[id] {
			s, err := members[id].Open(dealer, commits[dealer], ct)
			if err != nil {
				panic(err) // participant.ErrBadShare: Complain instead
			}
			shares[dealer] = s
		}
		ks, err := members[id].Finalize(commits, shares)
		if err != nil {
			panic(err)
		}
		keys[id] = ks
	}

	// Signing with members 1 and 3 for the BIP-86 output key of the group key.
	gk, _ := group.SerializePoint(keys[1].GroupKey)
	key, _ := sign.NewKey(gk[:], group.TapTweak(keys[1].GroupKey, nil))
	msg := make([]byte, 32)
	_, _ = rand.Read(msg)
	signers := []uint32{1, 3}

	// Round 1: nonces and commitments (persist nonces before publishing; see noncestore).
	nonces := map[uint32]secret.Nonces{}
	var cs []sign.Commitment
	for _, id := range signers {
		n, _ := secret.NewNonces(nil, keys[id].Secret)
		d, e, _ := n.Commitment()
		c, _ := sign.ParseCommitment(id, d[:], e[:])
		nonces[id], cs = n, append(cs, c)
	}

	// Round 2: signature shares, checked and aggregated.
	sg, err := sign.NewSigning(key, msg, cs)
	if err != nil {
		panic(err)
	}
	var zs []group.Scalar
	for _, id := range signers {
		z, _ := secret.Sign(sg, id, keys[id].Secret, nonces[id])
		if !sg.VerifyShares([]uint32{id}, []group.Point{keys[id].VerifyingShare}, z) {
			panic("bad share")
		}
		zs = append(zs, z)
	}
	sig, err := sg.Aggregate(zs)
	if err != nil {
		panic(err)
	}
	fmt.Println(len(sig), sign.Verify(key, msg, sig))
	// Output: 64 true
}
