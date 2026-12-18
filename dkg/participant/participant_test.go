package participant_test

import (
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/logicvoid0x/frost-go/dkg"
	"github.com/logicvoid0x/frost-go/dkg/participant"
	"github.com/logicvoid0x/frost-go/dkg/secret"
	"github.com/logicvoid0x/frost-go/group"
	"github.com/logicvoid0x/frost-go/sign"
	signsecret "github.com/logicvoid0x/frost-go/sign/secret"
)

// network is an in-memory run: every member's participant and the published messages.
type network struct {
	cfg      participant.Config
	ps       map[uint32]*participant.Participant
	commits  map[uint32]dkg.Commitment
	dealings map[uint32]map[uint32][]byte // dealer → recipient → ciphertext
}

func newNetwork(t *testing.T, ids []uint32, threshold uint32) *network {
	t.Helper()
	cfg := participant.Config{
		Domain: "frost-go-test", Session: 3, Context: dkg.PoKContext("test-chain", 3),
		Threshold: threshold, EvenY: true,
	}
	keys := map[uint32]group.Scalar{}
	for _, id := range ids {
		x, err := secret.RandomScalar(nil)
		require.NoError(t, err)
		keys[id] = x
		cfg.Members = append(cfg.Members, participant.Member{ID: id, EncKey: group.MulBase(&x)})
	}
	n := &network{cfg: cfg, ps: map[uint32]*participant.Participant{}, commits: map[uint32]dkg.Commitment{}, dealings: map[uint32]map[uint32][]byte{}}
	for _, id := range ids {
		poly, err := secret.NewPolynomial(nil, threshold)
		require.NoError(t, err)
		p, err := participant.New(cfg, id, keys[id], poly)
		require.NoError(t, err)
		n.ps[id] = p
	}
	return n
}

// commitAndDeal runs steps 1 and 2 for the given dealers, checking each commitment as
// a verifier would.
func (n *network) commitAndDeal(t *testing.T, dealers []uint32) {
	t.Helper()
	for _, id := range dealers {
		c, err := n.ps[id].Commitment(nil)
		require.NoError(t, err)
		require.NoError(t, dkg.VerifyCommitment(n.cfg.Context, id, n.cfg.Threshold, c))
		n.commits[id] = c
		ds, err := n.ps[id].Deal(nil)
		require.NoError(t, err)
		require.Len(t, ds, len(n.cfg.Members)-1)
		n.dealings[id] = map[uint32][]byte{}
		for _, d := range ds {
			require.Len(t, d.Ciphertext, dkg.ShareCiphertextLen)
			n.dealings[id][d.Recipient] = d.Ciphertext
		}
	}
}

func (n *network) encKey(id uint32) group.Point {
	for _, m := range n.cfg.Members {
		if m.ID == id {
			return m.EncKey
		}
	}
	panic("no member")
}

// finalize runs steps 3 and 4 for every member over the qualified dealers.
func (n *network) finalize(t *testing.T, qualified []uint32) map[uint32]group.KeyShare {
	t.Helper()
	q := map[uint32]dkg.Commitment{}
	for _, v := range qualified {
		q[v] = n.commits[v]
	}
	out := map[uint32]group.KeyShare{}
	for id, p := range n.ps {
		shares := map[uint32]group.Scalar{}
		for _, v := range qualified {
			if v == id {
				continue
			}
			s, err := p.Open(v, n.commits[v], n.dealings[v][id])
			require.NoError(t, err)
			shares[v] = s
		}
		ks, err := p.Finalize(q, shares)
		require.NoError(t, err)
		out[id] = ks
	}
	return out
}

// signWith signs a random message with the given members' shares and checks it.
func signWith(t *testing.T, shares map[uint32]group.KeyShare, signers []uint32) {
	t.Helper()
	gk, err := group.SerializePoint(shares[signers[0]].GroupKey)
	require.NoError(t, err)
	key, err := sign.NewKey(gk[:], group.TapTweak(shares[signers[0]].GroupKey, nil))
	require.NoError(t, err)
	msg := make([]byte, 32)
	_, _ = rand.Read(msg)
	nonces := map[uint32]signsecret.Nonces{}
	var cs []sign.Commitment
	for _, id := range signers {
		nn, err := signsecret.NewNonces(nil, shares[id].Secret)
		require.NoError(t, err)
		d, e, err := nn.Commitment()
		require.NoError(t, err)
		c, err := sign.ParseCommitment(id, d[:], e[:])
		require.NoError(t, err)
		cs = append(cs, c)
		nonces[id] = nn
	}
	sg, err := sign.NewSigning(key, msg, cs)
	require.NoError(t, err)
	var zs []group.Scalar
	for _, id := range signers {
		z, err := signsecret.Sign(sg, id, shares[id].Secret, nonces[id])
		require.NoError(t, err)
		require.True(t, sg.VerifyShares([]uint32{id}, []group.Point{shares[id].VerifyingShare}, z))
		zs = append(zs, z)
	}
	sig, err := sg.Aggregate(zs)
	require.NoError(t, err)
	require.True(t, sign.Verify(key, msg, sig))
}

// TestHonestRun: 3-of-5 with non-contiguous identifiers. Every member derives a share
// of the same even-y group key, and any 3 of them sign.
func TestHonestRun(t *testing.T) {
	ids := []uint32{2, 3, 7, 11, 40}
	sawNegated := false
	for round := 0; round < 6; round++ {
		n := newNetwork(t, ids, 3)
		n.commitAndDeal(t, ids)
		ks := n.finalize(t, ids)
		gk0, err := group.SerializePoint(ks[2].GroupKey)
		require.NoError(t, err)
		require.Equal(t, byte(0x02), gk0[0])
		var cs [][]group.Point
		for _, id := range ids {
			cs = append(cs, n.commits[id].Coefficients)
		}
		agg, err := dkg.AggregateCommitments(cs, 3, true)
		require.NoError(t, err)
		sawNegated = sawNegated || agg.Negated
		for _, id := range ids {
			require.NoError(t, ks[id].Check())
			require.True(t, group.EqualPoints(ks[id].GroupKey, agg.GroupKey()))
			y, err := agg.VerifyingShare(id)
			require.NoError(t, err)
			require.True(t, group.EqualPoints(y, ks[id].VerifyingShare), "verifiers compute the same verifying share")
		}
		signWith(t, ks, []uint32{2, 7, 40})
		signWith(t, ks, []uint32{3, 7, 11, 40})
	}
	require.True(t, sawNegated, "no odd-y group key drawn")
}

// TestCheatingDealer: a dealer sends one member a wrong share. The member's Open fails,
// its complaint is upheld, and the others finish without that dealer.
func TestCheatingDealer(t *testing.T) {
	ids := []uint32{1, 2, 3, 4}
	n := newNetwork(t, ids, 3)
	n.commitAndDeal(t, ids)
	// Dealer 4 replaces its share for member 2 with garbage of the right size.
	n.dealings[4][2] = append([]byte{}, n.dealings[4][1]...)

	_, err := n.ps[2].Open(4, n.commits[4], n.dealings[4][2])
	require.ErrorIs(t, err, participant.ErrBadShare)
	c, err := n.ps[2].Complain(nil, 4)
	require.NoError(t, err)
	fault, err := dkg.ResolveComplaint(n.cfg.Domain, n.cfg.Session, n.encKey(2), n.encKey(4), n.commits[4], n.dealings[4][2], c)
	require.NoError(t, err)
	require.True(t, fault)

	ks := n.finalize(t, []uint32{1, 2, 3})
	signWith(t, ks, []uint32{1, 3, 4})
	signWith(t, ks, []uint32{2, 3, 4})
}

// TestFalseComplaint: a member complains about a good share; the complaint blames it.
func TestFalseComplaint(t *testing.T) {
	ids := []uint32{1, 2, 3}
	n := newNetwork(t, ids, 2)
	n.commitAndDeal(t, ids)
	_, err := n.ps[3].Open(1, n.commits[1], n.dealings[1][3])
	require.NoError(t, err)
	c, err := n.ps[3].Complain(nil, 1)
	require.NoError(t, err)
	fault, err := dkg.ResolveComplaint(n.cfg.Domain, n.cfg.Session, n.encKey(3), n.encKey(1), n.commits[1], n.dealings[1][3], c)
	require.NoError(t, err)
	require.False(t, fault)
}

// TestMissingDealer: a member that never deals is left out of the qualified set; the
// others still finish, and the absent member can still derive its share from them.
func TestMissingDealer(t *testing.T) {
	ids := []uint32{1, 2, 3, 4}
	n := newNetwork(t, ids, 2)
	n.commitAndDeal(t, []uint32{1, 2, 3})
	_, err := n.ps[1].Open(4, dkg.Commitment{}, nil)
	require.ErrorIs(t, err, participant.ErrBadShare)
	ks := n.finalize(t, []uint32{1, 2, 3})
	signWith(t, ks, []uint32{1, 4})
}

func TestValidation(t *testing.T) {
	ids := []uint32{1, 2, 3}
	n := newNetwork(t, ids, 2)
	x, _ := secret.RandomScalar(nil)
	poly, _ := secret.NewPolynomial(nil, 2)
	_, err := participant.New(n.cfg, 1, x, poly)
	require.Error(t, err, "encryption key does not match")
	_, err = participant.New(n.cfg, 9, x, poly)
	require.Error(t, err, "not a member")
	bad := n.cfg
	bad.Threshold = 4
	require.Error(t, bad.Validate())
	bad = n.cfg
	bad.Members = []participant.Member{n.cfg.Members[1], n.cfg.Members[0]}
	require.Error(t, bad.Validate(), "order")
	_, err = n.ps[1].Complain(nil, 1)
	require.Error(t, err, "no complaint about oneself")
	_, err = n.ps[1].Finalize(map[uint32]dkg.Commitment{2: {}}, nil)
	require.Error(t, err, "missing share from a qualified dealer")
}
