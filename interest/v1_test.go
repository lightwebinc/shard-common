package interest

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// A toy signer for tests: the signature is the key followed by the SHA-256
// of the key and the signed bytes. It proves nothing, but it lets the tests
// see exactly which bytes were signed, by whom, and tampering.
func toySign(key string) func([]byte) ([]byte, error) {
	return func(signed []byte) ([]byte, error) {
		h := sha256.Sum256(append([]byte(key), signed...))
		return append([]byte(key), h[:]...), nil
	}
}

type toyAuth struct {
	mu      sync.Mutex
	allowed map[string]bool // keys accepted; nil accepts any signed key
	open    bool            // unsigned messages are accepted too
	admit   map[TopicID]Status
	proved  map[TopicID]Status // the answer when a proof is presented, if listed
	proofs  [][]byte           // proof values seen by Admit
	objects [][]byte
	objSt   Status
	terms   []byte
}

func (a *toyAuth) Verify(_ string, _ netip.AddrPort, signed, sig []byte) ([]byte, bool) {
	if sig == nil {
		return nil, a.open
	}
	if len(sig) < 32 {
		return nil, false
	}
	key := sig[:len(sig)-32]
	h := sha256.Sum256(append(bytes.Clone(key), signed...))
	if !bytes.Equal(h[:], sig[len(sig)-32:]) {
		return nil, false
	}
	if a.allowed != nil && !a.allowed[string(key)] {
		return nil, false
	}
	return key, true
}

func (a *toyAuth) Admit(_ string, _ []byte, t TopicID, proof []byte) Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	if proof != nil {
		a.proofs = append(a.proofs, bytes.Clone(proof))
		if st, ok := a.proved[t]; ok {
			return st
		}
	}
	return a.admit[t]
}

func (a *toyAuth) Object(_ string, _ []byte, _ byte, obj []byte) Status {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.objects = append(a.objects, bytes.Clone(obj))
	return a.objSt
}

func (a *toyAuth) Terms(string) []byte { return a.terms }

func signedPair(t *testing.T, auth *toyAuth, pol *testPolicy, sign func([]byte) ([]byte, error)) (*simNet, *Client, *Receiver) {
	n := newSim(t, 7)
	r := NewReceiver(ReceiverConfig{Policy: pol, Authorizer: auth})
	c := NewClient(ClientConfig{SenderID: 77, Upstreams: []netip.AddrPort{rcvAddr}, Sign: sign})
	n.addReceiver(rcvAddr, r)
	n.addClient(cliAddr, c)
	return n, c, r
}

func TestSplitSignature(t *testing.T) {
	m := Announce{Header: Header{Version: Version, SenderID: 1, Seq: 1}, Records: []Record{{Topic: topic("x"), Lifetime: 9}}}
	body, _ := m.Append(nil)
	pkt := AppendSignature(bytes.Clone(body), []byte("sig"))
	a, err := DecodeAnnounce(pkt)
	if err != nil {
		t.Fatal(err)
	}
	signed, sig, rest, err := SplitSignature(pkt, a.Ext)
	if err != nil || !bytes.Equal(signed, body) || string(sig) != "sig" || len(rest) != 0 {
		t.Fatalf("split: %x %q %x %v", signed, sig, rest, err)
	}
	// Another extension before the signature stays in the area.
	m.Ext = AppendTLV(nil, 0x41, []byte{1})
	body, _ = m.Append(nil)
	pkt = AppendSignature(bytes.Clone(body), []byte("s"))
	a, _ = DecodeAnnounce(pkt)
	signed, sig, rest, err = SplitSignature(pkt, a.Ext)
	if err != nil || !bytes.Equal(signed, body) || string(sig) != "s" || !bytes.Equal(rest, m.Ext) {
		t.Fatalf("split with another extension: %v", err)
	}
	// A signature that is not last is malformed.
	m.Ext = AppendTLV(AppendSignature(nil, []byte("s")), 0x41, nil)
	pkt, _ = m.Append(nil)
	a, _ = DecodeAnnounce(pkt)
	if _, _, _, err := SplitSignature(pkt, a.Ext); !errors.Is(err, ErrMalformed) {
		t.Fatalf("signature not last: %v", err)
	}
	// None at all.
	if s, sg, _, err := SplitSignature(body[:HeaderSize], nil); err != nil || sg != nil || len(s) != HeaderSize {
		t.Fatal("unsigned")
	}
}

func TestProofRoundTrip(t *testing.T) {
	obj := bytes.Repeat([]byte{7}, 100)
	m := Proof{Header: Header{Version: Version, SenderID: 5, Token: 6, Seq: 7}, Kind: ObjectSheet, Total: 100, Offset: 40,
		Hash: sha256.Sum256(obj), Piece: obj[40:90], Ext: AppendTLV(nil, 0x41, []byte{2})}
	b, err := m.Append(nil)
	if err != nil || len(b) != HeaderSize+ProofBodySize+50+4 {
		t.Fatalf("append: %d %v", len(b), err)
	}
	d, err := DecodeProof(b)
	if err != nil || d.Kind != ObjectSheet || d.Total != 100 || d.Offset != 40 || d.Hash != m.Hash ||
		!bytes.Equal(d.Piece, obj[40:90]) || !bytes.Equal(d.Ext, m.Ext) || d.Type != MsgProof {
		t.Fatalf("decode: %+v %v", d, err)
	}
	m.Offset = 60 // 60 + 50 runs past 100
	b, _ = m.Append(nil)
	if _, err := DecodeProof(b); !errors.Is(err, ErrMalformed) {
		t.Fatalf("piece past object: %v", err)
	}
	if _, err := DecodeProof(b[:HeaderSize+10]); !errors.Is(err, ErrShort) {
		t.Fatalf("short: %v", err)
	}
	if MaxPiece+HeaderSize+ProofBodySize+SignatureRoom != MaxDatagram {
		t.Fatal("MaxPiece leaves no room for a signature")
	}
}

func TestSignedModeAdmitsListedKeysOnly(t *testing.T) {
	auth := &toyAuth{allowed: map[string]bool{"k1": true}, terms: []byte("terms-v")}
	n, c, r := signedPair(t, auth, &testPolicy{}, toySign("k1"))
	ts := topics("s", 50)
	for _, x := range ts {
		c.Add(x)
	}
	n.kick()
	n.run(time.Second)
	if got := r.Live("p"); len(got) != 50 {
		t.Fatalf("signed client: %d live", len(got))
	}
	u := c.Upstreams()[0]
	if !u.Synced || string(u.Terms) != "terms-v" {
		t.Fatalf("upstream: synced %v terms %q", u.Synced, u.Terms)
	}

	// An unsigned client at another address is refused, and so is a key
	// the hop does not list.
	for _, sign := range []func([]byte) ([]byte, error){nil, toySign("k2")} {
		addr := ap("[2001:db8::11]:40000")
		if sign != nil {
			addr = ap("[2001:db8::12]:40000")
		}
		c2 := NewClient(ClientConfig{SenderID: 78, Upstreams: []netip.AddrPort{rcvAddr}, Sign: sign})
		n.addClient(addr, c2)
		c2.Add(topic("intruder"))
		n.kick()
		n.run(time.Second)
		if r.IsLive("p", topic("intruder")) || c2.Upstreams()[0].Stats.Signature == 0 {
			t.Fatalf("refused client %v: live %v stats %+v", sign != nil, r.IsLive("p", topic("intruder")), c2.Upstreams()[0].Stats)
		}
		n.clients[addr].off = true
	}
	if r.Stats().BadSignatures == 0 {
		t.Fatal("no signature refusals counted")
	}
}

func TestTamperedSignedMessageIsRefused(t *testing.T) {
	auth := &toyAuth{}
	pol := &testPolicy{}
	r := NewReceiver(ReceiverConfig{Policy: pol, Authorizer: auth})
	now := time.Unix(1_700_000_000, 0)
	tok := r.token(cliAddr, 9)
	m := Announce{Header: Header{Version: Version, SenderID: 9, Token: tok, Seq: 1}, Records: []Record{{Topic: topic("x"), Lifetime: 60}}}
	body, _ := m.Append(nil)
	sig, _ := toySign("k")(body)
	pkt := AppendSignature(bytes.Clone(body), sig)
	bad := bytes.Clone(pkt)
	bad[HeaderSize] ^= 1 // another topic
	a, err := DecodeAck(r.Handle(cliAddr, bad, now))
	if err != nil || a.Result != ResultSignature || r.IsLive("p", topic("x")) {
		t.Fatalf("tampered: %+v %v", a, err)
	}
	a, err = DecodeAck(r.Handle(cliAddr, pkt, now))
	if err != nil || a.Result != ResultOK || a.Version != Version || !r.IsLive("p", topic("x")) {
		t.Fatalf("intact: %+v %v", a, err)
	}
	// The same datagram again is stale, so a captured one cannot be replayed.
	if a, _ = DecodeAck(r.Handle(cliAddr, pkt, now)); a.Result != ResultStale {
		t.Fatalf("replay: %v", a.Result)
	}
	// The same sender signing with another key starts over.
	m.Seq = 2
	m.Records = nil
	body, _ = m.Append(nil)
	sig, _ = toySign("other")(body)
	if a, _ = DecodeAck(r.Handle(cliAddr, AppendSignature(body, sig), now)); a.Result != ResultOK || r.IsLive("p", topic("x")) {
		t.Fatalf("new key: %v live %v", a.Result, r.IsLive("p", topic("x")))
	}
}

func TestVersionZeroStillServed(t *testing.T) {
	// A version 1 hop with no authorizer serves a version 0 sender, and a
	// signing sender, whose signature it skips.
	for _, sign := range []func([]byte) ([]byte, error){nil, toySign("k")} {
		n := newSim(t, 3)
		r := NewReceiver(ReceiverConfig{Policy: &testPolicy{}})
		c := NewClient(ClientConfig{SenderID: 77, Upstreams: []netip.AddrPort{rcvAddr}, Sign: sign})
		n.addReceiver(rcvAddr, r)
		n.addClient(cliAddr, c)
		var sawVersion byte = 0xFF
		n.tap = func(from, _ netip.AddrPort, data []byte) {
			if from == cliAddr {
				h, _ := DecodeHeader(data)
				sawVersion = h.Version
			}
		}
		c.Add(topic("a"))
		n.kick()
		n.run(time.Second)
		want := Version0
		if sign != nil {
			want = Version
		}
		if !r.IsLive("p", topic("a")) || sawVersion != want || !c.Upstreams()[0].Synced {
			t.Fatalf("sign %v: live %v version %d", sign != nil, r.IsLive("p", topic("a")), sawVersion)
		}
	}
}

func TestAdmitDecidesMeteredTopics(t *testing.T) {
	free, paid, ending, none := topic("free"), topic("paid"), topic("ending"), topic("none")
	auth := &toyAuth{admit: map[TopicID]Status{none: StatusProofRequired, ending: StatusProofEnding}}
	pol := &testPolicy{listed: map[TopicID]bool{free: true}, quota: 0} // every metered topic is past the quota
	n, c, r := signedPair(t, auth, pol, toySign("k"))
	c.Add(free)
	c.Add(none)
	c.Add(ending)
	c.Set(paid, AppendProof(nil, ProofCarrier, []byte("carrier")))
	n.kick()
	n.run(time.Second)
	if !r.IsLive("p", free) || !r.IsLive("p", paid) || !r.IsLive("p", ending) || r.IsLive("p", none) {
		t.Fatalf("live: %v", r.Live("p"))
	}
	if c.Status(none) != StatusProofRequired || c.Status(ending) != StatusProofEnding || !c.Status(ending).Served() {
		t.Fatalf("statuses: %v %v", c.Status(none), c.Status(ending))
	}
	auth.mu.Lock()
	if len(auth.proofs) != 1 || string(auth.proofs[0]) != "\x01carrier" {
		t.Fatalf("proofs: %q", auth.proofs)
	}
	// The admission is withdrawn: re-evaluation drops the topic.
	auth.admit[paid] = StatusProofRefused
	auth.mu.Unlock()
	r.Reevaluate("p", n.now)
	if r.IsLive("p", paid) || !r.IsLive("p", free) {
		t.Fatal("re-evaluation kept a topic whose admission ended")
	}
}

func boughtOf(r *Receiver, p string) (metered, bought int) {
	for _, st := range r.PrincipalStats() {
		if st.Principal == p {
			return st.Metered, st.Bought
		}
	}
	return 0, 0
}

// TestQuotaThenBought: the quota's slots need nothing; past them the
// authorizer sells topics, which do not fill the quota, and one whose
// admission ends takes a free slot or goes.
func TestQuotaThenBought(t *testing.T) {
	a, b, c3, d := topic("a"), topic("b"), topic("c"), topic("d")
	auth := &toyAuth{admit: map[TopicID]Status{a: StatusProofRequired, b: StatusProofRequired, d: StatusProofRequired}}
	pol := &testPolicy{listed: map[TopicID]bool{}, quota: 1}
	n, cl, r := signedPair(t, auth, pol, toySign("k"))
	cl.Add(a) // inside the quota: the authorizer is not asked, though it would refuse
	n.kick()
	n.run(time.Second)
	cl.Add(b) // past it with no proof
	cl.Set(c3, AppendProof(nil, ProofCarrier, []byte("stamp")))
	n.kick()
	n.run(time.Second)
	if !r.IsLive("p", a) || r.IsLive("p", b) || !r.IsLive("p", c3) {
		t.Fatalf("live: %v", r.Live("p"))
	}
	if cl.Status(b) != StatusProofRequired {
		t.Fatalf("past the quota with no proof: %v", cl.Status(b))
	}
	if m, bo := boughtOf(r, "p"); m != 2 || bo != 1 {
		t.Fatalf("metered %d, bought %d", m, bo)
	}
	// The bought topic's admission ends while the quota is full: it goes.
	auth.mu.Lock()
	auth.admit[c3] = StatusProofRefused
	auth.mu.Unlock()
	r.Reevaluate("p", n.now)
	if r.IsLive("p", c3) || !r.IsLive("p", a) {
		t.Fatalf("after its admission ended: %v", r.Live("p"))
	}
	// Bought again; then a slot frees and the admission ends: it stays, in the slot.
	auth.mu.Lock()
	auth.admit[c3] = StatusOK
	auth.mu.Unlock()
	cl.Set(c3, AppendProof(nil, ProofCarrier, []byte("stamp2")))
	n.kick()
	n.run(time.Second)
	cl.Remove(a)
	n.kick()
	n.run(time.Second)
	auth.mu.Lock()
	auth.admit[c3] = StatusProofRefused
	asked := len(auth.proofs)
	auth.mu.Unlock()
	// Its next proof is not asked for: the free slot holds it first.
	cl.Set(c3, AppendProof(nil, ProofCarrier, []byte("stamp3")))
	n.kick()
	n.run(time.Second)
	auth.mu.Lock()
	again := len(auth.proofs)
	auth.mu.Unlock()
	if again != asked || !r.IsLive("p", c3) {
		t.Fatalf("a bought topic with a free slot: proofs %d -> %d, live %v", asked, again, r.IsLive("p", c3))
	}
	r.Reevaluate("p", n.now)
	if !r.IsLive("p", c3) {
		t.Fatal("a topic whose admission ended lost a free slot")
	}
	if m, bo := boughtOf(r, "p"); m != 1 || bo != 0 {
		t.Fatalf("metered %d, bought %d", m, bo)
	}
	// The quota is full again: d past it.
	cl.Add(d)
	n.kick()
	n.run(time.Second)
	if r.IsLive("p", d) || cl.Status(d) != StatusProofRequired {
		t.Fatalf("d: %v", cl.Status(d))
	}
}

// TestAuthorizerSellingNothing: past the quota, an authorizer that sells
// nothing leaves the quota's own refusal.
func TestAuthorizerSellingNothing(t *testing.T) {
	for _, c := range []struct {
		quota int
		want  Status
	}{{1, StatusOverCap}, {0, StatusOutsideBound}} {
		a, b := topic("a"), topic("b")
		auth := &toyAuth{admit: map[TopicID]Status{a: StatusUnsupported, b: StatusUnsupported}}
		n, cl, r := signedPair(t, auth, &testPolicy{listed: map[TopicID]bool{}, quota: c.quota}, toySign("k"))
		cl.Add(a)
		n.kick()
		n.run(time.Second)
		cl.Add(b)
		n.kick()
		n.run(time.Second)
		if r.IsLive("p", b) || cl.Status(b) != c.want {
			t.Fatalf("quota %d: %v, want %v", c.quota, cl.Status(b), c.want)
		}
		if c.quota == 1 && !r.IsLive("p", a) {
			t.Fatalf("quota 1: the slot's topic is not live")
		}
	}
}

func TestProofObjectAssembly(t *testing.T) {
	auth := &toyAuth{open: true}
	r := NewReceiver(ReceiverConfig{Policy: &testPolicy{}, Authorizer: auth, MaxProofObject: 4000})
	now := time.Unix(1_700_000_000, 0)
	tok := r.token(cliAddr, 9)
	obj := make([]byte, 2500)
	for i := range obj {
		obj[i] = byte(i * 7)
	}
	h := sha256.Sum256(obj)
	seq := uint64(0)
	send := func(off, n int, hash [32]byte, total uint32) *Ack {
		seq++
		m := Proof{Header: Header{Version: Version, SenderID: 9, Token: tok, Seq: seq}, Kind: ObjectSheet,
			Total: total, Offset: uint32(off), Hash: hash, Piece: obj[off : off+n]}
		b, err := m.Append(nil)
		if err != nil {
			t.Fatal(err)
		}
		a, err := DecodeAck(r.Handle(cliAddr, b, now))
		if err != nil || a.Result != ResultOK {
			t.Fatalf("piece answer %+v %v", a, err)
		}
		return a
	}
	// Out of order, with an overlap.
	for i, p := range [][2]int{{1000, 1000}, {2000, 500}, {900, 200}, {0, 1000}} {
		a := send(p[0], p[1], h, 2500)
		// The piece that finishes the object carries its status, OK too.
		if last := i == 3; (len(a.Statuses) != 0) != last || (last && a.Statuses[0].Status != StatusOK) {
			t.Fatalf("piece %v: %+v", p, a.Statuses)
		}
	}
	// Sent again after the object finished: the same answer.
	if a := send(0, 1000, h, 2500); len(a.Statuses) != 1 || a.Statuses[0].Status != StatusOK {
		t.Fatalf("finished object's piece again: %+v", a.Statuses)
	}
	if len(auth.objects) != 1 || !bytes.Equal(auth.objects[0], obj) || r.Stats().ProofObjects != 1 {
		t.Fatalf("objects: %d", len(auth.objects))
	}
	// A wrong hash is refused once whole.
	bad := h
	bad[0] ^= 1
	send(0, 1000, bad, 2500)
	send(1000, 1000, bad, 2500)
	if a := send(2000, 500, bad, 2500); len(a.Statuses) != 1 || a.Statuses[0].Status != StatusProofRefused {
		t.Fatalf("bad hash: %+v", a.Statuses)
	}
	// Too large for this hop.
	if a := send(0, 10, h, 5000); len(a.Statuses) != 1 || a.Statuses[0].Status != StatusProofRefused {
		t.Fatalf("too large: %+v", a.Statuses)
	}
	// The authorizer's refusal reaches the sender.
	auth.objSt = StatusProofRefused
	send(0, 1000, h, 2500)
	send(1000, 1000, h, 2500)
	if a := send(2000, 500, h, 2500); len(a.Statuses) != 1 || a.Statuses[0].Status != StatusProofRefused {
		t.Fatalf("authorizer refusal: %+v", a.Statuses)
	}
	// Version 0 has no PROOF, and a hop without an authorizer takes none.
	m := Proof{Header: Header{Version: Version0, SenderID: 9, Token: tok, Seq: 99}, Total: 1, Piece: []byte{1}}
	b, _ := m.Append(nil)
	if a, _ := DecodeAck(r.Handle(cliAddr, b, now)); a.Result != ResultVersion {
		t.Fatalf("version 0 proof: %v", a.Result)
	}
	plain := NewReceiver(ReceiverConfig{Policy: &testPolicy{}})
	m.Version, m.Token = Version, plain.token(cliAddr, 9)
	b, _ = m.Append(nil)
	if a, _ := DecodeAck(plain.Handle(cliAddr, b, now)); len(a.Statuses) != 1 || a.Statuses[0].Status != StatusUnsupported {
		t.Fatalf("no authorizer: %+v", a)
	}
}

func TestSignedAnnounceLeavesRoomForTheSignature(t *testing.T) {
	var sizes []int
	auth := &toyAuth{}
	n, c, _ := signedPair(t, auth, &testPolicy{}, func(signed []byte) ([]byte, error) {
		return bytes.Repeat([]byte{1}, MaxSignature), nil // the largest; the toy auth refuses it
	})
	n.tap = func(from, _ netip.AddrPort, data []byte) {
		if from == cliAddr {
			sizes = append(sizes, len(data))
		}
	}
	for _, x := range topics("big", 200) {
		c.Add(x)
	}
	n.kick()
	n.run(time.Second)
	if len(sizes) == 0 {
		t.Fatal("nothing sent")
	}
	for _, s := range sizes {
		if s > MaxDatagram {
			t.Fatalf("datagram of %d bytes", s)
		}
	}
}

func TestCapturedDatagramIsNotReplayedAfterTheSessionIsForgotten(t *testing.T) {
	auth := &toyAuth{}
	r := NewReceiver(ReceiverConfig{Policy: &testPolicy{}, Authorizer: auth, SenderIdle: time.Minute})
	now := time.Unix(1_700_000_000, 0)
	r.Tick(now)
	m := Announce{Header: Header{Version: Version, SenderID: 9, Token: r.token(cliAddr, 9), Seq: 1}, Records: []Record{{Topic: topic("x"), Lifetime: 30}}}
	body, _ := m.Append(nil)
	sig, _ := toySign("k")(body)
	pkt := AppendSignature(body, sig)
	if a, _ := DecodeAck(r.Handle(cliAddr, pkt, now)); a.Result != ResultOK {
		t.Fatalf("first: %v", a.Result)
	}
	// The topic expires and the idle sender is forgotten.
	for i := 1; i <= 5; i++ {
		r.Tick(now.Add(time.Duration(i) * time.Minute))
	}
	if r.Stats().Senders != 0 {
		t.Fatal("sender not forgotten")
	}
	a, _ := DecodeAck(r.Handle(cliAddr, pkt, now.Add(5*time.Minute)))
	if a.Result != ResultToken || r.IsLive("p", topic("x")) {
		t.Fatalf("replay after forget: %v live %v", a.Result, r.IsLive("p", topic("x")))
	}
}

func TestTokenRollsOverForALiveSender(t *testing.T) {
	// A sender that keeps talking adopts each new token and is never
	// interrupted.
	n := newSim(t, 11)
	r := NewReceiver(ReceiverConfig{Policy: &testPolicy{}, SenderIdle: 2 * time.Minute, Lifetimes: Lifetimes{Min: 10, Default: 30, Max: 120}})
	c := NewClient(ClientConfig{SenderID: 77, Upstreams: []netip.AddrPort{rcvAddr}})
	n.addReceiver(rcvAddr, r)
	n.addClient(cliAddr, c)
	c.Add(topic("y"))
	n.kick()
	for i := 0; i < 20; i++ {
		n.run(30 * time.Second)
		if !r.IsLive("p", topic("y")) {
			t.Fatalf("lost the topic at step %d", i)
		}
	}
	if c.Upstreams()[0].Stats.Syncs > 1 {
		t.Fatalf("token roll caused replays: %+v", c.Upstreams()[0].Stats)
	}
}

func TestOldKeyDatagramDoesNotEndTheNewKeySession(t *testing.T) {
	r := NewReceiver(ReceiverConfig{Policy: &testPolicy{}, Authorizer: &toyAuth{}})
	now := time.Unix(1_700_000_000, 0)
	tok := r.token(cliAddr, 9)
	signed := func(key string, seq uint64, tp string) []byte {
		m := Announce{Header: Header{Version: Version, SenderID: 9, Token: tok, Seq: seq}, Records: []Record{{Topic: topic(tp), Lifetime: 60}}}
		b, _ := m.Append(nil)
		sig, _ := toySign(key)(b)
		return AppendSignature(b, sig)
	}
	old := signed("k1", 1, "a")
	r.Handle(cliAddr, old, now)
	r.Handle(cliAddr, signed("k2", 2, "b"), now)
	if a, _ := DecodeAck(r.Handle(cliAddr, old, now)); a.Result != ResultStale || !r.IsLive("p", topic("b")) {
		t.Fatalf("old key replay: %v live %v", a.Result, r.IsLive("p", topic("b")))
	}
}

func TestLostAnswerToTheLastPiece(t *testing.T) {
	auth := &toyAuth{open: true, objSt: StatusProofRefused}
	r := NewReceiver(ReceiverConfig{Policy: &testPolicy{}, Authorizer: auth})
	now := time.Unix(1_700_000_000, 0)
	obj := []byte("a sheet")
	m := Proof{Header: Header{Version: Version, SenderID: 9, Token: r.token(cliAddr, 9), Seq: 1}, Kind: ObjectSheet,
		Total: uint32(len(obj)), Hash: sha256.Sum256(obj), Piece: obj}
	for seq := uint64(1); seq <= 2; seq++ {
		m.Seq = seq
		b, _ := m.Append(nil)
		a, _ := DecodeAck(r.Handle(cliAddr, b, now))
		if len(a.Statuses) != 1 || a.Statuses[0].Status != StatusProofRefused {
			t.Fatalf("try %d: %+v", seq, a.Statuses)
		}
	}
	if len(auth.objects) != 1 {
		t.Fatalf("object checked %d times", len(auth.objects))
	}
}

func TestUnsignableMessageIsNotSent(t *testing.T) {
	n := newSim(t, 5)
	r := NewReceiver(ReceiverConfig{Policy: &testPolicy{}})
	c := NewClient(ClientConfig{SenderID: 77, Upstreams: []netip.AddrPort{rcvAddr}, Sign: func([]byte) ([]byte, error) {
		return nil, errors.New("no key")
	}})
	n.addReceiver(rcvAddr, r)
	n.addClient(cliAddr, c)
	c.Add(topic("z"))
	n.kick()
	n.run(time.Second)
	if r.Stats().Datagrams != 0 || c.Upstreams()[0].Stats.SignErrors == 0 {
		t.Fatalf("an unsigned message was sent: %d datagrams", r.Stats().Datagrams)
	}
}

// A sender refused for its key keeps asking slowly; once the hop takes the
// key (the customer registered it) and pokes, the sender replays at once
// instead of at the end of its pause.
func TestPokeEndsTheSignaturePause(t *testing.T) {
	auth := &toyAuth{allowed: map[string]bool{"k1": true}}
	n, c, r := signedPair(t, auth, &testPolicy{}, toySign("k2"))
	c.Add(topic("rotated"))
	n.kick()
	n.run(time.Second)
	if r.IsLive("p", topic("rotated")) || c.Upstreams()[0].Stats.Signature == 0 {
		t.Fatal("an unlisted key was not refused")
	}
	auth.mu.Lock()
	auth.allowed["k2"] = true
	auth.mu.Unlock()
	n.run(time.Second)
	if r.IsLive("p", topic("rotated")) {
		t.Fatal("the pause did not hold before the poke")
	}
	c.Poke(rcvAddr, n.now)
	n.kick()
	n.run(2 * time.Second)
	if !r.IsLive("p", topic("rotated")) {
		t.Fatalf("not live 2 s after the poke: %+v", c.Upstreams()[0])
	}
}

// A Busy pause is the hop's back-pressure: a poke, which anyone can send,
// does not end it.
func TestPokeLeavesABusyPause(t *testing.T) {
	c := NewClient(ClientConfig{SenderID: 79, Upstreams: []netip.AddrPort{rcvAddr}})
	now := time.Unix(1_700_000_000, 0)
	u := c.ups[0]
	u.pausedUntil, u.pauseConfig = now.Add(10*time.Second).UnixNano(), false
	c.Poke(rcvAddr, now)
	if u.pausedUntil != now.Add(10*time.Second).UnixNano() {
		t.Fatal("a poke ended a Busy pause")
	}
	u.pauseConfig = true
	c.Poke(rcvAddr, now.Add(2*time.Second))
	if u.pausedUntil > now.Add(2*time.Second).UnixNano() {
		t.Fatal("a poke did not end a refusal pause")
	}
}

// The hop's keys change under a relay still in its first replay, its sweep
// held as after a restart: a wrong key, then the right one again. Each
// change drops the principal and pokes, as an edge does. The relay is held
// again within a second of the right key, not at the end of its hold.
func TestRotationDuringTheSweepHold(t *testing.T) {
	auth := &toyAuth{allowed: map[string]bool{"k1": true}}
	n := newSim(t, 7)
	r := NewReceiver(ReceiverConfig{Policy: &testPolicy{}, Authorizer: auth})
	c := NewClient(ClientConfig{SenderID: 77, Upstreams: []netip.AddrPort{rcvAddr}, Sign: toySign("k1"), SweepHold: 100 * time.Second})
	n.addReceiver(rcvAddr, r)
	n.addClient(cliAddr, c)
	c.Add(topic("held"))
	n.kick()
	n.run(time.Second)
	if !r.IsLive("p", topic("held")) {
		t.Fatal("not live at the start")
	}
	set := func(k string) {
		auth.mu.Lock()
		auth.allowed = map[string]bool{k: true}
		auth.mu.Unlock()
		r.DropPrincipal("p")
		c.Poke(rcvAddr, n.now)
		n.kick()
	}
	set("k2")
	n.run(10 * time.Second)
	if r.IsLive("p", topic("held")) {
		t.Fatal("held under a removed key")
	}
	set("k1")
	start := n.now
	for !r.IsLive("p", topic("held")) && n.now.Sub(start) < 30*time.Second {
		n.run(100 * time.Millisecond)
	}
	if d := n.now.Sub(start); d > time.Second {
		t.Fatalf("held again %v after the right key: %+v", d, c.Upstreams()[0])
	}
}

// TestHandOver: a signing client hands a proof object over in pieces,
// through loss, and learns the upstream's answer for the whole; an
// upstream that restarts is handed it again.
func TestHandOver(t *testing.T) {
	auth := &toyAuth{}
	pol := &testPolicy{}
	n, c, r := signedPair(t, auth, pol, toySign("k"))
	n.loss = 0.2
	obj := make([]byte, 3*MaxPiece+100)
	for i := range obj {
		obj[i] = byte(i * 13)
	}
	if err := c.HandOver(ObjectSheet, obj); err != nil {
		t.Fatal(err)
	}
	c.Add(topic("a"))
	n.kick()
	n.run(time.Minute)
	o := c.Upstreams()[0].Object
	if o == nil || !o.Done || o.Status != StatusOK || o.Hash != sha256.Sum256(obj) {
		t.Fatalf("object %+v", o)
	}
	if p := c.Upstreams()[0].Stats.Pieces; p <= 4 {
		t.Fatalf("%d pieces sent for 4 through loss: the seed lost none, so resending is untested", p)
	}
	auth.mu.Lock()
	got := len(auth.objects)
	ok := got >= 1 && bytes.Equal(auth.objects[0], obj)
	auth.mu.Unlock()
	if !ok || !r.IsLive("p", topic("a")) {
		t.Fatalf("objects %d, live %v", got, r.IsLive("p", topic("a")))
	}

	// The upstream restarts: the object is handed over again.
	n.loss = 0
	auth2 := &toyAuth{objSt: StatusProofRefused}
	r2 := NewReceiver(ReceiverConfig{Policy: pol, Authorizer: auth2})
	n.addReceiver(rcvAddr, r2)
	n.run(time.Duration(DefaultLifetimes.Default/3)*time.Second + time.Minute)
	auth2.mu.Lock()
	again := len(auth2.objects)
	auth2.mu.Unlock()
	o = c.Upstreams()[0].Object
	if again != 1 || !o.Done || o.Status != StatusProofRefused {
		t.Fatalf("after the restart: objects %d, state %+v", again, o)
	}
}

func TestHandOverNeedsSigning(t *testing.T) {
	c := NewClient(ClientConfig{SenderID: 1, Upstreams: []netip.AddrPort{rcvAddr}})
	if err := c.HandOver(ObjectSheet, []byte{1}); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("%v", err)
	}
	s := NewClient(ClientConfig{SenderID: 1, Upstreams: []netip.AddrPort{rcvAddr}, Sign: toySign("k")})
	if err := s.HandOver(ObjectSheet, nil); err == nil {
		t.Fatal("an empty object")
	}
}

// blockingAuth holds Object until released, to send a piece again while
// the object is being decided.
type blockingAuth struct {
	toyAuth
	in, out chan struct{}
}

func (a *blockingAuth) Object(p string, k []byte, kind byte, obj []byte) Status {
	a.in <- struct{}{}
	<-a.out
	return StatusProofRefused
}

// TestPieceAgainWhileDeciding: a piece sent again while the authorizer
// decides the object is not answered with a status it has not given.
func TestPieceAgainWhileDeciding(t *testing.T) {
	auth := &blockingAuth{toyAuth: toyAuth{open: true}, in: make(chan struct{}), out: make(chan struct{})}
	r := NewReceiver(ReceiverConfig{Policy: &testPolicy{}, Authorizer: auth})
	now := time.Unix(1_700_000_000, 0)
	tok := r.token(cliAddr, 9)
	obj := []byte("object")
	h := sha256.Sum256(obj)
	msg := func(seq uint64) []byte {
		m := Proof{Header: Header{Version: Version, SenderID: 9, Token: tok, Seq: seq}, Kind: ObjectSheet,
			Total: uint32(len(obj)), Hash: h, Piece: obj}
		b, _ := m.Append(nil)
		return b
	}
	done := make(chan []byte)
	go func() { done <- r.Handle(cliAddr, msg(1), now) }()
	<-auth.in
	if b := r.Handle(cliAddr, msg(2), now); b != nil {
		a, _ := DecodeAck(b)
		t.Fatalf("answered while deciding: %+v", a)
	}
	close(auth.out)
	a, _ := DecodeAck(<-done)
	if len(a.Statuses) != 1 || a.Statuses[0].Status != StatusProofRefused {
		t.Fatalf("decided: %+v", a.Statuses)
	}
}

// TestHandOverThroughAReplay: pieces in flight when a replay starts are
// sent again, and the object finishes.
func TestHandOverThroughAReplay(t *testing.T) {
	auth := &toyAuth{}
	n, c, _ := signedPair(t, auth, &testPolicy{}, toySign("k"))
	c.Add(topic("a"))
	n.kick()
	n.run(time.Second)
	n.loss = 1
	if err := c.HandOver(ObjectSheet, make([]byte, 3*MaxPiece+1)); err != nil {
		t.Fatal(err)
	}
	n.kick()
	n.run(10 * time.Millisecond)
	c.mu.Lock()
	c.beginSync(c.ups[0], n.now.UnixNano())
	c.mu.Unlock()
	n.loss = 0
	n.run(5 * time.Minute)
	if o := c.Upstreams()[0].Object; !o.Done || o.Status != StatusOK {
		t.Fatalf("object %+v", o)
	}
}

// TestHandOverAfterTheAssemblyIsLost: an upstream that forgets a partial
// object answers every piece with no status for the whole; the object is
// sent again and finishes.
func TestHandOverAfterTheAssemblyIsLost(t *testing.T) {
	auth := &toyAuth{}
	n := newSim(t, 7)
	r := NewReceiver(ReceiverConfig{Policy: &testPolicy{}, Authorizer: auth})
	// One message in flight: the first piece is in and answered before the
	// second is sent.
	c := NewClient(ClientConfig{SenderID: 77, Upstreams: []netip.AddrPort{rcvAddr}, Sign: toySign("k"), Window: 1})
	n.addReceiver(rcvAddr, r)
	n.addClient(cliAddr, c)
	lost := false
	n.tap = func(_, to netip.AddrPort, data []byte) {
		if to != rcvAddr || lost {
			return
		}
		if m, err := DecodeProof(data); err == nil && m.Offset == uint32(MaxPiece) {
			// The second piece arrives once the first is in: drop the
			// assembly, as a forgotten session would.
			r.mu.Lock()
			for _, s := range r.sessions {
				r.dropAssembly(s)
			}
			r.mu.Unlock()
			lost = true
		}
	}
	if err := c.HandOver(ObjectSheet, make([]byte, 2*MaxPiece)); err != nil {
		t.Fatal(err)
	}
	c.Add(topic("a"))
	n.kick()
	n.run(time.Minute)
	auth.mu.Lock()
	got := len(auth.objects)
	auth.mu.Unlock()
	if o := c.Upstreams()[0].Object; !lost || !o.Done || o.Status != StatusOK || got != 1 {
		t.Fatalf("lost %v, object %+v, objects %d", lost, o, got)
	}
}

// TestObjectRefusedForNowIsAskedAgain: an object the authorizer refused for
// now is asked about again when it is sent again.
func TestObjectRefusedForNowIsAskedAgain(t *testing.T) {
	auth := &toyAuth{open: true, objSt: StatusProofUnknown}
	r := NewReceiver(ReceiverConfig{Policy: &testPolicy{}, Authorizer: auth})
	now := time.Unix(1_700_000_000, 0)
	tok := r.token(cliAddr, 9)
	obj := []byte("object")
	h := sha256.Sum256(obj)
	send := func(seq uint64) Status {
		m := Proof{Header: Header{Version: Version, SenderID: 9, Token: tok, Seq: seq}, Kind: ObjectSheet,
			Total: uint32(len(obj)), Hash: h, Piece: obj}
		b, _ := m.Append(nil)
		a, err := DecodeAck(r.Handle(cliAddr, b, now))
		if err != nil || len(a.Statuses) != 1 {
			t.Fatalf("answer %+v %v", a, err)
		}
		return a.Statuses[0].Status
	}
	if st := send(1); st != StatusProofUnknown {
		t.Fatalf("first: %v", st)
	}
	auth.mu.Lock()
	auth.objSt = StatusOK
	auth.mu.Unlock()
	if st := send(2); st != StatusOK {
		t.Fatalf("sent again: %v", st)
	}
	// A final answer is kept: the same object again is answered from memory.
	auth.mu.Lock()
	auth.objSt = StatusProofRefused
	asked := len(auth.objects)
	auth.mu.Unlock()
	if st := send(3); st != StatusOK || len(auth.objects) != asked {
		t.Fatalf("a kept answer: %v, asked %d -> %d", st, asked, len(auth.objects))
	}
}

// TestTermsReadAgainAfterAProofRefusal: a proof refusal makes the client
// read the hop's terms again, so a changed floor reaches it.
func TestTermsReadAgainAfterAProofRefusal(t *testing.T) {
	auth := &toyAuth{terms: []byte("terms-1"), admit: map[TopicID]Status{topic("x"): StatusProofRefused}}
	n, c, _ := signedPair(t, auth, &testPolicy{listed: map[TopicID]bool{}, quota: 0}, toySign("k"))
	c.Add(topic("a"))
	n.kick()
	n.run(time.Second)
	if got := string(c.Upstreams()[0].Terms); got != "terms-1" {
		t.Fatalf("terms %q", got)
	}
	auth.mu.Lock()
	auth.terms = []byte("terms-2")
	auth.mu.Unlock()
	c.Set(topic("x"), AppendProof(nil, ProofCarrier, []byte("stamp")))
	n.kick()
	n.run(time.Second)
	c.Add(topic("y")) // the next message asks
	n.kick()
	n.run(time.Second)
	if got := string(c.Upstreams()[0].Terms); got != "terms-2" {
		t.Fatalf("terms after a refusal %q", got)
	}
}

// A proof attached while the announcement without it is still unanswered:
// the answer to that announcement judged the topic without the proof, so it
// is not reported. Only the answer to the topic as it is now counts.
func TestAnswerToTheTopicBeforeItsProofIsNotReported(t *testing.T) {
	auth := &toyAuth{
		admit:  map[TopicID]Status{topic("x"): StatusProofRequired},
		proved: map[TopicID]Status{topic("x"): StatusOK},
	}
	n := newSim(t, 7)
	n.minDelay, n.maxDelay = 5*time.Millisecond, 6*time.Millisecond
	var mu sync.Mutex
	var seen []Status
	r := NewReceiver(ReceiverConfig{Policy: &testPolicy{listed: map[TopicID]bool{}, quota: 1}, Authorizer: auth})
	c := NewClient(ClientConfig{SenderID: 77, Upstreams: []netip.AddrPort{rcvAddr}, Sign: toySign("k"),
		OnStatus: func(id TopicID, st Status) {
			mu.Lock()
			defer mu.Unlock()
			if id == topic("x") {
				seen = append(seen, st)
			}
		}})
	n.addReceiver(rcvAddr, r)
	n.addClient(cliAddr, c)
	c.Add(topic("a")) // fills the quota
	n.kick()
	n.run(time.Second)
	// Stop the clock as soon as the receiver has answered the announcement
	// naming x without a proof, while that answer is still on its way back.
	var xSeq uint64
	answered := false
	n.tap = func(from, to netip.AddrPort, data []byte) {
		if a, err := DecodeAnnounce(data); err == nil && to == rcvAddr {
			for _, rec := range a.Records {
				if rec.Topic == topic("x") {
					xSeq = a.Seq
				}
			}
		} else if k, err := DecodeAck(data); err == nil && to == cliAddr && xSeq != 0 && k.Seq == xSeq {
			answered = true
		}
	}
	c.Add(topic("x"))
	n.kick()
	for deadline := n.now.Add(time.Second); !answered && n.now.Before(deadline); {
		n.step(n.now.Add(100 * time.Microsecond))
	}
	if !answered {
		t.Fatal("the announcement was never answered")
	}
	n.tap = nil
	c.Set(topic("x"), AppendProof(nil, ProofCarrier, []byte("stamp")))
	n.kick()
	n.run(time.Second)
	mu.Lock()
	defer mu.Unlock()
	for _, st := range seen {
		if st == StatusProofRequired {
			t.Fatalf("the answer to the topic before its proof was reported: %v", seen)
		}
	}
	if len(seen) == 0 || seen[len(seen)-1] != StatusOK {
		t.Fatalf("statuses %v, want OK last", seen)
	}
}

// TestKeep: kept objects go up one after another after a HandOver object,
// once each, and again to an upstream that restarts; Drop forgets one.
func TestKeep(t *testing.T) {
	auth := &toyAuth{}
	pol := &testPolicy{}
	n, c, _ := signedPair(t, auth, pol, toySign("k"))
	n.loss = 0.1
	a, b, h := []byte("kept a"), make([]byte, 2*MaxPiece+7), []byte("handed")
	for i := range b {
		b[i] = byte(i * 7)
	}
	for _, o := range [][]byte{a, b, a} {
		if err := c.Keep(ObjectSheet, o); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.HandOver(ObjectSheet, h); err != nil {
		t.Fatal(err)
	}
	c.Add(topic("a"))
	n.kick()
	n.run(time.Minute)
	ha, hb := sha256.Sum256(a), sha256.Sum256(b)
	k := c.Kept()[rcvAddr]
	if k[ha] != StatusOK || k[hb] != StatusOK || len(k) != 2 {
		t.Fatalf("kept %v", k)
	}
	auth.mu.Lock()
	got := append([][]byte(nil), auth.objects...)
	auth.mu.Unlock()
	if len(got) != 3 || !bytes.Equal(got[0], h) {
		t.Fatalf("objects %d, first %q", len(got), got[0])
	}

	c.Drop(ha)
	n.loss = 0
	auth2 := &toyAuth{}
	n.addReceiver(rcvAddr, NewReceiver(ReceiverConfig{Policy: pol, Authorizer: auth2}))
	n.run(time.Duration(DefaultLifetimes.Default/3)*time.Second + time.Minute)
	auth2.mu.Lock()
	again := append([][]byte(nil), auth2.objects...)
	auth2.mu.Unlock()
	if len(again) != 2 || !bytes.Equal(again[0], h) || !bytes.Equal(again[1], b) {
		t.Fatalf("after the restart: %d objects", len(again))
	}
	if k := c.Kept()[rcvAddr]; len(k) != 1 || k[hb] != StatusOK {
		t.Fatalf("kept after restart %v", k)
	}
}

func TestKeepNeedsSigning(t *testing.T) {
	c := NewClient(ClientConfig{SenderID: 1, Upstreams: []netip.AddrPort{rcvAddr}})
	if err := c.Keep(ObjectSheet, []byte{1}); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("%v", err)
	}
}
