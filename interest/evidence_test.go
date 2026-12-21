package interest

import (
	"bytes"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestEvidenceRoundTrip(t *testing.T) {
	es := []Evidence{{Kind: EvidenceHost, Value: []byte("carrier one")}, {Kind: 9, Value: bytes.Repeat([]byte{2}, 300)}}
	ext, err := AppendEvidence(nil, es)
	if err != nil {
		t.Fatal(err)
	}
	tlvs, err := ParseTLVs(ext)
	if err != nil || len(tlvs) != 1 || tlvs[0].Type != ExtEvidence || tlvs[0].Type&ExtCritical != 0 {
		t.Fatalf("tlvs %+v, %v", tlvs, err)
	}
	got, err := ParseEvidence(tlvs[0].Value)
	if err != nil || len(got) != 2 || got[0].Kind != EvidenceHost || !bytes.Equal(got[0].Value, es[0].Value) ||
		got[1].Kind != 9 || !bytes.Equal(got[1].Value, es[1].Value) {
		t.Fatalf("parsed %+v, %v", got, err)
	}
	if out, err := AppendEvidence([]byte{1}, nil); err != nil || !bytes.Equal(out, []byte{1}) {
		t.Fatal("no evidence appended something")
	}
	if _, err := AppendEvidence(nil, []Evidence{{Kind: 1, Value: make([]byte, 0x10000)}}); !errors.Is(err, ErrEvidence) {
		t.Fatal("an entry over 64 KiB was taken")
	}
	if _, err := AppendEvidence(nil, []Evidence{{Kind: 1, Value: make([]byte, 0x8000)}, {Kind: 1, Value: make([]byte, 0x8000)}}); !errors.Is(err, ErrEvidence) {
		t.Fatal("a value over 64 KiB was taken")
	}
	for name, v := range map[string][]byte{
		"empty":          nil,
		"short":          {1, 0},
		"empty entry":    {1, 0, 0},
		"past the end":   {1, 0, 5, 1, 2},
		"trailing short": {1, 0, 1, 7, 1},
	} {
		if _, err := ParseEvidence(v); !errors.Is(err, ErrEvidence) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

type evidenceSeen struct {
	principal string
	key       string
	topic     TopicID
	es        []Evidence
}

type evidenceLog struct {
	mu   sync.Mutex
	seen []evidenceSeen
}

func (l *evidenceLog) on(p string, key []byte, t TopicID, es []Evidence) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seen = append(l.seen, evidenceSeen{principal: p, key: string(key), topic: t, es: es})
}

func (l *evidenceLog) all() []evidenceSeen {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]evidenceSeen(nil), l.seen...)
}

func evidenceExt(t *testing.T, values ...string) []byte {
	t.Helper()
	var es []Evidence
	for _, v := range values {
		es = append(es, Evidence{Kind: EvidenceHost, Value: []byte(v)})
	}
	ext, err := AppendEvidence(nil, es)
	if err != nil {
		t.Fatal(err)
	}
	return ext
}

func TestEvidenceReported(t *testing.T) {
	log := &evidenceLog{}
	auth := &toyAuth{open: true}
	n := newSim(t, 7)
	r := NewReceiver(ReceiverConfig{Policy: &testPolicy{}, Authorizer: auth, MaxTopicsPerSender: 2, OnEvidence: log.on})
	c := NewClient(ClientConfig{SenderID: 77, Upstreams: []netip.AddrPort{rcvAddr}, Sign: toySign("k1")})
	n.addReceiver(rcvAddr, r)
	n.addClient(cliAddr, c)

	a, b, over := topic("a"), topic("b"), topic("over")
	c.Set(a, evidenceExt(t, "host one", "host two"))
	c.Set(b, nil)
	n.kick()
	n.run(time.Second)
	got := log.all()
	if len(got) != 1 || got[0].topic != a || got[0].principal != "p" || got[0].key != "k1" || len(got[0].es) != 2 ||
		string(got[0].es[0].Value) != "host one" || string(got[0].es[1].Value) != "host two" {
		t.Fatalf("reported %+v", got)
	}

	// New evidence for the topic is sent and reported again.
	c.Set(a, evidenceExt(t, "host one renewed"))
	n.kick()
	n.run(time.Second)
	if got = log.all(); len(got) != 2 || string(got[1].es[0].Value) != "host one renewed" {
		t.Fatalf("after a change: %+v", got)
	}

	// A record refused (over the cap) reports none.
	c.Set(over, evidenceExt(t, "refused"))
	n.kick()
	n.run(time.Second)
	if r.IsLive("p", over) {
		t.Fatal("over the cap and live")
	}
	for _, e := range log.all() {
		if e.topic == over {
			t.Fatal("evidence of a refused record was reported")
		}
	}

	// Evidence that does not parse leaves the record as it is.
	c.Remove(over)
	bad := AppendTLV(nil, ExtEvidence, []byte{1, 0, 9})
	c.Set(b, bad)
	n.kick()
	n.run(time.Second)
	if !r.IsLive("p", b) || r.Stats().BadEvidence == 0 {
		t.Fatalf("bad evidence: live %v stats %+v", r.IsLive("p", b), r.Stats())
	}
	if st := c.Status(b); st.Refused() {
		t.Fatalf("bad evidence refused the record: %v", st)
	}
}

// Version 0 has no evidence: a version 0 sender's is not reported.
func TestEvidenceNotInVersionZero(t *testing.T) {
	log := &evidenceLog{}
	n := newSim(t, 7)
	r := NewReceiver(ReceiverConfig{Policy: &testPolicy{}, Authorizer: &toyAuth{open: true}, OnEvidence: log.on})
	c := NewClient(ClientConfig{SenderID: 77, Upstreams: []netip.AddrPort{rcvAddr}})
	n.addReceiver(rcvAddr, r)
	n.addClient(cliAddr, c)
	c.Set(topic("a"), evidenceExt(t, "host"))
	n.kick()
	n.run(time.Second)
	if !r.IsLive("p", topic("a")) || len(log.all()) != 0 {
		t.Fatalf("version 0: live %v, reported %d", r.IsLive("p", topic("a")), len(log.all()))
	}
}

// A receiver with no OnEvidence skips evidence as an unknown extension
// that is not critical.
func TestEvidenceSkippedWithoutCallback(t *testing.T) {
	n, c, r := signedPair(t, &toyAuth{}, &testPolicy{}, toySign("k1"))
	c.Set(topic("a"), evidenceExt(t, "host"))
	n.kick()
	n.run(time.Second)
	if !r.IsLive("p", topic("a")) || r.Stats().Evidence != 0 {
		t.Fatalf("live %v stats %+v", r.IsLive("p", topic("a")), r.Stats())
	}
}

func TestStripEvidence(t *testing.T) {
	ev, err := AppendEvidence(nil, []Evidence{{Kind: EvidenceHost, Value: []byte("x")}})
	if err != nil {
		t.Fatal(err)
	}
	other := AppendTLV(nil, 0x7f, []byte("keep"))
	got := stripEvidence(append(append([]byte{}, other...), ev...))
	if !bytes.Equal(got, other) {
		t.Fatalf("strip = %x, want %x", got, other)
	}
	if got := stripEvidence(ev); len(got) != 0 {
		t.Fatalf("strip only evidence = %x", got)
	}
}

func FuzzParseEvidence(f *testing.F) {
	ev, _ := AppendEvidence(nil, []Evidence{{Kind: EvidenceHost, Value: []byte("seed")}})
	if tl, err := ParseTLVs(ev); err == nil && len(tl) == 1 {
		f.Add(tl[0].Value)
	}
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, v []byte) {
		es, err := ParseEvidence(v)
		if err != nil {
			return
		}
		out, err := AppendEvidence(nil, es)
		if err != nil {
			t.Fatal(err)
		}
		tl, err := ParseTLVs(out)
		if err != nil || len(tl) != 1 || !bytes.Equal(tl[0].Value, v) {
			t.Fatalf("round trip %x", v)
		}
	})
}

// TestEvidenceGone: a sender's evidence is reported gone (nil entries)
// when a record comes without it and when it drops the topic, once each.
func TestEvidenceGone(t *testing.T) {
	log := &evidenceLog{}
	n := newSim(t, 7)
	r := NewReceiver(ReceiverConfig{Policy: &testPolicy{}, Authorizer: &toyAuth{open: true}, OnEvidence: log.on})
	c := NewClient(ClientConfig{SenderID: 77, Upstreams: []netip.AddrPort{rcvAddr}, Sign: toySign("k1")})
	n.addReceiver(rcvAddr, r)
	n.addClient(cliAddr, c)
	a := topic("a")
	step := func(f func()) []evidenceSeen {
		before := len(log.all())
		f()
		n.kick()
		n.run(time.Second)
		return log.all()[before:]
	}
	if got := step(func() { c.Set(a, evidenceExt(t, "h")) }); len(got) != 1 || got[0].es == nil {
		t.Fatalf("set %+v", got)
	}
	if got := step(func() { c.Set(a, nil) }); len(got) != 1 || got[0].es != nil || got[0].key != "k1" {
		t.Fatalf("without evidence %+v", got)
	}
	if got := step(func() { c.Remove(a) }); len(got) != 0 {
		t.Fatalf("removed after none %+v", got)
	}
	step(func() { c.Set(a, evidenceExt(t, "h")) })
	if got := step(func() { c.Remove(a) }); len(got) != 1 || got[0].es != nil {
		t.Fatalf("removed %+v", got)
	}
}

// TestEvidenceCodePoint: evidence is 0x08. 0x07 is reserved by BRC-223
// version 1 and never sent (it was version 0's signature).
func TestEvidenceCodePoint(t *testing.T) {
	if ExtEvidence != 0x08 || ExtEvidence&ExtCritical != 0 {
		t.Fatalf("ExtEvidence = %#x", ExtEvidence)
	}
	b, err := AppendEvidence(nil, []Evidence{{Kind: EvidenceHost, Value: []byte{1}}})
	if err != nil || b[0] != 0x08 {
		t.Fatalf("% x, %v", b, err)
	}
}
