package interest

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"net/netip"
	"sort"
	"sync"
	"time"
)

// Lifetimes are the bounds an upstream puts on how long it holds an
// interest without hearing from the sender, in seconds.
type Lifetimes struct {
	Min     uint32
	Default uint32
	Max     uint32
}

// DefaultLifetimes are the lifetimes a receiver enforces unless configured
// otherwise. A sender refreshes at a third of the lifetime it was granted,
// so three refreshes may be lost before an interest lapses.
var DefaultLifetimes = Lifetimes{Min: 30, Default: 300, Max: 3600}

// Grant returns the lifetime granted for a requested one.
func (l Lifetimes) Grant(requested uint32) uint32 {
	switch {
	case requested == LifetimeDefault:
		return l.Default
	case requested < l.Min:
		return l.Min
	case requested > l.Max:
		return l.Max
	}
	return requested
}

func (l Lifetimes) valid() bool {
	return l.Min > 0 && l.Min <= l.Default && l.Default <= l.Max
}

// DefaultMaxHops is the number of relays a message may have crossed.
const DefaultMaxHops = 16

// Bound is how a principal's bound treats one topic.
type Bound byte

const (
	// BoundFree: allowed, and not counted against the quota.
	BoundFree Bound = iota
	// BoundQuota: allowed while the principal has quota left.
	BoundQuota
	// BoundDenied: not allowed.
	BoundDenied
)

// Policy is what a [Receiver] asks of its owner. A principal is whoever the
// bound belongs to: a consumer at a delivery edge, a class of hosts at a
// relay. Several senders may share one principal, and the principal's live
// set is the union of theirs.
//
// A policy is called with the receiver's lock held and must not call back
// into the receiver.
type Policy interface {
	// Identify names the principal a source address belongs to. A source it
	// does not know is ignored without an answer.
	Identify(src netip.AddrPort) (principal string, ok bool)
	// Scope is the set of groups delivered to the principal, or nil when
	// that is unknown or unrestricted and need not be advertised.
	Scope(principal string) *Scope
	// Bound classifies a topic for the principal.
	Bound(principal string, topic TopicID) Bound
	// Quota is how many [BoundQuota] topics the principal may have live at
	// once. Negative means no limit.
	Quota(principal string) int
}

// Noter is an optional interface of a [Policy] for topics that are held but
// carry a note, as at a relay whose upstream does not serve them.
type Noter interface {
	// Note returns [StatusOK] or a note for a topic the receiver holds.
	Note(principal string, topic TopicID) Status
	// Notes calls each for every topic that currently carries a note, until
	// each returns false.
	Notes(principal string, each func(TopicID, Status) bool)
}

// Deliverer is an optional interface of a [Policy] for a hop that
// distributes: one that sends a topic's objects on to the delivery address a
// sender gives, instead of delivering as provisioned. Without it every
// address is answered [StatusAddressNotHonored] and the topic is held.
type Deliverer interface {
	// Honor decides an address a sender gives for a topic. [StatusOK] keeps
	// it, and the receiver reports it through OnDelivery and Deliveries;
	// [StatusAddressNotHonored] holds the topic without it; a refusal, such as
	// [StatusBadAddress], refuses the record; any other status is taken as
	// [StatusAddressNotHonored]. It is called with the receiver's lock held,
	// like the rest of the policy, and must only decide: it may be asked about
	// a record that a cap or the rate then refuses.
	Honor(principal string, src netip.AddrPort, topic TopicID, d Delivery) Status
}

// ReceiverConfig configures a [Receiver].
type ReceiverConfig struct {
	// Policy is required.
	Policy Policy
	// Authorizer, when set, checks every message's signature and the proof
	// of every topic its bound counts against the quota. Without one the
	// receiver serves every sender the policy identifies.
	Authorizer Authorizer
	// MaxProofObject caps the proof objects a sender may hand over. It
	// defaults to [DefaultMaxProofObject].
	MaxProofObject int
	// MaxProofBytes caps the bytes held in proof objects not yet whole,
	// over all senders. It defaults to [DefaultMaxProofBytes].
	MaxProofBytes int
	// Lifetimes default to [DefaultLifetimes].
	Lifetimes Lifetimes
	// Secret keys the tokens. A receiver with a new secret holds nothing
	// its senders trust, which is what makes a restart visible to them, so
	// it is random unless set. Set it only to share one identity between
	// processes that share state, including the last sequence number of each
	// sender: a restart that keeps the secret but loses that state accepts a
	// captured datagram again until its token's epoch passes.
	Secret []byte
	// MaxHops defaults to [DefaultMaxHops].
	MaxHops uint8
	// MaxTopicsPerSender caps the topics held for one sender. Zero is no
	// cap.
	MaxTopicsPerSender int
	// MaxSenders caps the senders tracked at once. Zero is no cap.
	MaxSenders int
	// MaxSendersPerPrincipal caps the senders tracked for one principal, so
	// that one principal cannot use up the receiver. Zero is no cap.
	MaxSendersPerPrincipal int
	// ChangeRate and ChangeBurst limit how fast one sender may add topics
	// it does not already hold: a token bucket, in topics per second. A
	// zero rate is no limit.
	ChangeRate  float64
	ChangeBurst int
	// SenderIdle is how long a sender with no topics is remembered, so that
	// an old datagram of its cannot be replayed. It defaults to the maximum
	// lifetime.
	SenderIdle time.Duration
	// OnChange is called when a topic becomes live for a principal, or
	// stops being live. Calls arrive in order, one at a time, without the
	// receiver's lock held. A call may use the receiver; what that changes
	// is reported after the call returns.
	OnChange func(principal string, topic TopicID, live bool)
	// OnDelivery is called when a delivery address the policy honors becomes
	// live for a topic, held by at least one sender, or stops being live. It
	// is reference-counted across senders, and the calls arrive in order with
	// OnChange's, under the same rules.
	OnDelivery func(topic TopicID, d Delivery, live bool)
	// OnEvidence is called with the evidence a record carries ([ExtEvidence]
	// in the record's own area, wire version 1; the first such extension),
	// each time the record is accepted, refreshes included: the principal,
	// the key that signed the message (nil when unsigned), the topic and the
	// entries, which the callback owns. A record refused is not reported,
	// and evidence that does not parse is skipped: evidence never changes a
	// record's status. Evidence after the records of an ANNOUNCE is not
	// read. When a sender that gave evidence for a topic no longer does
	// (it drops the topic, the topic expires, or a record comes without
	// evidence), it is called with nil entries. Calls arrive in order with
	// OnChange's, under the same rules.
	OnEvidence func(principal string, key []byte, topic TopicID, es []Evidence)
}

// ReceiverStats counts what a receiver has seen and done.
type ReceiverStats struct {
	Datagrams     uint64 // every datagram offered
	Malformed     uint64 // not an interest message, or inconsistent
	Unidentified  uint64 // from a source the policy does not know
	TokensIssued  uint64 // answered with a token instead of applied
	WrongVersion  uint64
	BadSignatures uint64 // refused with ResultSignature
	ProofPieces   uint64 // PROOF messages applied
	ProofObjects  uint64 // whole proof objects handed to the authorizer
	Stale         uint64
	HopLimited    uint64
	Busy          uint64
	Announces     uint64 // applied
	Digests       uint64 // matched
	Probes        uint64 // digests that only asked
	Mismatches    uint64 // digests that did not match
	Sweeps        uint64 // topics removed at the end of a replay
	Adds          uint64 // topics newly held for a sender
	Refreshes     uint64 // topics announced again while held
	Withdrawals   uint64
	Expiries      uint64
	Reevaluated   uint64 // topics dropped because the bound or scope changed
	Refused       map[Status]uint64
	Senders       int // tracked now
	Topics        int // held now, summed over senders
	LiveTopics    int // live now, summed over principals
	Deliveries    int // honored delivery addresses live now, (topic, address) pairs
	ResyncsQueued uint64
	Evidence      uint64 // records whose evidence was reported (OnEvidence)
	BadEvidence   uint64 // records whose evidence did not parse
}

type senderKey struct {
	addr netip.Addr
	id   uint64
}

type entry struct {
	setAt    int64 // unix nanoseconds
	setSeq   uint64
	lifetime uint32 // granted, seconds
	delivery string // the honored delivery address, encoded; "" for none
	evidence bool   // the record carried evidence that was reported
}

type session struct {
	key       senderKey
	principal string
	signer    string // the key that signs for the sender; "" when unsigned
	ver       byte   // the wire version the sender speaks
	proof     *assembly
	lastProof [32]byte // the hash of the last object finished, and its outcome
	lastSt    Status
	hasLast   bool
	addr      netip.AddrPort
	lastSeq   uint64
	seen      bool // lastSeq holds a sequence number
	hops      uint8
	heard     int64
	entries   map[TopicID]entry
	digest    SetDigest
	refreshed int64 // every entry counts as set no earlier than this
	nextScan  int64 // nothing expires before this
	minLife   uint32
	tokens    float64
	tokensAt  int64
	poke      bool
}

// assembly is a proof object being received in pieces.
type assembly struct {
	kind byte
	hash [32]byte
	buf  []byte
	have []uint64 // one bit per byte received
	got  int
}

// put stores a piece and reports whether the object is whole.
func (a *assembly) put(off int, piece []byte) bool {
	copy(a.buf[off:], piece)
	for i := off; i < off+len(piece); i++ {
		if a.have[i/64]&(1<<(i%64)) == 0 {
			a.have[i/64] |= 1 << (i % 64)
			a.got++
		}
	}
	return a.got == len(a.buf)
}

type liveEntry struct {
	refs    uint32
	metered bool
	bought  bool // admitted past the quota by the authorizer; implies metered
	since   int64
}

type principalState struct {
	live    map[TopicID]*liveEntry
	metered int
	bought  int // of the metered, how many the authorizer admitted past the quota
}

// unbought is how many metered topics fill the policy's quota.
func (ps *principalState) unbought() int {
	if ps == nil {
		return 0
	}
	return ps.metered - ps.bought
}

// room says whether the quota q has a slot left for n topics filling it.
func room(q, n int) bool { return q < 0 || n < q }

// PrincipalStats is what a receiver holds and has done for one principal.
// It exists while the principal has at least one sender.
type PrincipalStats struct {
	Principal   string
	Senders     int    // tracked now
	Held        int    // topics held now, summed over its senders
	Live        int    // distinct topics live now
	Metered     int    // of those, how many count against the quota
	Bought      int    // of those, how many the authorizer admitted past it
	Adds        uint64 // topics that became held for a sender
	Withdrawals uint64
	Expiries    uint64
	Dropped     uint64 // swept at the end of a replay, or dropped by a re-evaluation
	Refused     map[Status]uint64
}

type principalCounters struct {
	held                                 int
	adds, withdrawals, expiries, dropped uint64
	refused                              map[Status]uint64
}

type change struct {
	principal string
	topic     TopicID
	live      bool
	delivery  *Delivery // set for a change of a delivery address
	evidence  []Evidence
	key       []byte // the signer's, with evidence
	gone      bool   // the sender's evidence for the topic is gone
}

type deliveryEntry struct {
	refs int // senders that hold the topic at this address
	d    Delivery
}

// Datagram is a message to send.
type Datagram struct {
	Addr netip.AddrPort
	Data []byte
}

// Receiver is the upstream half of the protocol: it holds, per sender, the
// topics announced to it, keeps them as soft state, and reports the union
// per principal. A delivery edge is a Receiver; so is the downstream side
// of a relay.
//
// It does no I/O and reads no clock. It is safe for concurrent use.
type Receiver struct {
	cfg       ReceiverConfig
	auth      Authorizer
	noter     Noter
	deliverer Deliverer
	secret    []byte
	period    int64 // nanoseconds in a token epoch

	tokMu    sync.Mutex
	anchor   int64
	anchored bool
	epoch    uint64

	proofBytes int // held in unfinished proof objects, under mu

	mu         sync.Mutex
	sessions   map[senderKey]*session
	senders    map[string]int // sessions per principal
	principals map[string]*principalState
	counters   map[string]*principalCounters         // while the principal has a sender
	deliveries map[TopicID]map[string]*deliveryEntry // honored addresses by topic, keyed by their encoding
	events     []change
	flushing   bool // changes are being delivered
	stats      ReceiverStats
}

// NewReceiver builds a receiver. It panics if the configuration has no
// policy or inconsistent lifetimes, which are programming errors.
func NewReceiver(cfg ReceiverConfig) *Receiver {
	if cfg.Policy == nil {
		panic("interest: receiver without a policy")
	}
	if cfg.Lifetimes == (Lifetimes{}) {
		cfg.Lifetimes = DefaultLifetimes
	}
	if !cfg.Lifetimes.valid() {
		panic("interest: receiver lifetimes must satisfy 0 < min <= default <= max")
	}
	if cfg.MaxHops == 0 {
		cfg.MaxHops = DefaultMaxHops
	}
	if cfg.SenderIdle <= 0 {
		cfg.SenderIdle = time.Duration(cfg.Lifetimes.Max) * time.Second
	}
	if cfg.MaxProofObject <= 0 {
		cfg.MaxProofObject = DefaultMaxProofObject
	}
	if cfg.MaxProofBytes <= 0 {
		cfg.MaxProofBytes = DefaultMaxProofBytes
	}
	if cfg.ChangeRate > 0 && cfg.ChangeBurst <= 0 {
		cfg.ChangeBurst = int(cfg.ChangeRate) + 1
	}
	r := &Receiver{
		cfg:        cfg,
		auth:       cfg.Authorizer,
		period:     max(int64(cfg.SenderIdle/2), int64(time.Second)),
		secret:     cfg.Secret,
		sessions:   make(map[senderKey]*session),
		senders:    make(map[string]int),
		principals: make(map[string]*principalState),
		counters:   make(map[string]*principalCounters),
		deliveries: make(map[TopicID]map[string]*deliveryEntry),
	}
	r.noter, _ = cfg.Policy.(Noter)
	r.deliverer, _ = cfg.Policy.(Deliverer)
	if len(r.secret) == 0 {
		r.secret = make([]byte, 32)
		if _, err := rand.Read(r.secret); err != nil {
			panic("interest: no randomness for the token secret: " + err.Error())
		}
	}
	r.stats.Refused = make(map[Status]uint64)
	return r
}

// token is what this receiver issues to a sender at a source address now:
// a keyed hash of both and the current epoch, so it needs no state, cannot
// be guessed by a party that cannot receive at the address, and changes
// with the secret and with time.
//
// The epoch is half of SenderIdle, counted from the first time the receiver
// is driven, and a token of the previous epoch is still accepted. A sender
// that is heard from adopts the new token from its next answer; a sender
// whose session was forgotten (idle for SenderIdle) holds a token at least
// two epochs old, which is refused. So a captured datagram, signed or not,
// cannot be replayed once the sequence number that guarded it is gone.
func (r *Receiver) token(src netip.AddrPort, senderID uint64) uint64 {
	r.tokMu.Lock()
	e := r.epoch
	r.tokMu.Unlock()
	return r.tokenAt(src, senderID, e)
}

// advance moves the epoch to the one now falls in and returns it.
func (r *Receiver) advance(now int64) uint64 {
	r.tokMu.Lock()
	defer r.tokMu.Unlock()
	if !r.anchored {
		r.anchor, r.anchored = now, true
	}
	if now > r.anchor {
		if e := uint64((now - r.anchor) / r.period); e > r.epoch {
			r.epoch = e
		}
	}
	return r.epoch
}

func (r *Receiver) tokenAt(src netip.AddrPort, senderID, epoch uint64) uint64 {
	var m [34]byte
	a := src.Addr().As16()
	copy(m[0:16], a[:])
	binary.BigEndian.PutUint16(m[16:18], src.Port())
	binary.BigEndian.PutUint64(m[18:26], senderID)
	binary.BigEndian.PutUint64(m[26:34], epoch)
	mac := hmac.New(sha256.New, r.secret)
	mac.Write(m[:])
	t := binary.BigEndian.Uint64(mac.Sum(nil)[:8])
	if t == 0 {
		t = 1
	}
	return t
}

// Handle processes one datagram and returns the answer to send to src, or
// nil when there is none. The answer is a new slice.
func (r *Receiver) Handle(src netip.AddrPort, pkt []byte, now time.Time) []byte {
	out := r.handle(src, pkt, now)
	r.flush()
	return out
}

func (r *Receiver) handle(src netip.AddrPort, pkt []byte, now time.Time) []byte {
	src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
	h, err := DecodeHeader(pkt)
	if err != nil || h.SenderID == 0 || (h.Type != MsgAnnounce && h.Type != MsgDigest && h.Type != MsgProof) {
		r.count(func(s *ReceiverStats) { s.Datagrams++; s.Malformed++ })
		return nil
	}
	principal, ok := r.cfg.Policy.Identify(src)
	if !ok {
		r.count(func(s *ReceiverStats) { s.Datagrams++; s.Unidentified++ })
		return nil
	}
	if h.Version > Version || (h.Type == MsgProof && h.Version < 1) {
		r.count(func(s *ReceiverStats) { s.Datagrams++; s.WrongVersion++ })
		a := Ack{Header: Header{Version: Version, Result: ResultVersion, SenderID: h.SenderID, Seq: h.Seq}}
		b, _ := a.Append(nil)
		return b
	}
	epoch := r.advance(now.UnixNano())
	tok := r.tokenAt(src, h.SenderID, epoch)
	if h.Token != tok && (epoch == 0 || h.Token != r.tokenAt(src, h.SenderID, epoch-1)) {
		r.count(func(s *ReceiverStats) { s.Datagrams++; s.TokensIssued++ })
		a := Ack{Header: Header{Version: h.Version, Result: ResultToken, SenderID: h.SenderID, Token: tok, Seq: h.Seq}}
		b, _ := a.Append(nil)
		return b
	}

	// Decode in full before touching any state, so a malformed message
	// changes nothing and consumes no sequence number.
	var ann *Announce
	var dig *Digest
	var prf *Proof
	var ext []byte
	switch h.Type {
	case MsgAnnounce:
		if ann, err = DecodeAnnounce(pkt); err == nil {
			ext = ann.Ext
		}
	case MsgDigest:
		if dig, err = DecodeDigest(pkt); err == nil {
			ext = dig.Ext
		}
	default:
		if prf, err = DecodeProof(pkt); err == nil {
			ext = prf.Ext
		}
	}
	if err != nil {
		r.count(func(s *ReceiverStats) { s.Datagrams++; s.Malformed++ })
		return nil
	}
	signed, sig := pkt, []byte(nil)
	if h.Version >= 1 {
		// An area that does not parse, or a signature that is not last,
		// leaves the message unsigned: the records under that area are then
		// refused as an unknown critical extension would refuse them.
		if sd, sg, rest, err := SplitSignature(pkt, ext); err == nil {
			signed, sig, ext = sd, sg, rest
		}
	}
	if ann != nil {
		ann.Ext = ext
	}
	var key []byte
	if r.auth != nil {
		// A datagram already superseded is answered before its signature is
		// checked, so replaying old ones costs the hop no verification.
		r.mu.Lock()
		if s := r.sessions[senderKey{src.Addr(), h.SenderID}]; s != nil && s.principal == principal && s.seen && !SeqNewer(h.Seq, s.lastSeq) {
			r.stats.Datagrams++
			r.stats.Stale++
			b := r.ack(&h, tok, ResultStale, s, principal, nil, false)
			r.mu.Unlock()
			return b
		}
		r.mu.Unlock()
		var ok bool
		if key, ok = r.auth.Verify(principal, src, signed, sig); !ok {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.stats.Datagrams++
			r.stats.BadSignatures++
			return r.ack(&h, tok, ResultSignature, nil, principal, nil, false)
		}
	}

	r.mu.Lock()
	r.stats.Datagrams++
	nowNS := now.UnixNano()
	s, answer := r.open(src, &h, tok, principal, string(key), nowNS)
	if s == nil || answer != nil {
		r.mu.Unlock()
		return answer
	}
	if prf != nil {
		return r.piece(s, &h, tok, prf) // unlocks
	}
	defer r.mu.Unlock()

	if ann != nil {
		r.stats.Announces++
		var statuses []RecordStatus
		// What follows the records applies to every record.
		var delivery *Delivery
		var proof []byte
		refuse := StatusOK
		if len(ann.Ext) > 0 {
			delivery, proof, refuse = readExt(ann.Ext, h.Version)
		}
		for i := range ann.Records {
			st := r.apply(s, &ann.Records[i], h.Seq, h.Version, nowNS, delivery, proof, refuse)
			if st != StatusOK {
				statuses = append(statuses, RecordStatus{Index: uint16(i), Status: st})
				if st.Refused() {
					r.stats.Refused[st]++
					r.counters[principal].refused[st]++
				}
			}
		}
		return r.ack(&h, tok, ResultOK, s, principal, statuses, false)
	}

	if dig.Flags&FlagProbe != 0 {
		// A question, not a claim about the set.
		r.stats.Probes++
		return r.ack(&h, tok, ResultOK, s, principal, nil, false)
	}
	res := ResultMismatch
	if dig.Since == 0 {
		if uint32(len(s.entries)) == dig.SetCount && s.digest == dig.SetDigest {
			res = ResultOK
		}
	} else {
		var n uint32
		var d SetDigest
		for t, e := range s.entries {
			if !SeqNewer(dig.Since, e.setSeq) {
				n++
				d.Toggle(t)
			}
		}
		if n == dig.SetCount && d == dig.SetDigest {
			res = ResultOK
			for t, e := range s.entries {
				if SeqNewer(dig.Since, e.setSeq) {
					r.remove(s, t)
					r.stats.Sweeps++
					r.counters[principal].dropped++
				}
			}
		}
	}
	if res == ResultOK {
		// A matching digest proves both ends hold the same set, so it
		// refreshes every entry at once.
		r.stats.Digests++
		s.refreshed = nowNS
		if len(s.entries) > 0 {
			s.nextScan = nowNS + int64(s.minLife)*int64(time.Second)
		}
	} else {
		r.stats.Mismatches++
	}
	return r.ack(&h, tok, res, s, principal, nil, true)
}

// open finds or makes the session a message is for, and checks what every
// message must pass before it is applied: the sender caps, the hop limit
// and the sequence number. It returns the session, and the answer to send
// instead of applying the message, if any. The lock is held.
func (r *Receiver) open(src netip.AddrPort, h *Header, tok uint64, principal, signer string, nowNS int64) (*session, []byte) {
	s := r.sessions[senderKey{src.Addr(), h.SenderID}]
	if s != nil && s.principal == principal && s.seen && !SeqNewer(h.Seq, s.lastSeq) {
		// Old, whoever signed it: an old datagram of another key must not
		// end the session of the current one.
		r.stats.Stale++
		return s, r.ack(h, tok, ResultStale, s, principal, nil, false)
	}
	if s != nil && (s.principal != principal || s.signer != signer) {
		// The address now belongs to another principal, or the sender now
		// signs with another key. What it held was held for the old one.
		r.dropSession(s)
		s = nil
	}
	if s == nil {
		if (r.cfg.MaxSenders > 0 && len(r.sessions) >= r.cfg.MaxSenders) ||
			(r.cfg.MaxSendersPerPrincipal > 0 && r.senders[principal] >= r.cfg.MaxSendersPerPrincipal) {
			r.stats.Busy++
			return nil, r.ack(h, tok, ResultBusy, nil, principal, nil, false)
		}
		s = &session{
			key:       senderKey{src.Addr(), h.SenderID},
			principal: principal,
			signer:    signer,
			entries:   make(map[TopicID]entry),
			tokens:    float64(r.cfg.ChangeBurst),
			tokensAt:  nowNS,
			nextScan:  1<<63 - 1,
		}
		r.sessions[s.key] = s
		r.senders[principal]++
		if r.counters[principal] == nil {
			r.counters[principal] = &principalCounters{refused: make(map[Status]uint64)}
		}
	}
	s.addr = src
	s.heard = nowNS
	s.ver = h.Version

	if h.Hops > r.cfg.MaxHops {
		r.stats.HopLimited++
		return s, r.ack(h, tok, ResultHopLimit, s, principal, nil, false)
	}
	s.lastSeq = h.Seq
	s.seen = true
	s.hops = h.Hops
	return s, nil
}

// piece applies one PROOF message. It is called with the lock held and
// returns with it released: a whole object goes to the authorizer without
// the lock, since checking it may ask a header service.
func (r *Receiver) piece(s *session, h *Header, tok uint64, m *Proof) []byte {
	principal := s.principal
	refuse := func(st Status) []byte {
		r.stats.Refused[st]++
		r.counters[principal].refused[st]++
		b := r.ack(h, tok, ResultOK, s, principal, []RecordStatus{{Status: st}}, false)
		r.mu.Unlock()
		return b
	}
	if r.auth == nil {
		return refuse(StatusUnsupported)
	}
	if int(m.Total) > r.cfg.MaxProofObject || m.Total == 0 {
		return refuse(StatusProofRefused)
	}
	r.stats.ProofPieces++
	a := s.proof
	if a == nil && s.hasLast && s.lastProof == m.Hash {
		// A piece of the object just finished, sent again because its answer
		// was lost: answer as before, once the authorizer has answered.
		if s.lastSt == StatusPending {
			r.mu.Unlock()
			return nil // still being decided: the sender asks again
		}
		b := r.ack(h, tok, ResultOK, s, principal, []RecordStatus{{Status: s.lastSt}}, false)
		r.mu.Unlock()
		return b
	}
	if a == nil || a.kind != m.Kind || a.hash != m.Hash || len(a.buf) != int(m.Total) {
		// A new object replaces one that was never finished.
		r.dropAssembly(s)
		if r.proofBytes+int(m.Total) > r.cfg.MaxProofBytes {
			r.stats.Busy++
			b := r.ack(h, tok, ResultBusy, s, principal, nil, false)
			r.mu.Unlock()
			return b
		}
		a = &assembly{kind: m.Kind, hash: m.Hash, buf: make([]byte, m.Total), have: make([]uint64, (m.Total+63)/64)}
		s.proof = a
		r.proofBytes += len(a.buf)
	}
	if !a.put(int(m.Offset), m.Piece) {
		b := r.ack(h, tok, ResultOK, s, principal, nil, false)
		r.mu.Unlock()
		return b
	}
	r.dropAssembly(s)
	s.lastProof, s.hasLast = a.hash, true
	if sha256.Sum256(a.buf) != a.hash {
		s.lastSt = StatusProofRefused
		return refuse(StatusProofRefused)
	}
	signer := s.signer
	s.lastSt = StatusPending
	r.mu.Unlock()

	st := r.auth.Object(principal, []byte(signer), a.kind, a.buf)

	r.mu.Lock()
	r.stats.ProofObjects++
	if r.sessions[s.key] != s {
		s = nil // forgotten meanwhile; answer without its state
	} else if s.lastProof == a.hash {
		s.lastSt = st
		if st == StatusProofUnknown {
			// Refused for now: the object sent again is assembled and asked
			// about again, not answered from memory.
			s.hasLast = false
		}
	}
	// The piece that finishes an object always carries the object's status,
	// OK included, so a sender knows the whole arrived and was decided.
	statuses := []RecordStatus{{Status: st}}
	if st != StatusOK {
		if st.Refused() {
			r.stats.Refused[st]++
			if c := r.counters[principal]; c != nil {
				c.refused[st]++
			}
		}
	}
	b := r.ack(h, tok, ResultOK, s, principal, statuses, false)
	r.mu.Unlock()
	return b
}

// dropAssembly frees an unfinished proof object. The lock is held.
func (r *Receiver) dropAssembly(s *session) {
	if s.proof != nil {
		r.proofBytes -= len(s.proof.buf)
		s.proof = nil
	}
}

// apply applies one record to a sender's set and returns its status.
// delivery, proof and refuse are what the extensions after the records say
// of every record: the default delivery address and proof, if any, and a
// refusal.
func (r *Receiver) apply(s *session, rec *Record, seq uint64, ver byte, now int64, delivery *Delivery, proof []byte, refuse Status) Status {
	_, held := s.entries[rec.Topic]
	if rec.Lifetime == LifetimeWithdraw {
		if held {
			r.remove(s, rec.Topic)
			r.stats.Withdrawals++
			r.counters[s.principal].withdrawals++
		}
		return StatusOK
	}
	if refuse == StatusOK && len(rec.Ext) > 0 {
		var d *Delivery
		var p []byte
		d, p, refuse = readExt(rec.Ext, ver)
		if d != nil {
			delivery = d // the record's own address overrides the datagram's
		}
		if p != nil {
			proof = p // and its own proof the datagram's
		}
	}
	if refuse != StatusOK {
		if held {
			r.remove(s, rec.Topic)
		}
		return refuse
	}
	// Scope first: a topic this path does not deliver is not processed at
	// all, so it is never charged against a bound, a cap or a rate.
	st, metered, past := r.judge(s.principal, rec.Topic)
	if st != StatusOK && !past {
		if held {
			r.remove(s, rec.Topic)
		}
		return st
	}
	// A delivery address is kept only where the policy distributes and
	// honors it, and held without it otherwise. Decided before the caps and
	// the rate, so a refused address costs the sender nothing.
	note, keep := StatusOK, ""
	if delivery != nil {
		note = StatusAddressNotHonored
		if r.deliverer != nil {
			switch hs := r.deliverer.Honor(s.principal, s.addr, rec.Topic, *delivery); {
			case hs == StatusOK:
				if v, err := delivery.AppendValue(nil); err == nil {
					note, keep = StatusOK, string(v)
				}
			case hs.Refused():
				if held {
					r.remove(s, rec.Topic)
				}
				return hs
			}
		}
	}
	if !held && r.cfg.MaxTopicsPerSender > 0 && len(s.entries) >= r.cfg.MaxTopicsPerSender {
		return StatusOverCap
	}
	if !held && r.cfg.ChangeRate > 0 {
		s.tokens += float64(now-s.tokensAt) / float64(time.Second) * r.cfg.ChangeRate
		if burst := float64(r.cfg.ChangeBurst); s.tokens > burst {
			s.tokens = burst
		}
		s.tokensAt = now
		if s.tokens < 1 {
			return StatusRateLimited
		}
		s.tokens--
	}

	// A topic past the quota is admitted by the authorizer, by the proof
	// the record carries or one it already holds; one inside the quota, or
	// free, needs none. Asked last, so a stamp is never spent on a record a
	// cap or the rate refuses. An authorizer that sells nothing past the
	// quota answers StatusUnsupported, and the sender hears the quota's own
	// refusal. A topic bought earlier whose admission has ended takes a
	// slot of the quota if one is free.
	admitted := StatusOK
	bought := false
	if past {
		admitted = r.auth.Admit(s.principal, []byte(s.signer), rec.Topic, proof)
		if admitted == StatusUnsupported {
			admitted = quotaRefusal(r.cfg.Policy.Quota(s.principal))
		}
		switch {
		case !admitted.Refused():
			bought = true
			if admitted != StatusProofEnding {
				admitted = StatusOK
			}
		case st == StatusOK && r.unbuy(s.principal, rec.Topic):
			// Bought earlier, held now in a slot of the quota.
			admitted = StatusOK
		default:
			if held {
				r.remove(s, rec.Topic)
			}
			return admitted
		}
	}

	life := r.cfg.Lifetimes.Grant(rec.Lifetime)
	old := s.entries[rec.Topic].delivery
	hadEvidence := s.entries[rec.Topic].evidence
	s.entries[rec.Topic] = entry{setAt: now, setSeq: seq, lifetime: life, delivery: keep}
	if exp := now + int64(life)*int64(time.Second); exp < s.nextScan {
		s.nextScan = exp
	}
	if s.minLife == 0 || life < s.minLife {
		s.minLife = life
	}
	if held {
		r.stats.Refreshes++
	} else {
		r.stats.Adds++
		r.stats.Topics++
		c := r.counters[s.principal]
		c.adds++
		c.held++
		s.digest.Toggle(rec.Topic)
		r.acquire(s.principal, rec.Topic, metered, bought, now)
	}
	if keep != old {
		// After the topic is live, and the new address before the old one
		// goes, so a distributor is never left with neither.
		if keep != "" {
			r.holdDelivery(rec.Topic, keep, *delivery)
		}
		r.dropDelivery(rec.Topic, old)
	}

	if r.cfg.OnEvidence != nil {
		has := ver >= 1 && r.evidence(s, rec)
		if has {
			e := s.entries[rec.Topic]
			e.evidence = true
			s.entries[rec.Topic] = e
		} else if hadEvidence {
			r.evidenceGone(s, rec.Topic)
		}
	}

	// A note on the topic itself, such as unserved at a relay, says more than
	// one on its address: a topic with no stream is not served at any address.
	if r.noter != nil {
		if n := r.noter.Note(s.principal, rec.Topic); n != StatusOK {
			return n
		}
	}
	if admitted == StatusProofEnding && (note == StatusOK || note == StatusAddressNotHonored) {
		// Renewal outranks an address not honored: both are served, and a
		// missed renewal ends the topic.
		return admitted
	}
	return note
}

// readExt reads an extension area: the delivery address it gives, if any,
// and the status that refuses what it applies to, or [StatusOK]. An area
// that does not parse, or that has a critical type this hop does not know,
// is refused with [StatusUnsupported], and a delivery address that does not
// parse with [StatusBadAddress].
func readExt(ext []byte, ver byte) (delivery *Delivery, proof []byte, refuse Status) {
	tlvs, err := ParseTLVs(ext)
	if err != nil {
		return nil, nil, StatusUnsupported
	}
	for _, t := range tlvs {
		switch {
		case t.Type == ExtDelivery:
			d, err := ParseDelivery(t.Value)
			if err != nil {
				return nil, nil, StatusBadAddress
			}
			delivery = d
		case t.Type == ExtProof && ver >= 1:
			if len(t.Value) == 0 {
				return nil, nil, StatusUnsupported
			}
			proof = t.Value
		case t.Type&ExtCritical != 0:
			return nil, nil, StatusUnsupported
		}
	}
	return delivery, proof, StatusOK
}

// evidence queues the evidence an accepted record carries. The caller holds
// r.mu. Evidence that does not parse is skipped.
func (r *Receiver) evidence(s *session, rec *Record) bool {
	tlvs, err := ParseTLVs(rec.Ext)
	if err != nil {
		return false
	}
	for _, t := range tlvs {
		if t.Type != ExtEvidence {
			continue
		}
		es, err := ParseEvidence(t.Value)
		if err != nil {
			r.stats.BadEvidence++
			return false
		}
		own := make([]Evidence, len(es))
		for i, e := range es {
			own[i] = Evidence{Kind: e.Kind, Value: bytes.Clone(e.Value)}
		}
		r.stats.Evidence++
		r.events = append(r.events, change{principal: s.principal, topic: rec.Topic, evidence: own, key: s.signerKey()})
		return true
	}
	return false
}

// evidenceGone reports that a sender no longer offers evidence for a topic:
// it dropped the topic, the topic expired, or a record came without it.
func (r *Receiver) evidenceGone(s *session, t TopicID) {
	r.events = append(r.events, change{principal: s.principal, topic: t, key: s.signerKey(), gone: true})
}

func (s *session) signerKey() []byte {
	if s.signer == "" {
		return nil
	}
	return []byte(s.signer)
}

// holdDelivery records that one more sender holds a topic at an address,
// given both encoded (the key) and parsed.
func (r *Receiver) holdDelivery(t TopicID, key string, d Delivery) {
	m := r.deliveries[t]
	if m == nil {
		m = make(map[string]*deliveryEntry)
		r.deliveries[t] = m
	}
	de := m[key]
	if de == nil {
		de = &deliveryEntry{d: d}
		m[key] = de
		r.stats.Deliveries++
		r.events = append(r.events, change{topic: t, live: true, delivery: &de.d})
	}
	de.refs++
}

// dropDelivery records that one sender no longer holds a topic at an address.
func (r *Receiver) dropDelivery(t TopicID, key string) {
	if key == "" {
		return
	}
	m := r.deliveries[t]
	de := m[key]
	if de == nil {
		return
	}
	if de.refs--; de.refs > 0 {
		return
	}
	delete(m, key)
	if len(m) == 0 {
		delete(r.deliveries, t)
	}
	r.stats.Deliveries--
	d := de.d
	r.events = append(r.events, change{topic: t, live: false, delivery: &d})
}

// Deliveries returns the delivery addresses the policy honored for a topic
// that are live now, in a stable order.
func (r *Receiver) Deliveries(t TopicID) []Delivery {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.deliveries[t]
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]Delivery, 0, len(keys))
	for _, k := range keys {
		out = append(out, m[k].d)
	}
	return out
}

// judge decides whether a principal may hold a topic now, whether it
// would count against the quota, and whether the authorizer must admit it
// (past): a topic past the quota, or one it admitted so earlier. For a new
// topic past the quota the status is the quota's refusal, which stands
// unless the authorizer admits it.
func (r *Receiver) judge(principal string, t TopicID) (st Status, metered, past bool) {
	if sc := r.cfg.Policy.Scope(principal); sc != nil && !sc.Contains(t) {
		return StatusNotServed, false, false
	}
	switch r.cfg.Policy.Bound(principal, t) {
	case BoundFree:
		return StatusOK, false, false
	case BoundDenied:
		return StatusOutsideBound, false, false
	}
	ps := r.principals[principal]
	if ps != nil {
		if le := ps.live[t]; le != nil && le.metered {
			// A bought topic takes a free slot before its proof is asked
			// for again: nobody pays for what the quota holds by right.
			if le.bought && r.unbuy(principal, t) {
				return StatusOK, true, false
			}
			return StatusOK, true, le.bought
		}
	}
	q := r.cfg.Policy.Quota(principal)
	if room(q, ps.unbought()) {
		return StatusOK, true, false
	}
	return quotaRefusal(q), true, r.auth != nil
}

// quotaRefusal is what a sender hears for a topic past a full quota q.
func quotaRefusal(q int) Status {
	if q == 0 {
		return StatusOutsideBound
	}
	return StatusOverCap
}

// unbuy moves a bought topic into a free slot of the quota, if there is
// one, when its admission has ended.
func (r *Receiver) unbuy(principal string, t TopicID) bool {
	ps := r.principals[principal]
	if ps == nil {
		return false
	}
	le := ps.live[t]
	if le == nil || !le.bought || !room(r.cfg.Policy.Quota(principal), ps.unbought()) {
		return false
	}
	le.bought = false
	ps.bought--
	return true
}

// acquire records that one more sender of the principal holds the topic.
func (r *Receiver) acquire(principal string, t TopicID, metered, bought bool, now int64) {
	ps := r.principals[principal]
	if ps == nil {
		ps = &principalState{live: make(map[TopicID]*liveEntry)}
		r.principals[principal] = ps
	}
	le := ps.live[t]
	if le == nil {
		le = &liveEntry{metered: metered, bought: bought, since: now}
		ps.live[t] = le
		if metered {
			ps.metered++
		}
		if bought {
			ps.bought++
		}
		r.stats.LiveTopics++
		r.events = append(r.events, change{principal: principal, topic: t, live: true})
	} else if metered != le.metered {
		// The bound's view of the topic changed since it went live.
		le.metered = metered
		if metered {
			ps.metered++
		} else {
			ps.metered--
			if le.bought {
				le.bought = false
				ps.bought--
			}
		}
	}
	if bought && !le.bought {
		le.bought = true
		ps.bought++
	}
	le.refs++
}

// remove drops a topic from a sender's set.
func (r *Receiver) remove(s *session, t TopicID) {
	e, ok := s.entries[t]
	if !ok {
		return
	}
	delete(s.entries, t)
	if e.evidence && r.cfg.OnEvidence != nil {
		r.evidenceGone(s, t)
	}
	r.dropDelivery(t, e.delivery)
	s.digest.Toggle(t)
	r.stats.Topics--
	if c := r.counters[s.principal]; c != nil {
		c.held--
	}
	ps := r.principals[s.principal]
	if ps == nil {
		return
	}
	le := ps.live[t]
	if le == nil {
		return
	}
	le.refs--
	if le.refs == 0 {
		if le.metered {
			ps.metered--
		}
		if le.bought {
			ps.bought--
		}
		delete(ps.live, t)
		r.stats.LiveTopics--
		r.events = append(r.events, change{principal: s.principal, topic: t, live: false})
		if len(ps.live) == 0 {
			delete(r.principals, s.principal)
		}
	}
}

func (r *Receiver) dropSession(s *session) {
	for t := range s.entries {
		r.remove(s, t)
	}
	r.forget(s)
}

// forget stops tracking a sender that holds nothing.
func (r *Receiver) forget(s *session) {
	r.dropAssembly(s)
	delete(r.sessions, s.key)
	if n := r.senders[s.principal] - 1; n > 0 {
		r.senders[s.principal] = n
	} else {
		delete(r.senders, s.principal)
		delete(r.counters, s.principal)
	}
}

// ack builds an ACK. s may be nil when no sender state exists.
func (r *Receiver) ack(h *Header, tok uint64, res Result, s *session, principal string, statuses []RecordStatus, notices bool) []byte {
	a := Ack{
		Header:          Header{Version: h.Version, Result: res, SenderID: h.SenderID, Token: tok, Seq: h.Seq},
		LifetimeMin:     r.cfg.Lifetimes.Min,
		LifetimeDefault: r.cfg.Lifetimes.Default,
		LifetimeMax:     r.cfg.Lifetimes.Max,
		Statuses:        statuses,
	}
	if s != nil {
		a.LastSeq = s.lastSeq
		a.SetCount = uint32(len(s.entries))
		a.SetDigest = s.digest
	}
	room := MaxDatagram - HeaderSize - AckBodySize - len(statuses)*StatusSize
	if sc := r.cfg.Policy.Scope(principal); sc != nil {
		a.ScopeGen = sc.Gen()
		if v := sc.Value(); v != nil && h.Flags&FlagScopeWanted != 0 && TLVHeaderSize+len(v) <= room {
			a.Ext = AppendTLV(a.Ext, ExtScope, v)
			room -= TLVHeaderSize + len(v)
		}
	}
	if r.auth != nil && h.Version >= 1 && h.Flags&FlagTermsWanted != 0 {
		if v := r.auth.Terms(principal); v != nil && TLVHeaderSize+len(v) <= room {
			a.Ext = AppendTLV(a.Ext, ExtTerms, v)
			room -= TLVHeaderSize + len(v)
		}
	}
	if notices && r.noter != nil && s != nil && res == ResultOK {
		var ns []Notice
		most := (room - TLVHeaderSize) / NoticeSize
		r.noter.Notes(principal, func(t TopicID, st Status) bool {
			if _, held := s.entries[t]; !held {
				return true
			}
			if len(ns) >= most {
				a.Flags |= FlagNoticesTruncated
				return false
			}
			ns = append(ns, Notice{Topic: t, Status: st})
			return true
		})
		if len(ns) > 0 {
			a.Ext = AppendNotices(a.Ext, ns)
		}
	}
	b, err := a.Append(nil)
	if err != nil {
		// Cannot happen: every part was sized against the room left.
		a.Statuses, a.Ext = nil, nil
		b, _ = a.Append(nil)
	}
	return b
}

// Tick expires what has not been refreshed and forgets idle senders. It
// returns the RESYNC messages that are due. Call it about once a second.
func (r *Receiver) Tick(now time.Time) []Datagram {
	nowNS := now.UnixNano()
	r.advance(nowNS)
	var out []Datagram
	r.mu.Lock()
	for _, s := range r.sessions {
		if len(s.entries) > 0 && s.nextScan <= nowNS {
			next := int64(1<<63 - 1)
			var minLife uint32
			for t, e := range s.entries {
				base := e.setAt
				if s.refreshed > base {
					base = s.refreshed
				}
				exp := base + int64(e.lifetime)*int64(time.Second)
				if exp <= nowNS {
					r.remove(s, t)
					r.stats.Expiries++
					r.counters[s.principal].expiries++
					continue
				}
				if exp < next {
					next = exp
				}
				if minLife == 0 || e.lifetime < minLife {
					minLife = e.lifetime
				}
			}
			s.nextScan = next
			s.minLife = minLife
		}
		if s.poke {
			s.poke = false
			m := Resync{Header: Header{Version: s.ver, SenderID: s.key.id}}
			b, _ := m.Append(nil)
			out = append(out, Datagram{Addr: s.addr, Data: b})
		}
		if len(s.entries) == 0 && nowNS-s.heard > int64(r.cfg.SenderIdle) {
			r.forget(s)
		}
	}
	r.stats.Senders = len(r.sessions)
	r.mu.Unlock()
	r.flush()
	return out
}

// Reevaluate applies a changed bound or scope to what a principal already
// holds. Topics that are no longer allowed are dropped, the newest first
// when a quota shrank, and every sender of the principal that lost a topic
// is poked so it learns of it at once instead of at its next refresh. Call
// it after the policy's answers for the principal change.
func (r *Receiver) Reevaluate(principal string, now time.Time) {
	r.mu.Lock()
	ps := r.principals[principal]
	if ps == nil {
		r.mu.Unlock()
		return
	}
	drop := make(map[TopicID]struct{})
	sc := r.cfg.Policy.Scope(principal)
	var metered []TopicID
	for t, le := range ps.live {
		if sc != nil && !sc.Contains(t) {
			drop[t] = struct{}{}
			continue
		}
		switch r.cfg.Policy.Bound(principal, t) {
		case BoundDenied:
			drop[t] = struct{}{}
		case BoundFree:
			if le.metered {
				le.metered = false
				ps.metered--
			}
			if le.bought {
				le.bought = false
				ps.bought--
			}
		case BoundQuota:
			if !le.metered {
				le.metered = true
				ps.metered++
			}
			if !le.bought {
				metered = append(metered, t)
			}
		}
	}
	// The quota bounds the topics that fill it; bought ones are the
	// authorizer's, asked below.
	if q := r.cfg.Policy.Quota(principal); q >= 0 && len(metered) > q {
		// Keep the topics that have been live longest. The TopicID breaks
		// ties so the outcome does not depend on map order.
		sort.Slice(metered, func(i, j int) bool {
			a, b := ps.live[metered[i]], ps.live[metered[j]]
			if a.since != b.since {
				return a.since < b.since
			}
			return string(metered[i][:]) < string(metered[j][:])
		})
		for _, t := range metered[q:] {
			drop[t] = struct{}{}
		}
	}
	for _, s := range r.sessions {
		if s.principal != principal {
			continue
		}
		lost := false
		for t := range drop {
			if _, ok := s.entries[t]; ok {
				r.remove(s, t)
				r.stats.Reevaluated++
				r.counters[principal].dropped++
				lost = true
			}
		}
		// The delivery addresses kept, asked again: one the policy now refuses
		// takes its record with it, one it no longer honors goes alone.
		if r.deliverer != nil {
			for t, e := range s.entries {
				de := r.deliveries[t][e.delivery]
				if e.delivery == "" || de == nil {
					continue
				}
				switch hs := r.deliverer.Honor(principal, s.addr, t, de.d); {
				case hs == StatusOK:
				case hs.Refused():
					r.remove(s, t)
					r.stats.Reevaluated++
					r.counters[principal].dropped++
					lost = true
				default:
					key := e.delivery
					e.delivery = ""
					s.entries[t] = e
					r.dropDelivery(t, key)
					lost = true
				}
			}
		}
		// The admissions the authorizer gave, asked again: one that no longer
		// stands, such as a stamp past its period, takes a free slot of the
		// quota, or its record with it.
		if r.auth != nil && ps.live != nil {
			for t := range s.entries {
				if le := ps.live[t]; le == nil || !le.bought {
					continue
				}
				if _, gone := drop[t]; gone {
					continue
				}
				if r.auth.Admit(principal, []byte(s.signer), t, nil).Refused() && !r.unbuy(principal, t) {
					r.remove(s, t)
					r.stats.Reevaluated++
					r.counters[principal].dropped++
					lost = true
				}
			}
		}
		if lost && !s.poke {
			s.poke = true
			r.stats.ResyncsQueued++
		}
	}
	r.mu.Unlock()
	r.flush()
}

// DropPrincipal forgets every sender of a principal and everything they
// hold. Call it when the principal ceases to exist.
func (r *Receiver) DropPrincipal(principal string) {
	r.mu.Lock()
	for _, s := range r.sessions {
		if s.principal == principal {
			r.dropSession(s)
		}
	}
	r.mu.Unlock()
	r.flush()
}

// PokeAll queues a RESYNC to every sender, sent by the next [Receiver.Tick].
// A hop uses it when something its senders should know has changed, such as
// the scope it advertises.
func (r *Receiver) PokeAll() {
	r.mu.Lock()
	for _, s := range r.sessions {
		if !s.poke {
			s.poke = true
			r.stats.ResyncsQueued++
		}
	}
	r.mu.Unlock()
}

// PokePrincipal queues a RESYNC to every sender of a principal. An edge
// uses it when what it delivers to the principal changed, so that the
// senders learn the new scope now instead of at their next refresh.
func (r *Receiver) PokePrincipal(principal string) {
	r.mu.Lock()
	for _, s := range r.sessions {
		if s.principal == principal && !s.poke {
			s.poke = true
			r.stats.ResyncsQueued++
		}
	}
	r.mu.Unlock()
}

// PokeHolders queues a RESYNC to every sender that holds a topic. A relay
// uses it when it learns that a topic it holds is not served upstream, so
// that the senders hear of it with their next digest instead of at their
// next refresh.
func (r *Receiver) PokeHolders(t TopicID) {
	r.mu.Lock()
	for _, s := range r.sessions {
		if _, ok := s.entries[t]; ok && !s.poke {
			s.poke = true
			r.stats.ResyncsQueued++
		}
	}
	r.mu.Unlock()
}

// PrincipalStats returns the state and counters of every principal that has
// a sender, in no particular order. The counters start again when a
// principal's last sender is forgotten.
func (r *Receiver) PrincipalStats() []PrincipalStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]PrincipalStats, 0, len(r.counters))
	for p, c := range r.counters {
		st := PrincipalStats{
			Principal: p, Senders: r.senders[p], Held: c.held,
			Adds: c.adds, Withdrawals: c.withdrawals, Expiries: c.expiries, Dropped: c.dropped,
			Refused: make(map[Status]uint64, len(c.refused)),
		}
		for k, v := range c.refused {
			st.Refused[k] = v
		}
		if ps := r.principals[p]; ps != nil {
			st.Live = len(ps.live)
			st.Metered = ps.metered
			st.Bought = ps.bought
		}
		out = append(out, st)
	}
	return out
}

// Live returns the topics live for a principal, in no particular order.
func (r *Receiver) Live(principal string) []TopicID {
	r.mu.Lock()
	defer r.mu.Unlock()
	ps := r.principals[principal]
	if ps == nil {
		return nil
	}
	out := make([]TopicID, 0, len(ps.live))
	for t := range ps.live {
		out = append(out, t)
	}
	return out
}

// IsLive reports whether a topic is live for a principal.
func (r *Receiver) IsLive(principal string, t TopicID) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	ps := r.principals[principal]
	return ps != nil && ps.live[t] != nil
}

// Principals returns the principals that have at least one live topic.
func (r *Receiver) Principals() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]string, 0, len(r.principals))
	for p := range r.principals {
		out = append(out, p)
	}
	return out
}

// MaxSenderHops returns the largest hop count among senders that hold at
// least one topic. A relay announces upward with one more.
func (r *Receiver) MaxSenderHops() uint8 {
	r.mu.Lock()
	defer r.mu.Unlock()
	var m uint8
	for _, s := range r.sessions {
		if len(s.entries) > 0 && s.hops > m {
			m = s.hops
		}
	}
	return m
}

// SenderInfo describes one sender, for inspection.
type SenderInfo struct {
	Addr      netip.AddrPort
	SenderID  uint64
	Principal string
	Topics    int
	Hops      uint8
	LastSeq   uint64
	LastHeard time.Time
}

// Senders returns the senders tracked now.
func (r *Receiver) Senders() []SenderInfo {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]SenderInfo, 0, len(r.sessions))
	for _, s := range r.sessions {
		out = append(out, SenderInfo{
			Addr: s.addr, SenderID: s.key.id, Principal: s.principal, Topics: len(s.entries),
			Hops: s.hops, LastSeq: s.lastSeq, LastHeard: time.Unix(0, s.heard),
		})
	}
	return out
}

// Stats returns a copy of the counters.
func (r *Receiver) Stats() ReceiverStats {
	r.mu.Lock()
	defer r.mu.Unlock()
	st := r.stats
	st.Senders = len(r.sessions)
	st.Refused = make(map[Status]uint64, len(r.stats.Refused))
	for k, v := range r.stats.Refused {
		st.Refused[k] = v
	}
	return st
}

func (r *Receiver) count(f func(*ReceiverStats)) {
	r.mu.Lock()
	f(&r.stats)
	r.mu.Unlock()
}

// senderAddrs returns the address of every sender tracked now.
func (r *Receiver) senderAddrs() map[netip.AddrPort]struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := make(map[netip.AddrPort]struct{}, len(r.sessions))
	for _, s := range r.sessions {
		m[s.addr] = struct{}{}
	}
	return m
}

// flush delivers queued changes in order. It is called with no lock held. A
// callback that calls the receiver queues more, and the flush already under
// way delivers them once the callback returns, so a nested call never waits
// for itself.
func (r *Receiver) flush() {
	r.mu.Lock()
	if r.cfg.OnChange == nil && r.cfg.OnDelivery == nil && r.cfg.OnEvidence == nil {
		r.events = r.events[:0]
		r.mu.Unlock()
		return
	}
	if r.flushing {
		r.mu.Unlock()
		return
	}
	r.flushing = true
	finished := false
	defer func() {
		if !finished {
			// A callback panicked. The next flush delivers the rest.
			r.mu.Lock()
			r.flushing = false
			r.mu.Unlock()
		}
	}()
	for {
		ev := r.events
		r.events = nil
		if len(ev) == 0 {
			r.flushing = false
			finished = true
			r.mu.Unlock()
			return
		}
		r.mu.Unlock()
		for _, c := range ev {
			switch {
			case c.evidence != nil || c.gone:
				if r.cfg.OnEvidence != nil {
					r.cfg.OnEvidence(c.principal, c.key, c.topic, c.evidence)
				}
			case c.delivery != nil:
				if r.cfg.OnDelivery != nil {
					r.cfg.OnDelivery(c.topic, *c.delivery, c.live)
				}
			case r.cfg.OnChange != nil:
				r.cfg.OnChange(c.principal, c.topic, c.live)
			}
		}
		r.mu.Lock()
	}
}
