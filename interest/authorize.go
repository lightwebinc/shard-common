package interest

import "net/netip"

// Authorizer decides who may ask a hop for topics, by what right. It is the
// one place a credential enters the protocol: a signature on the message
// and a proof on a record. This package does no cryptography; an
// implementation supplies it (at 1BSV, BRC-77 signatures and Internet
// Postage, in bcommon). A receiver with none serves every sender its policy
// identifies, as in version 0, and skips any signature it is sent.
type Authorizer interface {
	// Verify checks a message's signature. signed is every byte the
	// signature covers and sig its value, nil when the message has none.
	// It returns the signer's key, nil for an unsigned message the hop
	// accepts, and false to refuse the message with [ResultSignature]. It
	// is called after the token proves the source address and before any
	// state changes, without the receiver's lock held.
	Verify(principal string, src netip.AddrPort, signed, sig []byte) (key []byte, ok bool)
	// Admit decides a topic past the policy's quota: one the bound counts
	// against the quota ([BoundQuota]) when the principal's quota is full
	// (or 0), for the key that signed. A topic it admits is bought: it does
	// not fill the quota, and it is asked about again on every refresh and
	// re-evaluation. proof is the record's [ExtProof] value, or nil when it
	// has none; a refresh with no proof asks whether an earlier admission
	// still stands. It returns [StatusOK], [StatusProofEnding] (held, but
	// renew), [StatusUnsupported] when the hop sells nothing past the quota
	// (the sender then hears the quota's own refusal), or a refusal such as
	// [StatusProofRequired]. A bought topic whose admission ends takes a
	// free slot of the quota if there is one, and a bought topic takes one
	// as soon as one is free, before its proof is asked for again. Any
	// status that is not a refusal admits the topic. A topic inside the quota is
	// never asked about. It is called with the receiver's lock held, like
	// the policy, and must not call back into the receiver.
	Admit(principal string, key []byte, topic TopicID, proof []byte) Status
	// Object takes a whole proof object a sender handed over in PROOF
	// messages, its hash already checked. It returns [StatusOK] when the
	// object is kept, or a refusal. It is called without the receiver's
	// lock held, since checking an object may ask a header service.
	Object(principal string, key []byte, kind byte, object []byte) Status
	// Terms is what the hop offers the principal, sent in [ExtTerms] when a
	// sender asks. nil sends nothing. It is called with the lock held.
	Terms(principal string) []byte
}

// DefaultMaxProofObject is the largest proof object a receiver assembles.
const DefaultMaxProofObject = 64 << 10

// DefaultMaxProofBytes bounds what a receiver holds in unfinished proof
// objects, over all senders.
const DefaultMaxProofBytes = 16 << 20
