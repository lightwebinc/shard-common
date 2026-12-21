// Package interest implements the topic interest protocol: the signal by
// which a consumer of overlay topics tells the network which topics it wants
// now.
//
// An interest names a TopicID (SHA-256 of the UTF-8 topic name) with a
// lifetime. It travels upward hop by hop, from the host that wants the topic,
// through any relays, to the multicast delivery edge that serves the
// consumer, and it stops there. The fabric never carries it. State is soft:
// an interest expires unless refreshed.
//
// # Versions
//
// The protocol is BRC-223. Version 0 is the wire as first merged; version 1
// adds admission: a signature over each ANNOUNCE, DIGEST and PROOF
// ([ExtSignature]), a proof on a record ([ExtProof]), the hop's terms in an
// ACK ([ExtTerms]), the PROOF message that hands a proof object over in
// pieces, [ResultSignature], and the proof statuses. Neither is frozen. A
// receiver serves both and answers in the version it was spoken to; it
// answers a higher version with [ResultVersion] and applies nothing. A
// [Client] speaks version 1 when it signs and version 0 otherwise.
//
// # Evidence
//
// Beside the proof that admits a topic, a version 1 record may carry
// evidence of the hosts that want it ([ExtEvidence], not critical, not part
// of BRC-223): entries of a kind ([EvidenceHost], a host stamp carrier),
// which a hop checks, records or ignores as its own policy says. A receiver
// reports the evidence of each accepted record to [ReceiverConfig].OnEvidence
// and never refuses a record for it. A relay passes upward the evidence of
// the hosts below it, so the hop above sees who asked.
//
// # Admission
//
// A receiver with an [Authorizer] checks the signature of every message
// after the token, before any state changes, and asks the authorizer to
// admit a topic past the policy's quota: a hop sells topics beyond what a
// principal holds by right, and a topic so bought does not fill the quota.
// The
// signature covers the header, so the token and sequence number with it: a
// signed message is good at one hop, from one address, once. A relay never
// forwards a credential; it signs for itself upward. The cryptography, the
// keys a hop accepts and what a proof must show are the authorizer's. A
// [Client] refused with [ResultSignature] asks again once a minute, or at
// once when the hop pokes it (a hop whose keys changed pokes its senders).
//
// # Roles
//
// Three roles exist, and this package provides the two halves they are built
// from:
//
//   - An announcer wants topics. It is a [Client].
//   - A terminus is where interest ends: the delivery edge. It is a
//     [Receiver] with a [Policy] that knows the consumer's bound and the
//     groups its tunnel delivers.
//   - A relay has announcers below it and speaks upward for them. It is a
//     [Receiver] whose union feeds a [Client].
//
// The same four datagrams are used at every hop, so a host whose own machine
// holds the tunnel talks to the edge directly and a relay is never required.
//
// # Messages
//
// One UDP datagram per message, never larger than [MaxDatagram]:
//
//   - ANNOUNCE carries delta records: a topic with a lifetime, or with
//     lifetime zero to withdraw it.
//   - DIGEST carries the count and digest of the sender's whole set. A match
//     refreshes every entry at once; a mismatch makes the sender replay.
//   - ACK answers either, with the token the sender must echo, the digest of
//     the set the receiver holds, the lifetimes it enforces, a status for
//     each record it did not simply accept, and the groups it delivers.
//   - RESYNC is a poke from a receiver: check in now. It is not
//     authenticated, so a sender acts on one at most once a second, and all
//     it causes is datagrams to that receiver. A sender that had stopped
//     hearing from the receiver starts its timeouts over and says everything
//     again at once: a standby edge that takes a consumer over pokes it. A
//     sender in the middle of a replay says its whole set again, since the
//     receiver may have dropped what the replay already said. A forged
//     poke can so cost the receiver one full set a second, and only while a
//     replay is under way.
//
// A sender accepts answers only from the address it sends to. On Linux,
// [ServeReceiver] therefore answers from the address each datagram was sent
// to, which a socket bound to a wildcard address on a host with several
// addresses would not otherwise do. Elsewhere, bind a receiver to the address
// its senders use.
//
// # Correctness under loss
//
// A receiver applies a message only if its sequence number is higher than
// the last one it applied for that sender, so nothing is ever applied out of
// order. A sender never retransmits a datagram: what was not acknowledged is
// still dirty and is sent again, as it stands now, under a new sequence
// number. The digest in every ACK lets the sender see drift and repair it by
// replaying its set and then sending a DIGEST that sweeps what the replay did
// not mention.
//
// The token is issued by the receiver and bound to the sender's address. A
// message without the right token is not applied, which proves the sender
// can receive at the address it claims, and makes a receiver restart visible:
// a new token means the receiver holds nothing and the sender replays.
//
// # Use without sockets
//
// [Receiver] and [Client] do no I/O and read no clock. They are driven with
// datagrams and timestamps, which makes them deterministic under test.
// [ServeReceiver] and [RunClient] bind them to UDP sockets.
package interest
