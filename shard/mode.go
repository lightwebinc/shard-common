package shard

import "fmt"

// Scope selects the IPv6 multicast scope. The data plane uses FF0X::B
// any-source groups only; site scope keeps traffic within one
// administrative domain.
type Scope uint8

const (
	// ScopeSite is intra-domain (IPv6 multicast scope nibble 0x5).
	ScopeSite Scope = iota

	// ScopeGlobal is inter-domain (IPv6 multicast scope nibble 0xE).
	// Any-source multicast is not permitted at global scope (RFC 8815),
	// so [Prefix] refuses it.
	ScopeGlobal
)

// String returns a stable lowercase label used in config and metrics.
func (s Scope) String() string {
	switch s {
	case ScopeSite:
		return "site"
	case ScopeGlobal:
		return "global"
	default:
		return fmt.Sprintf("scope(%d)", uint8(s))
	}
}

// ParseScope parses "site" or "global" (case-insensitive).
func ParseScope(s string) (Scope, error) {
	switch s {
	case "site", "SITE":
		return ScopeSite, nil
	case "global", "GLOBAL":
		return ScopeGlobal, nil
	default:
		return 0, fmt.Errorf("shard: unknown scope %q (want site|global)", s)
	}
}

// Prefix returns the IPv6 multicast prefix (upper 16 bits) for the given
// scope, suitable for passing as the mcPrefix argument to [New] or
// [GroupAddr].
//
//	site   → 0xFF05
//	global → unsupported (RFC 8815 deprecates inter-domain ASM)
func Prefix(scope Scope) (uint16, error) {
	switch scope {
	case ScopeSite:
		return 0xFF05, nil
	case ScopeGlobal:
		return 0, fmt.Errorf("shard: ASM at global scope is deprecated by RFC 8815; inter-domain delivery is not supported")
	default:
		return 0, fmt.Errorf("shard: unsupported scope %s", scope)
	}
}
