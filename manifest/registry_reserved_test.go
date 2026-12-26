package manifest

import (
	"testing"

	"github.com/lightwebinc/shard-common/frame"
)

// TestEntryReservedSourceModeIgnored: an entry whose flags carry the reserved
// bit (once the source-mode bit) never reports it.
func TestEntryReservedSourceModeIgnored(t *testing.T) {
	e := &Entry{Flags: frame.ShardManifestFlagReserved3 | frame.ShardManifestFlagAuthoritative}
	if e.SourceModeSSM() {
		t.Fatal("reserved bit read as a source mode")
	}
}
