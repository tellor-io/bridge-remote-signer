package server

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testGuard(t *testing.T, statePath string) *checkpointReplayGuard {
	t.Helper()
	g, err := newCheckpointReplayGuard(statePath)
	if err != nil {
		t.Fatalf("newCheckpointReplayGuard: %v", err)
	}
	return g
}

func cp(b byte) []byte {
	out := make([]byte, 32)
	for i := range out {
		out[i] = b
	}
	return out
}

func mustReserveAndCommit(t *testing.T, g *checkpointReplayGuard, ts uint64, checkpoint []byte) {
	t.Helper()
	commit, _, err := g.Reserve(ts, checkpoint)
	if err != nil {
		t.Fatalf("Reserve(%d): %v", ts, err)
	}
	if err := commit(); err != nil {
		t.Fatalf("commit(%d): %v", ts, err)
	}
}

// A future-dated checkpoint must not be able to block the real one that follows it.
//
// This is the regression for the poisoning DoS: under the old monotonic high-water guard
// an admitted client submitted one internally-consistent checkpoint at T+1ms, and every
// legitimate checkpoint at T was then refused until the next valset change.
func TestGuard_FutureTimestampDoesNotBlockRealCheckpoint(t *testing.T) {
	g := testGuard(t, filepath.Join(t.TempDir(), "guard"))

	realTS := uint64(time.Now().UnixMilli())
	poisonTS := realTS + 1

	mustReserveAndCommit(t, g, poisonTS, cp(0xAA))

	// The legitimate checkpoint at the LOWER timestamp must still be signable.
	commit, _, err := g.Reserve(realTS, cp(0xBB))
	if err != nil {
		t.Fatalf("legitimate checkpoint at T was blocked by a poison at T+1: %v", err)
	}
	if err := commit(); err != nil {
		t.Fatalf("commit: %v", err)
	}
}

// MaxUint64 and other absurd values are refused outright. This does not establish
// canonicality; it refuses values that are irrecoverable downstream.
func TestGuard_RejectsAbsurdFutureTimestamp(t *testing.T) {
	g := testGuard(t, filepath.Join(t.TempDir(), "guard"))

	_, _, err := g.Reserve(^uint64(0), cp(0xAA))
	if !errors.Is(err, ErrCheckpointTimestampOutOfWindow) {
		t.Fatalf("want ErrCheckpointTimestampOutOfWindow for MaxUint64, got %v", err)
	}

	// And nothing was recorded, so normal operation is unaffected.
	mustReserveAndCommit(t, g, uint64(time.Now().UnixMilli()), cp(0xBB))
}

// The safety property: one slot, one checkpoint.
func TestGuard_RejectsEquivocation(t *testing.T) {
	g := testGuard(t, filepath.Join(t.TempDir(), "guard"))
	ts := uint64(time.Now().UnixMilli())

	mustReserveAndCommit(t, g, ts, cp(0xAA))

	_, _, err := g.Reserve(ts, cp(0xBB))
	if !errors.Is(err, ErrCheckpointEquivocation) {
		t.Fatalf("want ErrCheckpointEquivocation for a different checkpoint at the same ts, got %v", err)
	}
}

// Re-sending the identical checkpoint is the steady state (every block until the valset
// changes) and must be a benign, non-alarming rejection.
func TestGuard_IdenticalResendIsBenign(t *testing.T) {
	g := testGuard(t, filepath.Join(t.TempDir(), "guard"))
	ts := uint64(time.Now().UnixMilli())

	mustReserveAndCommit(t, g, ts, cp(0xAA))

	_, _, err := g.Reserve(ts, cp(0xAA))
	if !errors.Is(err, ErrReplayGuardRejected) {
		t.Fatalf("want ErrReplayGuardRejected for identical resend, got %v", err)
	}
	if errors.Is(err, ErrCheckpointEquivocation) {
		t.Fatal("identical resend must not be reported as equivocation")
	}
}

// A backend signing failure must not burn the timestamp: the same checkpoint has to
// remain signable on retry.
func TestGuard_RollbackAllowsRetryAfterSigningFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard")
	g := testGuard(t, path)
	ts := uint64(time.Now().UnixMilli())

	_, rollback, err := g.Reserve(ts, cp(0xAA))
	if err != nil {
		t.Fatalf("Reserve: %v", err)
	}
	rollback() // simulate SignRaw returning an error

	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("rollback must not have persisted anything")
	}

	// Retry of the same checkpoint must succeed.
	mustReserveAndCommit(t, g, ts, cp(0xAA))
}

// Records survive restart, and the non-equivocation property holds across it.
func TestGuard_PersistsAcrossRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard")
	ts := uint64(time.Now().UnixMilli())

	g1 := testGuard(t, path)
	mustReserveAndCommit(t, g1, ts, cp(0xAA))

	g2 := testGuard(t, path)
	if _, _, err := g2.Reserve(ts, cp(0xBB)); !errors.Is(err, ErrCheckpointEquivocation) {
		t.Fatalf("equivocation must be detected after restart, got %v", err)
	}
	// ...and a lower timestamp is still signable after restart.
	mustReserveAndCommit(t, g2, ts-1000, cp(0xCC))
}

// An existing deployment's single-integer high-water file must load, pin that one slot,
// and stop blocking everything beneath it.
func TestGuard_MigratesLegacyHighWaterFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guard")
	ts := uint64(time.Now().UnixMilli())
	if err := os.WriteFile(path, []byte("  "+itoa(ts)+"\n"), 0o600); err != nil {
		t.Fatalf("seed legacy file: %v", err)
	}

	g := testGuard(t, path)

	// The legacy slot is pinned: any checkpoint there is treated as a conflict.
	if _, _, err := g.Reserve(ts, cp(0xAA)); !errors.Is(err, ErrCheckpointEquivocation) {
		t.Fatalf("legacy timestamp should be pinned, got %v", err)
	}
	// But lower timestamps are no longer blocked — this is the DoS unwind.
	mustReserveAndCommit(t, g, ts-5000, cp(0xBB))
}

// State cannot grow without bound even if an admitted client spams distinct timestamps.
func TestGuard_PrunesToRecordCap(t *testing.T) {
	// In-memory: this exercises pruning, not durability, and fsyncing every write
	// would make the test needlessly slow.
	g := testGuard(t, "")
	base := uint64(time.Now().UnixMilli()) - 100_000

	for i := 0; i < maxRecords+500; i++ {
		mustReserveAndCommit(t, g, base+uint64(i), cp(byte(i%251)+1))
	}
	if len(g.signed) > maxRecords {
		t.Fatalf("records %d exceeded cap %d", len(g.signed), maxRecords)
	}
}

func itoa(v uint64) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
