package server

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrReplayGuardRejected is returned when a checkpoint request is refused because the
// signer has already signed the SAME checkpoint at the same validator_timestamp, or
// because an identical request is already in flight. This is EXPECTED steady-state
// behavior: the same valset checkpoint is resent every block until the valset changes
// (a >5% power shift or the ~2-week refresh), so the signer signs it once and rejects
// the repeats. Callers should treat this as a normal (debug) event, not an alarming error.
var ErrReplayGuardRejected = errors.New("checkpoint replay guard rejected")

// ErrCheckpointEquivocation is returned when a DIFFERENT checkpoint is requested for a
// validator_timestamp this signer has already signed. This is the safety property the
// guard exists to enforce, and it is always alarming: it means something asked this key
// to attest to two conflicting views of the same valset slot.
var ErrCheckpointEquivocation = errors.New("checkpoint equivocation")

// ErrCheckpointTimestampOutOfWindow is returned when validator_timestamp is implausibly
// far ahead of the signer's own clock. This does NOT establish that a checkpoint is
// canonical — an attacker can pick any in-window timestamp. It exists to refuse absurd
// values such as MaxUint64: TellorDataBridge stores validator_timestamp and then computes
// block.timestamp - validatorTimestamp/1000 in verifyOracleData, updateValidatorSet and
// guardianResetValidatorSet, so a far-future value makes all three revert permanently.
var ErrCheckpointTimestampOutOfWindow = errors.New("checkpoint validator_timestamp outside acceptance window")

const (
	// defaultMaxFutureSkew is how far ahead of local time a validator_timestamp may be.
	// Deliberately generous: this is a sanity bound, not a freshness check. Layer stamps
	// the checkpoint and signatures follow a few seconds later, so a tight two-sided
	// window would be a liveness risk for no security gain.
	defaultMaxFutureSkew = 10 * time.Minute

	// maxRecords bounds retained records, so an admitted client spamming distinct
	// timestamps cannot grow the state file without bound. Eviction is lowest-timestamp
	// first. Legitimate traffic produces a handful of distinct timestamps per month, so
	// this is orders of magnitude above real usage.
	//
	// Note there is deliberately no lower bound on validator_timestamp. An old
	// checkpoint cannot be relayed on-chain anyway (updateValidatorSet enforces
	// ordering, and _checkValidatorSignatures rejects a stale validator set), so a
	// past-age cutoff would add a liveness risk without adding a security property.
	maxRecords = 4096
)

// checkpointReplayGuard records which bridge checkpoint this signer has signed for each
// validator_timestamp, so it can never be induced to sign two CONFLICTING checkpoints for
// the same slot.
//
// It deliberately does NOT enforce a monotonic high-water mark. Ordering is already
// enforced on-chain: TellorDataBridge.updateValidatorSet reverts when
// _newValidatorTimestamp < validatorTimestamp, so an older checkpoint cannot roll the
// validator set back. Re-enforcing ordering here bought no additional safety and handed
// any admitted client a liveness weapon: one internally-consistent request at T+1ms
// advanced the high-water mark past the real checkpoint at T, and the signer then refused
// the legitimate checkpoint until the next valset change (up to ~2 weeks).
//
// What this guard does NOT do is establish that a checkpoint is canonical. A request is
// self-consistent by construction — the server recomputes the valset hash, power
// threshold, domain separator and checkpoint from the request itself, which proves only
// that the request agrees with itself. Verifying canonicality requires an independent
// view of Layer state; this guard is the non-destructive floor beneath that.
//
// State is persisted as a small append-rewritten text file (one "<timestamp> <hash>" per
// line) so the guard survives restarts. If statePath is empty the guard keeps records in
// memory only (used in tests and when no consensus state dir is configured).
type checkpointReplayGuard struct {
	mu        sync.Mutex
	statePath string

	// signed maps validator_timestamp -> the checkpoint bytes signed for that timestamp.
	signed map[uint64][32]byte
	// reserved holds in-flight (reserved but not yet committed) timestamps, so two
	// concurrent requests cannot both pass the check and then sign conflicting data.
	reserved map[uint64][32]byte

	maxFutureSkew time.Duration

	// now is overridable in tests.
	now func() time.Time
}

// newCheckpointReplayGuard creates a guard backed by statePath. If statePath is non-empty
// its current contents (if any) seed the records. A legacy single-integer high-water file
// written by an earlier version is accepted and migrated: the value is retained as a
// timestamp with an unknown checkpoint, which blocks re-signing a DIFFERENT checkpoint at
// that exact timestamp while no longer blocking anything below it.
func newCheckpointReplayGuard(statePath string) (*checkpointReplayGuard, error) {
	g := &checkpointReplayGuard{
		statePath:     statePath,
		signed:        make(map[uint64][32]byte),
		reserved:      make(map[uint64][32]byte),
		maxFutureSkew: defaultMaxFutureSkew,

		now: time.Now,
	}
	if statePath == "" {
		return g, nil
	}

	f, err := os.Open(statePath)
	if err != nil {
		if os.IsNotExist(err) {
			return g, nil
		}
		return nil, fmt.Errorf("read checkpoint replay guard %q: %w", statePath, err)
	}
	defer func() { _ = f.Close() }()

	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		ts, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("parse checkpoint replay guard %q: %w", statePath, err)
		}
		var cp [32]byte
		if len(fields) == 1 {
			// Legacy high-water file: timestamp only, checkpoint unknown. Recorded as
			// the zero hash, which no real checkpoint can equal, so the slot is pinned.
			g.signed[ts] = cp
			continue
		}
		raw, err := hex.DecodeString(fields[1])
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("parse checkpoint replay guard %q: bad checkpoint for timestamp %d", statePath, ts)
		}
		copy(cp[:], raw)
		g.signed[ts] = cp
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read checkpoint replay guard %q: %w", statePath, err)
	}
	return g, nil
}

// Reserve claims validator_timestamp ts for the given checkpoint without persisting
// anything. It returns an error if the request must not be signed. On success the caller
// MUST call exactly one of the returned commit (signature obtained, persist the record)
// or rollback (signing failed, release the claim) functions.
//
// Splitting reserve from commit is what keeps a backend signing failure from burning a
// timestamp: nothing is written to disk until a signature actually exists.
func (g *checkpointReplayGuard) Reserve(ts uint64, checkpoint []byte) (commit func() error, rollback func(), err error) {
	if len(checkpoint) != 32 {
		return nil, nil, fmt.Errorf("checkpoint must be 32 bytes, got %d", len(checkpoint))
	}
	var cp [32]byte
	copy(cp[:], checkpoint)

	g.mu.Lock()
	defer g.mu.Unlock()

	if err := g.checkWindowLocked(ts); err != nil {
		return nil, nil, err
	}

	if prev, ok := g.signed[ts]; ok {
		if prev == cp {
			return nil, nil, fmt.Errorf("%w: checkpoint for validator_timestamp %d already signed", ErrReplayGuardRejected, ts)
		}
		return nil, nil, fmt.Errorf("%w: validator_timestamp %d already signed checkpoint %s, now asked for %s",
			ErrCheckpointEquivocation, ts, hex.EncodeToString(prev[:]), hex.EncodeToString(cp[:]))
	}
	if inflight, ok := g.reserved[ts]; ok {
		if inflight == cp {
			return nil, nil, fmt.Errorf("%w: identical checkpoint for validator_timestamp %d already in flight", ErrReplayGuardRejected, ts)
		}
		return nil, nil, fmt.Errorf("%w: validator_timestamp %d has a conflicting request in flight", ErrCheckpointEquivocation, ts)
	}

	g.reserved[ts] = cp

	var once sync.Once
	commit = func() error {
		var cErr error
		once.Do(func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			delete(g.reserved, ts)
			g.signed[ts] = cp
			g.pruneLocked()
			if err := g.persistLocked(); err != nil {
				// Roll the in-memory record back so state on disk and in memory agree.
				delete(g.signed, ts)
				cErr = fmt.Errorf("persist checkpoint replay guard: %w", err)
			}
		})
		return cErr
	}
	rollback = func() {
		once.Do(func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			delete(g.reserved, ts)
		})
	}
	return commit, rollback, nil
}

// checkWindowLocked rejects timestamps implausibly far ahead of local time. This is a
// sanity bound only: it refuses values such as MaxUint64, which are irrecoverable
// downstream, but it cannot establish that a checkpoint is canonical — an attacker is
// free to pick any in-window value.
func (g *checkpointReplayGuard) checkWindowLocked(ts uint64) error {
	maxMs := uint64(g.now().UnixMilli()) + uint64(g.maxFutureSkew/time.Millisecond)
	if ts > maxMs {
		return fmt.Errorf("%w: validator_timestamp %d is more than %s ahead of local time",
			ErrCheckpointTimestampOutOfWindow, ts, g.maxFutureSkew)
	}
	return nil
}

// pruneLocked enforces the hard record cap by evicting the lowest timestamps.
func (g *checkpointReplayGuard) pruneLocked() {
	if len(g.signed) <= maxRecords {
		return
	}
	keys := make([]uint64, 0, len(g.signed))
	for ts := range g.signed {
		keys = append(keys, ts)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	for _, ts := range keys[:len(g.signed)-maxRecords] {
		delete(g.signed, ts)
	}
}

// persistLocked atomically rewrites the state file from the in-memory records.
func (g *checkpointReplayGuard) persistLocked() error {
	if g.statePath == "" {
		return nil
	}
	keys := make([]uint64, 0, len(g.signed))
	for ts := range g.signed {
		keys = append(keys, ts)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })

	var b strings.Builder
	for _, ts := range keys {
		cp := g.signed[ts]
		b.WriteString(strconv.FormatUint(ts, 10))
		b.WriteByte(' ')
		b.WriteString(hex.EncodeToString(cp[:]))
		b.WriteByte('\n')
	}
	return writeFileAtomic(g.statePath, b.String())
}

// writeFileAtomic writes data to path atomically by writing a temp file in the same
// directory, fsyncing it, renaming it into place (overwriting), then fsyncing the parent
// directory.
func writeFileAtomic(path, data string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("mkdir %q: %w", dir, err)
	}

	f, err := os.CreateTemp(dir, ".ckpt-guard-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpPath := f.Name()
	defer func() { _ = os.Remove(tmpPath) }()

	if _, err := f.WriteString(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("fsync temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}

	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename temp file to %q: %w", path, err)
	}

	return syncDirBestEffort(dir)
}

// syncDirBestEffort fsyncs dir so the rename is durable across a crash.
func syncDirBestEffort(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open dir %q for fsync: %w", dir, err)
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil {
		return fmt.Errorf("fsync dir %q: %w", dir, err)
	}
	return nil
}
