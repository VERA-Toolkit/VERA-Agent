// SPDX-License-Identifier: Apache-2.0

package releaseartifact

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// errParentDeadline identifies a caller-deadline cancellation fired by the test
// parent context. A termination that carries this sentinel can only come from
// the parent; probeVersion's own internal 5s guard would surface only
// context.DeadlineExceeded.
var errParentDeadline = errors.New("test caller deadline exceeded")

type parentDeadlineError struct{}

func (parentDeadlineError) Error() string { return errParentDeadline.Error() }

func (parentDeadlineError) Is(target error) bool {
	return target == context.DeadlineExceeded || target == errParentDeadline
}

// controllableDeadline is a caller context without a wall-clock deadline of its
// own: the test fires Done only after the slow probe wrote its start marker.
// Because Deadline reports none, probeVersion's internal 5s timeout stays armed;
// the parent-deadline sentinel is therefore the only way to observe this path.
type controllableDeadline struct {
	done  chan struct{}
	fired atomic.Bool
}

func newControllableDeadline() *controllableDeadline {
	return &controllableDeadline{done: make(chan struct{})}
}

func (c *controllableDeadline) Deadline() (time.Time, bool) { return time.Time{}, false }
func (c *controllableDeadline) Done() <-chan struct{}       { return c.done }
func (c *controllableDeadline) Value(any) any               { return nil }

func (c *controllableDeadline) Err() error {
	if c.fired.Load() {
		return parentDeadlineError{}
	}
	return nil
}

func (c *controllableDeadline) fire() {
	if c.fired.CompareAndSwap(false, true) {
		close(c.done)
	}
}

// buildSlowProbe compiles the fixed long-running probe fixture for deterministic
// probeVersion cancellation and deadline tests. The fixture does not observe
// the parent context; it only writes a start marker and sleeps, so the stop must
// come from the product's CommandContext cancellation and surface as
// *exec.ExitError.
func buildSlowProbe(t *testing.T) string {
	t.Helper()
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if runtime.GOOS == "windows" {
		goBin += ".exe"
	}
	out := filepath.Join(t.TempDir(), "slow-probe.exe")
	cmd := exec.Command(goBin, "build", "-o", out, "./testdata/slowprobe")
	cmd.Env = os.Environ()
	if combined, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build slow probe: %v\n%s", err, combined)
	}
	return out
}

// startSlowProbe runs probeVersion in the background and returns its outcome.
func startSlowProbe(probe string, parent context.Context) <-chan error {
	result := make(chan error, 1)
	record := BuildRecord{
		SchemaVersion:    1,
		SourceRevision:   strings.Repeat("1", 40),
		SourceTreeSHA256: strings.Repeat("a", 64),
		GoVersion:        runtime.Version(),
		BinarySHA256:     strings.Repeat("b", 64),
		BinaryBytes:      1,
	}
	go func() { result <- probeVersion(parent, probe, record) }()
	return result
}

// waitForSlowProbeStart blocks until the fixture wrote "<executable>.started"
// (see testdata/slowprobe), so cancellation is requested only while the probe
// process is truly running. If probeVersion returns early, the test fails with
// its error instead of waiting out the start-marker deadline.
func waitForSlowProbeStart(t *testing.T, probe string, result <-chan error) {
	t.Helper()
	marker := probe + ".started"
	limit := time.Now().Add(30 * time.Second)
	for {
		if _, err := os.Stat(marker); err == nil {
			return
		}
		select {
		case err := <-result:
			t.Fatalf("probeVersion returned before the slow probe signalled start: %v", err)
		default:
		}
		if time.Now().After(limit) {
			t.Fatalf("slow probe never wrote its start marker %s", marker)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// assertProbeContextIdentity proves that a probe process killed because its
// parent context became done keeps all three identities: ErrProbeFailed, the
// context error (Canceled or DeadlineExceeded) and the inner *exec.ExitError.
func assertProbeContextIdentity(t *testing.T, err error, want error) {
	t.Helper()
	if !errors.Is(err, ErrProbeFailed) {
		t.Fatalf("probeVersion error = %v; want ErrProbeFailed identity", err)
	}
	if !errors.Is(err, want) {
		t.Fatalf("probeVersion error = %v; want context identity %v", err, want)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("probeVersion error = %v; want wrapped *exec.ExitError", err)
	}
}

func TestProbeVersionPreservesCanceledContextIdentity(t *testing.T) {
	probe := buildSlowProbe(t)
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	result := startSlowProbe(probe, parent)
	waitForSlowProbeStart(t, probe, result)
	cancel()
	err := <-result
	assertProbeContextIdentity(t, err, context.Canceled)
	if errors.Is(err, errParentDeadline) {
		t.Fatalf("cancel test error unexpectedly carries the parent-deadline sentinel: %v", err)
	}
}

func TestProbeVersionPreservesDeadlineContextIdentity(t *testing.T) {
	probe := buildSlowProbe(t)
	parent := newControllableDeadline()
	result := startSlowProbe(probe, parent)
	waitForSlowProbeStart(t, probe, result)
	parent.fire()
	err := <-result
	assertProbeContextIdentity(t, err, context.DeadlineExceeded)
	if !errors.Is(err, errParentDeadline) {
		t.Fatalf("deadline error = %v; want the parent-deadline sentinel (the internal 5s guard would not carry it)", err)
	}
}
