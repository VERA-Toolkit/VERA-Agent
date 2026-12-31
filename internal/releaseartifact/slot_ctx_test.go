// SPDX-License-Identifier: Apache-2.0

package releaseartifact_test

import (
	"context"
	"errors"
	"runtime"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/releaseartifact"
)

// TestStageExistingSlotHonorsCallerContext pins the idempotent-slot branch of
// Stage to the caller's context. Before the fix verifySlotMatches probed the
// existing slot with context.Background(), so a cancelled Stage still ran the
// -version probe and returned success. With the caller context threaded through,
// the probe fails with the preserved context identity and Stage refuses.
func TestStageExistingSlotHonorsCallerContext(t *testing.T) {
	root := newRoot(t)
	fxDir := fixtureDir(t)
	fa := makeFixture(t, fxDir, "task-a", helpers.probeA, revA, treeA, runtime.Version())
	store := openStore(t, root, authorityFor(fa))
	created, err := store.Stage(context.Background(), fa.manifestPath, helpers.probeA)
	if err != nil {
		t.Fatalf("Stage A: %v", err)
	}
	if !created.Created {
		t.Fatal("first Stage did not create the slot")
	}

	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = store.Stage(cancelled, fa.manifestPath, helpers.probeA)
	if err == nil {
		t.Fatal("Stage on an existing slot succeeded with a cancelled caller context; want context error")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Stage error = %v; want preserved context.Canceled identity", err)
	}
	if !errors.Is(err, releaseartifact.ErrProbeFailed) {
		t.Fatalf("Stage error = %v; want ErrProbeFailed identity", err)
	}
}
