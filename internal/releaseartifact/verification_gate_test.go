// SPDX-License-Identifier: Apache-2.0

package releaseartifact_test

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/releaseartifact"
)

func gateSnapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	snapshot := map[string]string{}
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		snapshot[filepath.ToSlash(rel)] = shaHex(data)
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %s: %v", root, err)
	}
	return snapshot
}

func gateAssertSnapshotEqual(t *testing.T, label string, before, after map[string]string) {
	t.Helper()
	if len(before) != len(after) {
		t.Fatalf("%s: file count changed %d -> %d", label, len(before), len(after))
	}
	for path, digest := range before {
		if after[path] != digest {
			t.Fatalf("%s: file %s changed", label, path)
		}
	}
}

func gateReadActive(t *testing.T, root string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, "active.json"))
	if err != nil {
		t.Fatalf("read active.json: %v", err)
	}
	return string(data)
}

func TestStageRequiresQualifiedFixedVerificationBeforeAnyWrite(t *testing.T) {
	fxDir := fixtureDir(t)
	const taskA, taskB = "task-a", "task-b"
	fa := makeFixture(t, fxDir, taskA, helpers.probeA, revA, treeA, runtime.Version())
	fb := makeFixture(t, fxDir, taskB, helpers.probeB, revB, treeB, runtime.Version())
	keyA := fa.key.ManifestSHA256
	readErr := errors.New("synthetic fixed verification source read failure")
	cases := []struct {
		name      string
		setup     func(*testAuthority)
		want      error
		wantCause error
	}{
		{"missing", func(a *testAuthority) { delete(a.verifications, keyA) }, releaseartifact.ErrVerificationMissing, nil},
		{"read_failure", func(a *testAuthority) { a.verificationErrs[keyA] = readErr }, releaseartifact.ErrVerificationUnavailable, readErr},
		{"failed", func(a *testAuthority) {
			a.verifications[keyA] = testOutcomeResult(fa.key, taskA, m3verify.OutcomeFailed, true)
		}, releaseartifact.ErrVerificationNotPassed, nil},
		{"cancelled", func(a *testAuthority) {
			a.verifications[keyA] = testOutcomeResult(fa.key, taskA, m3verify.OutcomeCancelled, true)
		}, releaseartifact.ErrVerificationNotPassed, nil},
		{"timed_out", func(a *testAuthority) {
			a.verifications[keyA] = testOutcomeResult(fa.key, taskA, m3verify.OutcomeTimedOut, true)
		}, releaseartifact.ErrVerificationNotPassed, nil},
		{"not_run", func(a *testAuthority) {
			a.verifications[keyA] = testOutcomeResult(fa.key, taskA, m3verify.OutcomeNotRun, true)
		}, releaseartifact.ErrVerificationNotPassed, nil},
		{"unknown", func(a *testAuthority) {
			a.verifications[keyA] = testOutcomeResult(fa.key, taskA, m3verify.OutcomeUnknown, true)
		}, releaseartifact.ErrVerificationNotPassed, nil},
		{"stale_not_current", func(a *testAuthority) {
			a.verifications[keyA] = testOutcomeResult(fa.key, taskA, m3verify.OutcomePassed, false)
		}, releaseartifact.ErrVerificationNotPassed, nil},
		{"unresolved_entries", func(a *testAuthority) {
			result := testPassedResult(fa.key, taskA)
			result.Unresolved = []string{"cleanup-unresolved"}
			a.verifications[keyA] = result
		}, releaseartifact.ErrVerificationNotPassed, nil},
		{"passed_wrong_candidate_binding", func(a *testAuthority) {
			a.verifications[keyA] = testPassedResult(fb.key, taskB)
		}, releaseartifact.ErrVerificationDrift, nil},
		{"task_id_mismatch", func(a *testAuthority) {
			result := testPassedResult(fa.key, taskA)
			result.TaskID = "other-task"
			a.verifications[keyA] = result
		}, releaseartifact.ErrVerificationDrift, nil},
		{"missing_result_digest", func(a *testAuthority) {
			result := testPassedResult(fa.key, taskA)
			result.ResultSHA256 = ""
			a.verifications[keyA] = result
		}, releaseartifact.ErrVerificationMissing, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := newRoot(t)
			auth := authorityFor(fa, fb)
			tc.setup(auth)
			store := openStore(t, root, auth)
			_, err := store.Stage(context.Background(), fa.manifestPath, helpers.probeA)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Stage error = %v; want %v", err, tc.want)
			}
			if tc.wantCause != nil && !errors.Is(err, tc.wantCause) {
				t.Fatalf("Stage error = %v; want wrapped cause %v", err, tc.wantCause)
			}
			entries, readErr := os.ReadDir(root)
			if readErr != nil {
				t.Fatalf("read refused root: %v", readErr)
			}
			if len(entries) != 0 {
				t.Fatalf("refused Stage wrote %d root entries before verification passed: %v", len(entries), entries)
			}
		})
	}
}

func TestActivationRechecksVerificationAfterStageAndKeepsState(t *testing.T) {
	root := newRoot(t)
	fxDir := fixtureDir(t)
	const taskA, taskB = "task-a", "task-b"
	fa := makeFixture(t, fxDir, taskA, helpers.probeA, revA, treeA, runtime.Version())
	fb := makeFixture(t, fxDir, taskB, helpers.probeB, revB, treeB, runtime.Version())
	keyB := fb.key.ManifestSHA256
	auth := authorityFor(fa, fb)
	store := openStore(t, root, auth)
	ctx := context.Background()
	if _, err := store.Stage(ctx, fa.manifestPath, helpers.probeA); err != nil {
		t.Fatalf("Stage A: %v", err)
	}
	if _, err := store.Activate(ctx, fa.manifestPath); err != nil {
		t.Fatalf("Activate A: %v", err)
	}
	if _, err := store.Stage(ctx, fb.manifestPath, helpers.probeB); err != nil {
		t.Fatalf("Stage B: %v", err)
	}
	baselineActive := gateReadActive(t, root)
	baselineSnap := gateSnapshot(t, root)
	readErr := errors.New("synthetic activation verification read failure")
	cases := []struct {
		name      string
		setup     func()
		want      error
		wantCause error
	}{
		{"evidence_changed_to_failed", func() {
			auth.verifications[keyB] = testOutcomeResult(fb.key, taskB, m3verify.OutcomeFailed, true)
		}, releaseartifact.ErrVerificationNotPassed, nil},
		{"cancelled", func() {
			auth.verifications[keyB] = testOutcomeResult(fb.key, taskB, m3verify.OutcomeCancelled, true)
		}, releaseartifact.ErrVerificationNotPassed, nil},
		{"unknown", func() {
			auth.verifications[keyB] = testOutcomeResult(fb.key, taskB, m3verify.OutcomeUnknown, true)
		}, releaseartifact.ErrVerificationNotPassed, nil},
		{"stale_not_current", func() {
			auth.verifications[keyB] = testOutcomeResult(fb.key, taskB, m3verify.OutcomePassed, false)
		}, releaseartifact.ErrVerificationNotPassed, nil},
		{"wrong_candidate_binding", func() {
			auth.verifications[keyB] = testPassedResult(fa.key, taskA)
		}, releaseartifact.ErrVerificationDrift, nil},
		{"missing", func() { delete(auth.verifications, keyB) }, releaseartifact.ErrVerificationMissing, nil},
		{"read_failure", func() { auth.verificationErrs[keyB] = readErr }, releaseartifact.ErrVerificationUnavailable, readErr},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			auth.verifications[keyB] = fb.verification
			delete(auth.verificationErrs, keyB)
			tc.setup()
			_, err := store.Activate(ctx, fb.manifestPath)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Activate B error = %v; want %v", err, tc.want)
			}
			if tc.wantCause != nil && !errors.Is(err, tc.wantCause) {
				t.Fatalf("Activate B error = %v; want wrapped cause %v", err, tc.wantCause)
			}
			if got := gateReadActive(t, root); got != baselineActive {
				t.Fatal("refused activation changed active.json")
			}
			gateAssertSnapshotEqual(t, "refused activation "+tc.name, baselineSnap, gateSnapshot(t, root))
			state := assertActive(t, store, "slot-"+fa.build.BinarySHA256[:16])
			if state.Previous != nil {
				t.Fatalf("%s: refused activation changed previous: %+v", tc.name, state.Previous)
			}
		})
	}
	auth.verifications[keyB] = fb.verification
	delete(auth.verificationErrs, keyB)
	activated, err := store.Activate(ctx, fb.manifestPath)
	if err != nil {
		t.Fatalf("Activate B after restoring valid verification: %v", err)
	}
	state := assertActive(t, store, "slot-"+fb.build.BinarySHA256[:16])
	if activated.Previous == nil || state.Previous == nil || state.Previous.BinarySHA256 != fa.build.BinarySHA256 {
		t.Fatalf("Activate B did not retain A as previous: result=%+v state=%+v", activated, state)
	}

	// Emergency rollback restores the known-good previous slot even after the
	// current B evidence changes. Reactivating B still requires fresh evidence.
	auth.verifications[keyB] = testOutcomeResult(fb.key, taskB, m3verify.OutcomeFailed, true)
	rolled, err := store.Rollback(ctx)
	if err != nil || rolled.Active.BinarySHA256 != fa.build.BinarySHA256 || rolled.Previous != nil {
		t.Fatalf("Rollback with changed current evidence = (%+v, %v); want previous A", rolled, err)
	}
	stateAfterRollback := assertActive(t, store, "slot-"+fa.build.BinarySHA256[:16])
	if stateAfterRollback.Previous != nil {
		t.Fatalf("rollback retained previous unexpectedly: %+v", stateAfterRollback)
	}
	activeBefore := gateReadActive(t, root)
	snapBefore := gateSnapshot(t, root)
	if _, err := store.Activate(ctx, fb.manifestPath); !errors.Is(err, releaseartifact.ErrVerificationNotPassed) {
		t.Fatalf("reactivate B with failed evidence error = %v; want ErrVerificationNotPassed", err)
	}
	if got := gateReadActive(t, root); got != activeBefore {
		t.Fatal("reactivation refusal changed active.json")
	}
	gateAssertSnapshotEqual(t, "reactivation refusal", snapBefore, gateSnapshot(t, root))
}

func TestRollbackCannotIntroduceUnverifiedNewVersion(t *testing.T) {
	root := newRoot(t)
	fxDir := fixtureDir(t)
	const taskA, taskC = "task-a", "task-c"
	fa := makeFixture(t, fxDir, taskA, helpers.probeA, revA, treeA, runtime.Version())
	fc := makeFixture(t, fxDir, taskC, helpers.probeB, revB, treeB, runtime.Version())
	auth := authorityFor(fa, fc)
	delete(auth.verifications, fc.key.ManifestSHA256)
	store := openStore(t, root, auth)
	ctx := context.Background()
	if _, err := store.Stage(ctx, fa.manifestPath, helpers.probeA); err != nil {
		t.Fatalf("Stage A: %v", err)
	}
	if _, err := store.Activate(ctx, fa.manifestPath); err != nil {
		t.Fatalf("Activate A: %v", err)
	}
	activeBefore := gateReadActive(t, root)
	snapBefore := gateSnapshot(t, root)
	if _, err := store.Stage(ctx, fc.manifestPath, helpers.probeB); !errors.Is(err, releaseartifact.ErrVerificationMissing) {
		t.Fatalf("Stage unverified C error = %v; want ErrVerificationMissing", err)
	}
	if _, err := store.Activate(ctx, fc.manifestPath); !errors.Is(err, releaseartifact.ErrVerificationMissing) {
		t.Fatalf("Activate unverified C error = %v; want ErrVerificationMissing", err)
	}
	if _, err := store.Rollback(ctx); !errors.Is(err, releaseartifact.ErrNothingToRollback) {
		t.Fatalf("Rollback after refused C error = %v; want ErrNothingToRollback", err)
	}
	if got := gateReadActive(t, root); got != activeBefore {
		t.Fatal("refused unverified C/rollback changed active.json")
	}
	gateAssertSnapshotEqual(t, "unverified C cannot enter rollback history", snapBefore, gateSnapshot(t, root))
}
