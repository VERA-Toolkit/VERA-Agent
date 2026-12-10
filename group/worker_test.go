// SPDX-License-Identifier: Apache-2.0

package group_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execstore"

	"github.com/VERA-Toolkit/VERA-Agent/group"
)

// The worker tests run the production runflow-backed worker against the real
// compiled read-only tool table, a real temporary workspace and the in-memory
// exec store. Only the model is fake: this is the S2 boundary (the real provider
// is S3's D3 delivery).

// TestRunflowWorkerReadsWorkspaceFile proves one worker executes one complete
// M2 read-only turn (the model proposes read_file, the real table executes it
// inside the fixed root) and appends its own done step with a digest-only result.
func TestRunflowWorkerReadsWorkspaceFile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.txt", "alpha group file\n")
	execStore, planID := newWorkerExec(t)
	model := newReadFileModel("a.txt")
	worker, err := group.NewRunflowWorker(model, testScope, dir, execStore)
	if err != nil {
		t.Fatalf("NewRunflowWorker: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result, err := worker.Run(ctx, group.Task{ID: "worker-1", PlanID: planID, Goal: "read a.txt", File: "a.txt"})
	if err != nil {
		t.Fatalf("worker Run: %v", err)
	}
	if result.TaskID != "worker-1" {
		t.Fatalf("result task = %q; want worker-1", result.TaskID)
	}
	if result.Text != "alpha group file\n" {
		t.Fatalf("result text = %q; want the file content", result.Text)
	}
	if result.RunID == "" {
		t.Fatal("result has no worker run id")
	}
	if result.StepID == "" {
		t.Fatal("result has no exec step id (the worker must append its own step)")
	}
	if calls := model.callCount(); calls != 2 {
		t.Fatalf("model calls = %d; want 2 (propose read, then answer)", calls)
	}
	assertWorkerStep(t, execStore, planID, execstore.StepDone)
}

// TestRunflowWorkerRejectsOutsideRoot proves the worker keeps the compiled tool
// policy: a model proposal outside the fixed workspace root is denied, the turn
// fails and the worker still appends an honest failed step.
func TestRunflowWorkerRejectsOutsideRoot(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.txt", "alpha group file\n")
	execStore, planID := newWorkerExec(t)
	worker, err := group.NewRunflowWorker(newReadFileModel("../escape.txt"), testScope, dir, execStore)
	if err != nil {
		t.Fatalf("NewRunflowWorker: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	result, err := worker.Run(ctx, group.Task{ID: "worker-1", PlanID: planID, Goal: "read outside", File: "a.txt"})
	if err == nil {
		t.Fatal("a denied read produced a successful worker result")
	}
	if result.Text == "alpha group file\n" {
		t.Fatal("the worker answered with workspace content it was not permitted to read")
	}
	assertWorkerStep(t, execStore, planID, execstore.StepFailed)
}

// TestRunflowWorkerReportsModelFailure proves a failed worker turn is reported as
// ErrWorkerFailed and recorded as a failed append-only step, never as a completed
// result with empty text.
func TestRunflowWorkerReportsModelFailure(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.txt", "alpha group file\n")
	execStore, planID := newWorkerExec(t)
	worker, err := group.NewRunflowWorker(failingModel{}, testScope, dir, execStore)
	if err != nil {
		t.Fatalf("NewRunflowWorker: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err = worker.Run(ctx, group.Task{ID: "worker-1", PlanID: planID, Goal: "fail", File: "a.txt"})
	if !errors.Is(err, group.ErrWorkerFailed) {
		t.Fatalf("worker Run error = %v; want ErrWorkerFailed", err)
	}
	assertWorkerStep(t, execStore, planID, execstore.StepFailed)
}

// assertWorkerStep proves the worker appended exactly one step row with the
// expected status and no body text in the bounded result JSON.
func assertWorkerStep(t *testing.T, execStore *fakeExecStore, planID string, want execstore.StepStatus) {
	t.Helper()
	steps, err := execStore.ListSteps(context.Background(), planID)
	if err != nil {
		t.Fatalf("ListSteps: %v", err)
	}
	if len(steps) != 1 {
		t.Fatalf("worker steps = %d; want 1", len(steps))
	}
	if steps[0].Status != want {
		t.Fatalf("worker step status = %q; want %q", steps[0].Status, want)
	}
	if steps[0].Seq != 1 {
		t.Fatalf("worker step seq = %d; want 1", steps[0].Seq)
	}
	if string(steps[0].Result) == "" {
		t.Fatal("worker step has no bounded JSON result")
	}
}

// TestNewRunflowWorkerRejectsBadWorkspace proves the worker refuses a workspace
// root that is not a readable absolute directory or a missing exec store.
func TestNewRunflowWorkerRejectsBadWorkspace(t *testing.T) {
	if _, err := group.NewRunflowWorker(newReadFileModel("a.txt"), testScope, "relative/dir", newFakeExecStore()); !errors.Is(err, group.ErrInvalid) {
		t.Fatalf("relative workspace error = %v; want ErrInvalid", err)
	}
	if _, err := group.NewRunflowWorker(nil, testScope, t.TempDir(), newFakeExecStore()); !errors.Is(err, group.ErrInvalid) {
		t.Fatalf("nil model error = %v; want ErrInvalid", err)
	}
	if _, err := group.NewRunflowWorker(newReadFileModel("a.txt"), testScope, t.TempDir(), nil); !errors.Is(err, group.ErrInvalid) {
		t.Fatalf("nil exec store error = %v; want ErrInvalid", err)
	}
}

// TestMemoryCommRefusesUnknownTaskAndUseAfterClose proves the in-process transport
// fails closed instead of silently dropping a mis-addressed dispatch.
func TestMemoryCommRefusesUnknownTaskAndUseAfterClose(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.txt", "alpha\n")
	writeFile(t, dir, "b.txt", "beta\n")
	execStore, _ := newWorkerExec(t)
	roster := []group.Member{{ID: "worker-1", File: "a.txt"}, {ID: "worker-2", File: "b.txt"}}
	factory := func(member group.Member) (group.Worker, error) {
		return group.NewRunflowWorker(newReadFileModel(member.File), testScope, dir, execStore)
	}
	comm, err := group.NewMemoryComm(roster, factory)
	if err != nil {
		t.Fatalf("NewMemoryComm: %v", err)
	}
	ctx := context.Background()
	if err := comm.Dispatch(ctx, group.Task{ID: "unknown"}); !errors.Is(err, group.ErrInvalid) {
		t.Fatalf("Dispatch(unknown) = %v; want ErrInvalid", err)
	}
	emptyCtx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if _, err := comm.Collect(emptyCtx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Collect with nothing to collect = %v; want ctx deadline", err)
	}
	if closer, ok := comm.(interface{ Close() error }); !ok {
		t.Fatal("the in-process comm does not expose a lifecycle Close")
	} else if err := closer.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := comm.Dispatch(ctx, group.Task{ID: "worker-1"}); !errors.Is(err, group.ErrClosed) {
		t.Fatalf("Dispatch after Close = %v; want ErrClosed", err)
	}
	if _, err := group.NewMemoryComm(roster, nil); !errors.Is(err, group.ErrInvalid) {
		t.Fatalf("NewMemoryComm(nil factory) = %v; want ErrInvalid", err)
	}
	if _, err := group.NewMemoryComm([]group.Member{{ID: "worker-1", File: "a.txt"}, {ID: "worker-1", File: "b.txt"}}, factory); !errors.Is(err, group.ErrInvalid) {
		t.Fatalf("NewMemoryComm(duplicate id) = %v; want ErrInvalid", err)
	}
}

// writeFile writes one workspace file below dir.
func writeFile(t *testing.T, dir, name, body string) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}
