// SPDX-License-Identifier: Apache-2.0

package releaseauthority

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/buildartifact"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/releaseartifact"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/runtime/controlledchange"
)

type fakeBackend struct {
	decision        m3review.Record
	decisionFound   bool
	binding         controlledchange.ReviewBinding
	bindingFound    bool
	result          m3verify.Result
	resultFound     bool
	decisionErr     error
	bindingErr      error
	verificationErr error
	gotScope        sessioninput.Scope
	gotTaskID       string
	gotManifest     string
	gotDecisionID   string
}

func (f *fakeBackend) LatestDecisionByCandidate(_ context.Context, scope sessioninput.Scope, taskID, manifestSHA256 string) (m3review.Record, bool, error) {
	f.gotScope, f.gotTaskID, f.gotManifest = scope, taskID, manifestSHA256
	return f.decision, f.decisionFound, f.decisionErr
}

func (f *fakeBackend) TestFixtureReviewBindingForDecision(_ context.Context, scope sessioninput.Scope, decisionID string) (controlledchange.ReviewBinding, bool, error) {
	f.gotScope, f.gotDecisionID = scope, decisionID
	return f.binding, f.bindingFound, f.bindingErr
}

func (f *fakeBackend) TestFixtureLatestFixedVerification(_ context.Context, scope sessioninput.Scope, taskID string) (m3verify.Result, bool, error) {
	f.gotScope, f.gotTaskID = scope, taskID
	return f.result, f.resultFound, f.verificationErr
}

func testRecordFor(manifest string) releaseartifact.BuildRecord {
	return releaseartifact.BuildRecord{
		SchemaVersion: 1, CandidateManifestSHA256: manifest,
		SourceRevision: strings.Repeat("1", 40), SourceTreeSHA256: strings.Repeat("a", 64),
		GoVersion: "go1.27.5", BinarySHA256: strings.Repeat("b", 64), BinaryBytes: 12345,
	}
}

func writeRecordFile(t *testing.T, dir string, record releaseartifact.BuildRecord) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	raw, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, buildartifact.RecordFileName)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func keyFor(manifest string) m3workspace.CandidateKey {
	return m3workspace.CandidateKey{TaskID: "task-1", ManifestSHA256: manifest}
}

func TestNewValidatesDurableConfig(t *testing.T) {
	scope := sessioninput.Scope("synthetic-scope")
	abs := filepath.Join(t.TempDir(), "build-record.json")
	cases := []struct {
		name string
		cfg  Config
	}{
		{"nil pool", Config{Scope: scope, BuildRecords: []string{abs}}},
		{"empty scope", Config{Pool: newTestPool(t), BuildRecords: []string{abs}}},
		{"no build records", Config{Pool: newTestPool(t), Scope: scope}},
		{"relative build record", Config{Pool: newTestPool(t), Scope: scope, BuildRecords: []string{"relative/record.json"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.cfg); !errors.Is(err, ErrConfigInvalid) {
				t.Fatalf("New(%s) err = %v; want ErrConfigInvalid", tc.name, err)
			}
		})
	}
}

// newTestPool returns a non-nil, disconnected pgstore.Pool. New performs no
// I/O, so these configuration-only tests never dial the database.
func newTestPool(t *testing.T) *pgstore.Pool {
	t.Helper()
	pool, err := pgstore.NewPool("postgres://config_only:config_only@127.0.0.1:1/durable_config_only?sslmode=disable")
	if err != nil {
		t.Fatalf("pgstore.NewPool: %v", err)
	}
	return pool
}

func TestBuildRecordResolutionFailsClosed(t *testing.T) {
	manifestA := strings.Repeat("a", 64)
	manifestB := strings.Repeat("b", 64)
	dir := t.TempDir()
	recordA := testRecordFor(manifestA)
	recordB := testRecordFor(manifestB)
	dirA := filepath.Join(dir, "records-a")
	dirB := filepath.Join(dir, "records-b")
	writeRecordFile(t, dirA, recordA)
	writeRecordFile(t, dirB, recordB)

	auth := &Authority{scope: sessioninput.Scope("scope"), backend: &fakeBackend{}, recordSources: []string{dirA, dirB}}
	got, err := auth.BuildRecord(context.Background(), keyFor(manifestA))
	if err != nil || got != recordA {
		t.Fatalf("BuildRecord(A) = (%+v, %v); want record A", got, err)
	}
	if _, err := auth.BuildRecord(context.Background(), keyFor(strings.Repeat("c", 64))); !errors.Is(err, ErrBuildRecordMissing) {
		t.Fatalf("BuildRecord(no match) err = %v; want ErrBuildRecordMissing", err)
	}

	// The same configured record may be reached through a file path and a
	// directory; identical duplicates are the same record, not ambiguity.
	dup := &Authority{recordSources: []string{filepath.Join(dirA, buildartifact.RecordFileName), dirA}}
	if got, err := dup.BuildRecord(context.Background(), keyFor(manifestA)); err != nil || got != recordA {
		t.Fatalf("BuildRecord(identical duplicate) = (%+v, %v); want record A", got, err)
	}

	// Two distinct records claiming the same candidate are refused.
	otherA := recordA
	otherA.BinaryBytes = 999
	otherDir := filepath.Join(dir, "records-a-other")
	writeRecordFile(t, otherDir, otherA)
	amb := &Authority{recordSources: []string{dirA, otherDir}}
	if _, err := amb.BuildRecord(context.Background(), keyFor(manifestA)); !errors.Is(err, ErrBuildRecordAmbiguous) {
		t.Fatalf("BuildRecord(ambiguous) err = %v; want ErrBuildRecordAmbiguous", err)
	}

	// A configured source that is missing or corrupt refuses every candidate
	// instead of silently being ignored.
	missing := &Authority{recordSources: []string{filepath.Join(dir, "missing-dir")}}
	if _, err := missing.BuildRecord(context.Background(), keyFor(manifestA)); !errors.Is(err, ErrBuildRecordSource) {
		t.Fatalf("BuildRecord(missing source) err = %v; want ErrBuildRecordSource", err)
	}
	corruptDir := filepath.Join(dir, "records-corrupt")
	if err := os.MkdirAll(corruptDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(corruptDir, buildartifact.RecordFileName), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	corrupt := &Authority{recordSources: []string{corruptDir}}
	if _, err := corrupt.BuildRecord(context.Background(), keyFor(manifestA)); !errors.Is(err, ErrBuildRecordSource) {
		t.Fatalf("BuildRecord(corrupt source) err = %v; want ErrBuildRecordSource", err)
	}
}

func TestReviewDecisionAndVerificationMapping(t *testing.T) {
	scope := sessioninput.Scope("trusted-scope")
	record := m3review.Record{DecisionID: "decision-1", Candidate: m3workspace.CandidateKey{TaskID: "task-1", ManifestSHA256: strings.Repeat("a", 64)}}
	binding := controlledchange.ReviewBinding{DecisionID: "decision-1", Bound: true}
	fake := &fakeBackend{decision: record, decisionFound: true, binding: binding, bindingFound: true}
	auth := &Authority{scope: scope, backend: fake}
	key := record.Candidate

	source, err := auth.ReviewDecision(context.Background(), key)
	if err != nil {
		t.Fatalf("ReviewDecision: %v", err)
	}
	if source.Scope != scope || source.Record.DecisionID != "decision-1" || source.Binding.DecisionID != "decision-1" {
		t.Fatalf("ReviewDecision source = %+v", source)
	}
	if fake.gotScope != scope || fake.gotTaskID != key.TaskID || fake.gotManifest != key.ManifestSHA256 || fake.gotDecisionID != "decision-1" {
		t.Fatalf("backend arguments = scope=%q task=%q manifest=%q decision=%q", fake.gotScope, fake.gotTaskID, fake.gotManifest, fake.gotDecisionID)
	}

	noDecision := &Authority{scope: scope, backend: &fakeBackend{}}
	if _, err := noDecision.ReviewDecision(context.Background(), key); !errors.Is(err, ErrReviewMissing) {
		t.Fatalf("ReviewDecision(no decision) err = %v; want ErrReviewMissing", err)
	}
	noBinding := &Authority{scope: scope, backend: &fakeBackend{decision: record, decisionFound: true}}
	if _, err := noBinding.ReviewDecision(context.Background(), key); !errors.Is(err, ErrBindingMissing) {
		t.Fatalf("ReviewDecision(no binding) err = %v; want ErrBindingMissing", err)
	}
	if _, err := noDecision.ReviewDecision(context.Background(), m3workspace.CandidateKey{}); !errors.Is(err, ErrReviewMissing) {
		t.Fatalf("ReviewDecision(zero key) err = %v; want ErrReviewMissing", err)
	}

	passed := m3verify.Result{TaskID: "task-1", Candidate: key, Outcome: m3verify.OutcomePassed, ResultSHA256: "sha256:x"}
	withResult := &Authority{scope: scope, backend: &fakeBackend{result: passed, resultFound: true}}
	got, err := withResult.FixedVerification(context.Background(), key)
	if err != nil || got.ResultSHA256 != passed.ResultSHA256 {
		t.Fatalf("FixedVerification = (%+v, %v); want recorded result", got, err)
	}
	empty := &Authority{scope: scope, backend: &fakeBackend{}}
	got, err = empty.FixedVerification(context.Background(), key)
	if err != nil || got.ResultSHA256 != "" {
		t.Fatalf("FixedVerification(missing) = (%+v, %v); want zero result and nil error", got, err)
	}
	readErr := errors.New("read failed")
	failing := &Authority{scope: scope, backend: &fakeBackend{verificationErr: readErr}}
	if _, err := failing.FixedVerification(context.Background(), key); !errors.Is(err, readErr) {
		t.Fatalf("FixedVerification(read error) err = %v; want wrapped read failure", err)
	}
}
