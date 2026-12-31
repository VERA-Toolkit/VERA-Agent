// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/buildartifact"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/releaseartifact"
	"github.com/VERA-Toolkit/VERA-Agent/internal/releaseconsume"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Agent/runtime/controlledchange"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

const (
	releaseChainScope = sessioninput.Scope("test-scope:non-human-fixture")
	releaseChainActor = "test-double:non-human-release-chain"
)

func releaseChainSHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func releaseChainMustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

func releaseChainWriteFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("create dir for %s: %v", path, err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func releaseChainWriteJSON(t *testing.T, path string, value any) {
	t.Helper()
	raw, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		t.Fatalf("encode %s: %v", path, err)
	}
	releaseChainWriteFile(t, path, append(raw, '\n'))
}

func releaseChainReadJSON(t *testing.T, path string, target any) {
	t.Helper()
	if err := json.Unmarshal(releaseChainMustRead(t, path), target); err != nil {
		t.Fatalf("decode %s: %v", path, err)
	}
}

func releaseChainExpectedVersion(record releaseartifact.BuildRecord) string {
	return "program=vera-agent-dev\n" +
		"go=" + record.GoVersion + "\n" +
		"source_revision=" + record.SourceRevision + "\n" +
		"source_tree_sha256=" + record.SourceTreeSHA256 + "\n"
}

type releaseChainReview struct {
	record  m3review.Record
	binding controlledchange.ReviewBinding
}

// releaseChainMakeReview builds an explicitly synthetic, non-human accept and
// module binding for the exact candidate manifest. It is test-only evidence
// that exercises the existing release predicate; it is never a human review
// and is never part of product code.
func releaseChainMakeReview(t *testing.T, manifestRaw []byte, key m3workspace.CandidateKey, taskID string) releaseChainReview {
	t.Helper()
	evidenceDigest := "sha256:" + releaseChainSHA256([]byte("non-human-evidence-view-"+taskID))
	var evidence []m3review.EvidenceRef
	var boundRefs []journal.EvidenceRef
	for _, kind := range m3review.EvidenceKinds() {
		classDigest := "sha256:" + releaseChainSHA256([]byte("non-human-class-"+taskID+"-"+string(kind)))
		content, err := json.Marshal(struct {
			Class          string                   `json:"class"`
			Status         string                   `json:"status"`
			Digest         string                   `json:"digest,omitempty"`
			Candidate      m3workspace.CandidateKey `json:"candidate"`
			EvidenceSHA256 string                   `json:"evidence_sha256"`
		}{string(kind), "present", classDigest, key, evidenceDigest})
		if err != nil {
			t.Fatalf("encode synthetic class %s: %v", kind, err)
		}
		ref := "controlledchange/evidence/" + taskID + "/" + string(kind) + "/" + classDigest
		evidence = append(evidence, m3review.EvidenceRef{Kind: kind, Ref: ref, Content: string(content)})
		boundRefs = append(boundRefs, journal.EvidenceRef{Kind: contracts.EvidenceKind(string(kind)), Ref: ref, SHA256: releaseChainSHA256(content)})
	}
	record, err := m3review.NewRecord(m3review.CreateRequest{
		OperationID: "op-" + taskID, CandidateManifest: manifestRaw, Evidence: evidence,
		Decision: m3review.DecisionAccept, Reason: "test-only fixture; not a human decision", Actor: releaseChainActor,
	}, time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatalf("create synthetic non-human review for %s: %v", taskID, err)
	}
	binding := controlledchange.ReviewBinding{
		SchemaVersion: controlledchange.SchemaVersion, TaskID: taskID, Generation: 1,
		OperationID: record.OperationID, DecisionID: record.DecisionID, Candidate: record.Candidate,
		Decision: record.Decision, RecordSHA256: record.RecordSHA256,
		EvidenceSHA256: evidenceDigest, Bound: true, RecordedAt: record.DecidedAt, EvidenceRefs: boundRefs,
	}
	return releaseChainReview{record: record, binding: binding}
}

// releaseChainAuthority is the explicit non-human, non-authoritative test
// injection for the existing release state machine. ReviewDecision returns the
// synthetic module-bound fixture; BuildRecord returns the real record measured
// by buildartifact.Produce. It is never wired into production.
type releaseChainAuthority struct {
	reviews          map[string]releaseChainReview
	builds           map[string]releaseartifact.BuildRecord
	verifications    map[string]m3verify.Result
	verificationErrs map[string]error
}

func (a *releaseChainAuthority) ReviewDecision(_ context.Context, key m3workspace.CandidateKey) (releaseartifact.ReviewSource, error) {
	review, ok := a.reviews[key.ManifestSHA256]
	if !ok {
		return releaseartifact.ReviewSource{}, errors.New("test authority: no synthetic review fixture for candidate")
	}
	return releaseartifact.ReviewSource{Scope: releaseChainScope, Record: review.record, Binding: review.binding}, nil
}

func (a *releaseChainAuthority) BuildRecord(_ context.Context, key m3workspace.CandidateKey) (releaseartifact.BuildRecord, error) {
	record, ok := a.builds[key.ManifestSHA256]
	if !ok {
		return releaseartifact.BuildRecord{}, errors.New("test authority: no real build record for candidate")
	}
	return record, nil
}

func (a *releaseChainAuthority) FixedVerification(_ context.Context, key m3workspace.CandidateKey) (m3verify.Result, error) {
	if err, ok := a.verificationErrs[key.ManifestSHA256]; ok {
		return m3verify.Result{}, err
	}
	result, ok := a.verifications[key.ManifestSHA256]
	if !ok {
		return m3verify.Result{}, nil
	}
	return result, nil
}

// releaseChainPassedResult is an explicitly synthetic non-human passed fixed
// verification result bound to one exact candidate key. It is used only by
// local tests for offline fixture candidates (and never by production code).
func releaseChainPassedResult(key m3workspace.CandidateKey, taskID string) m3verify.Result {
	return releaseChainOutcomeResult(key, taskID, m3verify.OutcomePassed, true)
}

func releaseChainOutcomeResult(key m3workspace.CandidateKey, taskID string, outcome m3verify.Outcome, stillCurrent bool) m3verify.Result {
	return m3verify.Result{
		SchemaVersion: 1, TaskID: taskID, Candidate: key, AttemptID: "test-attempt-" + taskID,
		Outcome: outcome, Unresolved: []string{}, CandidateStillCurrent: stillCurrent,
		ResultSHA256: "sha256:" + releaseChainSHA256([]byte("test-result-"+taskID+"-"+string(outcome))),
	}
}

type releaseChainConsumerSpec struct {
	ReleaseRoot        string                             `json:"release_root"`
	EvidenceByManifest map[string]releaseconsume.Evidence `json:"evidence_by_manifest"`
}

type releaseChainConsumerOutcome struct {
	OK      bool                   `json:"ok"`
	Result  *releaseconsume.Result `json:"result,omitempty"`
	Error   string                 `json:"error,omitempty"`
	Classes []string               `json:"classes,omitempty"`
}

var releaseChainErrorClasses = []struct {
	name string
	err  error
}{
	{"ErrInvalidInput", releaseconsume.ErrInvalidInput},
	{"ErrNoActiveSlot", releaseconsume.ErrNoActiveSlot},
	{"ErrEvidenceMissing", releaseconsume.ErrEvidenceMissing},
	{"ErrSlotUnavailable", releaseconsume.ErrSlotUnavailable},
	{"ErrActiveMismatch", releaseconsume.ErrActiveMismatch},
	{"ErrReleaseRootInvalid", releaseartifact.ErrReleaseRootInvalid},
	{"ErrRootNotIsolated", releaseartifact.ErrRootNotIsolated},
	{"ErrStateInvalid", releaseartifact.ErrStateInvalid},
	{"ErrRecordMissing", buildartifact.ErrRecordMissing},
	{"ErrRecordInvalid", buildartifact.ErrRecordInvalid},
	{"ErrArtifactMismatch", buildartifact.ErrArtifactMismatch},
	{"ErrTreeMismatch", buildartifact.ErrTreeMismatch},
	{"ErrManifestInvalid", buildartifact.ErrManifestInvalid},
}

func releaseChainClassify(err error) []string {
	classes := []string{}
	for _, candidate := range releaseChainErrorClasses {
		if errors.Is(err, candidate.err) {
			classes = append(classes, candidate.name)
		}
	}
	return classes
}

// TestReleaseChainConsumerHelper is the fresh-process entry point. It only
// calls releaseconsume.Resolve and reports one JSON outcome. It never starts a
// service, executes an artifact, or writes the release root.
func TestReleaseChainConsumerHelper(t *testing.T) {
	if os.Getenv("RELEASE_CHAIN_CONSUMER_HELPER") != "1" {
		return
	}
	var spec releaseChainConsumerSpec
	if err := json.Unmarshal(releaseChainMustRead(t, os.Getenv("RELEASE_CHAIN_CONSUMER_SPEC")), &spec); err != nil {
		fmt.Fprintln(os.Stdout, `{"ok":false,"error":"helper cannot read or decode spec"}`)
		os.Exit(3)
	}
	result, err := releaseconsume.Resolve(releaseconsume.Options{ReleaseRoot: spec.ReleaseRoot, EvidenceByManifest: spec.EvidenceByManifest})
	if err != nil {
		encoded, _ := json.Marshal(releaseChainConsumerOutcome{OK: false, Error: err.Error(), Classes: releaseChainClassify(err)})
		fmt.Fprintln(os.Stdout, string(encoded))
		os.Exit(2)
	}
	encoded, _ := json.Marshal(releaseChainConsumerOutcome{OK: true, Result: &result})
	fmt.Fprintln(os.Stdout, string(encoded))
	os.Exit(0)
}

func releaseChainRunConsumer(t *testing.T, root string, evidence map[string]releaseconsume.Evidence, specPath string) (releaseChainConsumerOutcome, error) {
	t.Helper()
	specRaw, err := json.Marshal(releaseChainConsumerSpec{ReleaseRoot: root, EvidenceByManifest: evidence})
	if err != nil {
		t.Fatal(err)
	}
	releaseChainWriteFile(t, specPath, specRaw)
	cmd := exec.Command(os.Args[0], "-test.run=^TestReleaseChainConsumerHelper$", "-test.v=false")
	cmd.Env = append(os.Environ(), "RELEASE_CHAIN_CONSUMER_HELPER=1", "RELEASE_CHAIN_CONSUMER_SPEC="+specPath)
	out, runErr := cmd.Output()
	var outcome releaseChainConsumerOutcome
	if decodeErr := json.Unmarshal(bytes.TrimSpace(out), &outcome); decodeErr != nil {
		if runErr != nil {
			return outcome, fmt.Errorf("consumer helper failed without JSON: %v; output=%q", runErr, out)
		}
		return outcome, fmt.Errorf("consumer helper output is not JSON: %q", out)
	}
	if runErr == nil && !outcome.OK {
		return outcome, errors.New("consumer helper exited 0 without ok result")
	}
	if runErr != nil && outcome.OK {
		return outcome, fmt.Errorf("consumer helper reported ok but exited: %v", runErr)
	}
	return outcome, runErr
}

func releaseChainSnapshot(t *testing.T, root string) map[string]string {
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
		snapshot[filepath.ToSlash(rel)] = releaseChainSHA256(data)
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %s: %v", root, err)
	}
	return snapshot
}

func releaseChainAssertSnapshotEqual(t *testing.T, label string, before, after map[string]string) {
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

func releaseChainTail(data []byte, limit int) string {
	text := strings.TrimSpace(string(data))
	if len(text) <= limit {
		return text
	}
	return text[len(text)-limit:]
}
