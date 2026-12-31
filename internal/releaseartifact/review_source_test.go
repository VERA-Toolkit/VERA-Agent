// SPDX-License-Identifier: Apache-2.0

package releaseartifact_test

import (
	"context"
	"errors"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
	"github.com/VERA-Toolkit/VERA-Agent/internal/releaseartifact"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Agent/runtime/controlledchange"
)

// TestOpenRefusesMissingTrustedScope proves the review scope must be injected
// independently of the candidate, the review record and the returned source:
// an absent or blank scope is refused before the root is touched.
func TestOpenRefusesMissingTrustedScope(t *testing.T) {
	root := newRoot(t)
	for _, scope := range []sessioninput.Scope{"", "   "} {
		if _, err := releaseartifact.Open(root, &testAuthority{}, scope); !errors.Is(err, releaseartifact.ErrTrustedScopeRequired) {
			t.Fatalf("Open(scope=%q) error = %v; want ErrTrustedScopeRequired", scope, err)
		}
		if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
			t.Fatalf("missing-scope refusal touched root: entries=%v err=%v", entries, err)
		}
	}
}

// TestStageRefusesUntrustedReviewSourcesBeforeAnyWrite covers the review-source
// acceptance predicate at the Stage seam: only an accept bound to the exact
// candidate by a consistent controlled-change module binding, read under the
// independently injected trusted scope, can reach the slot write. Every other
// source is refused and the root stays empty.
func TestStageRefusesUntrustedReviewSourcesBeforeAnyWrite(t *testing.T) {
	cases := []struct {
		name    string
		prepare func(t *testing.T, auth *testAuthority, fa, fb fixture)
		want    error
	}{
		{"legacy caller without module binding", func(_ *testing.T, auth *testAuthority, fa, _ fixture) {
			delete(auth.bindings, fa.key.ManifestSHA256)
		}, releaseartifact.ErrReviewBindingInvalid},
		{"zero module binding", func(_ *testing.T, auth *testAuthority, fa, _ fixture) {
			auth.bindings[fa.key.ManifestSHA256] = controlledchange.ReviewBinding{}
		}, releaseartifact.ErrReviewBindingInvalid},
		{"module binding of another candidate", func(_ *testing.T, auth *testAuthority, fa, fb fixture) {
			auth.bindings[fa.key.ManifestSHA256] = fb.binding
		}, releaseartifact.ErrReviewBindingInvalid},
		{"wrong trusted scope", func(_ *testing.T, auth *testAuthority, fa, _ fixture) {
			auth.scopes[fa.key.ManifestSHA256] = sessioninput.Scope("test-scope:other")
		}, releaseartifact.ErrReviewScopeMismatch},
		{"missing decision", func(_ *testing.T, auth *testAuthority, fa, _ fixture) {
			delete(auth.decisions, fa.key.ManifestSHA256)
			delete(auth.bindings, fa.key.ManifestSHA256)
		}, releaseartifact.ErrDecisionNotAccepted},
		{"rejected decision", func(t *testing.T, auth *testAuthority, fa, _ fixture) {
			reject, err := m3review.NewRecord(m3review.CreateRequest{
				OperationID: "op-reject-fixture", CandidateManifest: fa.manifest, Evidence: nil,
				Decision: m3review.DecisionReject, Reason: "non-human fixture rejection", Actor: testActor,
			}, time.Date(2026, 12, 24, 0, 0, 0, 0, time.UTC))
			if err != nil {
				t.Fatalf("make reject fixture: %v", err)
			}
			auth.decisions[fa.key.ManifestSHA256] = reject
		}, releaseartifact.ErrDecisionNotAccepted},
		{"drift to an older candidate", func(_ *testing.T, auth *testAuthority, fa, fb fixture) {
			auth.decisions[fa.key.ManifestSHA256] = fb.record
		}, releaseartifact.ErrDecisionDrift},
		{"tampered binding evidence digest", func(_ *testing.T, auth *testAuthority, fa, _ fixture) {
			binding := auth.bindings[fa.key.ManifestSHA256]
			binding.EvidenceSHA256 = "sha256:" + strings.Repeat("0", 64)
			auth.bindings[fa.key.ManifestSHA256] = binding
		}, releaseartifact.ErrReviewBindingInvalid},
		{"tampered binding evidence ref digest", func(_ *testing.T, auth *testAuthority, fa, _ fixture) {
			binding := auth.bindings[fa.key.ManifestSHA256]
			refs := append([]journal.EvidenceRef(nil), binding.EvidenceRefs...)
			refs[0].SHA256 = strings.Repeat("0", 64)
			binding.EvidenceRefs = refs
			auth.bindings[fa.key.ManifestSHA256] = binding
		}, releaseartifact.ErrReviewBindingInvalid},
		{"tampered binding record digest", func(_ *testing.T, auth *testAuthority, fa, _ fixture) {
			binding := auth.bindings[fa.key.ManifestSHA256]
			binding.RecordSHA256 = "sha256:" + strings.Repeat("0", 64)
			auth.bindings[fa.key.ManifestSHA256] = binding
		}, releaseartifact.ErrReviewBindingInvalid},
		{"binding records a rejection", func(_ *testing.T, auth *testAuthority, fa, _ fixture) {
			binding := auth.bindings[fa.key.ManifestSHA256]
			binding.Decision = m3review.DecisionReject
			auth.bindings[fa.key.ManifestSHA256] = binding
		}, releaseartifact.ErrReviewBindingInvalid},
		{"binding records another candidate", func(_ *testing.T, auth *testAuthority, fa, fb fixture) {
			binding := auth.bindings[fa.key.ManifestSHA256]
			binding.Candidate = fb.key
			auth.bindings[fa.key.ManifestSHA256] = binding
		}, releaseartifact.ErrReviewBindingInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := newRoot(t)
			fxDir := fixtureDir(t)
			fa := makeFixture(t, fxDir, "task-a", helpers.probeA, revA, treeA, runtime.Version())
			fb := makeFixture(t, fxDir, "task-b", helpers.probeB, revB, treeB, runtime.Version())
			auth := authorityFor(fa, fb)
			tc.prepare(t, auth, fa, fb)
			store := openStore(t, root, auth)
			if _, err := store.Stage(context.Background(), fa.manifestPath, helpers.probeA); !errors.Is(err, tc.want) {
				t.Fatalf("Stage error = %v; want %v", err, tc.want)
			}
			if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
				t.Fatalf("refused Stage touched root: entries=%v err=%v", entries, err)
			}
		})
	}
}

// TestActivationRefusesReviewSourceMismatchAndKeepsActiveSlot checks that a
// staged B slot cannot become active when the review source is legacy-unbound,
// from another trusted scope, or has inconsistent record/evidence digests.
func TestActivationRefusesReviewSourceMismatchAndKeepsActiveSlot(t *testing.T) {
	cases := []struct {
		name    string
		prepare func(auth *testAuthority, fb fixture)
		want    error
	}{
		{"legacy caller without module binding", func(auth *testAuthority, fb fixture) {
			delete(auth.bindings, fb.key.ManifestSHA256)
		}, releaseartifact.ErrReviewBindingInvalid},
		{"wrong trusted scope", func(auth *testAuthority, fb fixture) {
			auth.scopes[fb.key.ManifestSHA256] = sessioninput.Scope("test-scope:other")
		}, releaseartifact.ErrReviewScopeMismatch},
		{"tampered binding evidence digest", func(auth *testAuthority, fb fixture) {
			binding := auth.bindings[fb.key.ManifestSHA256]
			binding.EvidenceSHA256 = "sha256:" + strings.Repeat("f", 64)
			auth.bindings[fb.key.ManifestSHA256] = binding
		}, releaseartifact.ErrReviewBindingInvalid},
		{"tampered binding evidence ref", func(auth *testAuthority, fb fixture) {
			binding := auth.bindings[fb.key.ManifestSHA256]
			refs := append([]journal.EvidenceRef(nil), binding.EvidenceRefs...)
			refs[0].Ref = "controlledchange/evidence/other"
			binding.EvidenceRefs = refs
			auth.bindings[fb.key.ManifestSHA256] = binding
		}, releaseartifact.ErrReviewBindingInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, fxDir, auth, _, store := prepareActiveA(t)
			activeA := stateActive(t, store).Active.SlotID
			fb := makeFixture(t, fxDir, "task-b", helpers.probeB, revB, treeB, runtime.Version())
			auth.trust(fb)
			if _, err := store.Stage(context.Background(), fb.manifestPath, helpers.probeB); err != nil {
				t.Fatalf("Stage B: %v", err)
			}
			tc.prepare(auth, fb)
			if _, err := store.Activate(context.Background(), fb.manifestPath); !errors.Is(err, tc.want) {
				t.Fatalf("Activate B error = %v; want %v", err, tc.want)
			}
			state := assertActive(t, store, activeA)
			if state.Previous != nil {
				t.Fatalf("refused activation changed previous: %+v", state.Previous)
			}
		})
	}
}
