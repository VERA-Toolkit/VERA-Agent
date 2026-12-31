// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

type fakeSkillLoader struct {
	mu       sync.Mutex
	results  []contracts.SkillLoadResult
	errs     []error
	calls    int
	callers  []contracts.TrustedCaller
	requests []contracts.SkillLoadRequest
}

func (f *fakeSkillLoader) LoadSkill(_ context.Context, caller contracts.TrustedCaller, req contracts.SkillLoadRequest) (contracts.SkillLoadResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	index := f.calls
	f.calls++
	f.callers = append(f.callers, caller)
	f.requests = append(f.requests, req)
	var result contracts.SkillLoadResult
	if index < len(f.results) {
		result = f.results[index]
	} else if len(f.results) > 0 {
		result = f.results[len(f.results)-1]
	}
	var err error
	if index < len(f.errs) {
		err = f.errs[index]
	}
	return result, err
}

func (f *fakeSkillLoader) Calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func skillRefFixture() contracts.CapabilityAssetRef {
	return contracts.CapabilityAssetRef{
		Type:    contracts.CapabilityAssetTypeSkill,
		ID:      "evidence-checklist",
		Version: "v1",
		Digest:  "sha256:" + strings.Repeat("a", 64),
	}
}

func admittedResult() contracts.SkillLoadResult {
	ref := skillRefFixture()
	return contracts.SkillLoadResult{Admitted: true, Content: &contracts.SkillContent{
		Ref: ref, Name: ref.ID, Version: ref.Version, Digest: ref.Digest,
		SourceLevel: "internal_shared", Freshness: "current",
		Entry:   "---\nname: evidence-checklist\n---\n\nRead the checklist.\n",
		Files:   []contracts.SkillContentFile{{Path: "references/checklist.md", Content: "# Checklist\n"}},
		Scripts: []string{"scripts/checksum.sh"},
	}}
}

func skillRequestFixture() contracts.SkillLoadRequest {
	ref := skillRefFixture()
	return contracts.SkillLoadRequest{Ref: ref, SubKey: contracts.SkillSubKey(ref.ID)}
}

func TestNewServiceValidatesSkillSeam(t *testing.T) {
	base := func() Config {
		return Config{Store: NewMemoryStore(), Model: &captureModel{}}
	}
	cfg := base()
	cfg.SkillRequests = []contracts.SkillLoadRequest{skillRequestFixture()}
	if _, err := NewService(cfg); err == nil {
		t.Fatal("NewService accepted skill requests without a loader")
	}
	cfg = base()
	cfg.SkillLoader = &fakeSkillLoader{}
	if _, err := NewService(cfg); err == nil {
		t.Fatal("NewService accepted a skill loader without the trusted caller")
	}
	cfg = base()
	cfg.SkillLoader = &fakeSkillLoader{}
	cfg.SkillCaller = contracts.TrustedCaller{Subject: "service:agent", Roles: []string{"runtime"}}
	bad := skillRequestFixture()
	bad.SubKey = "tool:evidence-checklist"
	cfg.SkillRequests = []contracts.SkillLoadRequest{bad}
	if _, err := NewService(cfg); err == nil {
		t.Fatal("NewService accepted a non-skill sub_key in a skill request")
	}
	cfg = base()
	cfg.SkillLoader = &fakeSkillLoader{}
	cfg.SkillCaller = contracts.TrustedCaller{Subject: "service:agent", Roles: []string{"runtime"}}
	cfg.SkillRequests = []contracts.SkillLoadRequest{skillRequestFixture()}
	svc, err := NewService(cfg)
	if err != nil {
		t.Fatalf("NewService valid seam: %v", err)
	}
	svc.Close()
}

func TestServiceInjectsAdmittedSkillBlockWithTrustedScope(t *testing.T) {
	model := &captureModel{}
	loader := &fakeSkillLoader{results: []contracts.SkillLoadResult{admittedResult()}}
	svc, err := NewService(Config{
		Store:         NewMemoryStore(),
		Model:         model,
		SkillLoader:   loader,
		SkillCaller:   contracts.TrustedCaller{Subject: "service:agent", Roles: []string{"runtime"}},
		SkillRequests: []contracts.SkillLoadRequest{skillRequestFixture()},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	h := &harness{svc: svc, store: NewMemoryStore()}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	started, err := svc.StartTurn(ctx, testScope, testSession, "req-skill-1", testAdmittedInput("input-skill-1"))
	if err != nil {
		t.Fatalf("StartTurn: %v", err)
	}
	waitTerminalTight(t, h, started.Turn.RunID)
	requests := model.Requests()
	if len(requests) != 1 {
		t.Fatalf("model requests = %d, want 1", len(requests))
	}
	blocks := requests[0].SkillBlocks
	if len(blocks) != 1 {
		t.Fatalf("skill blocks = %+v, want 1", blocks)
	}
	block := blocks[0]
	ref := skillRefFixture()
	if block.ID != ref.ID || block.Version != ref.Version || block.Digest != ref.Digest ||
		block.SourceLevel != "internal_shared" || block.Freshness != "current" || block.LowTrust {
		t.Fatalf("block = %+v", block)
	}
	if !strings.Contains(block.Text, "Read the checklist.") || !strings.Contains(block.Text, "--- reference: references/checklist.md ---") {
		t.Fatalf("block text = %q", block.Text)
	}
	if strings.Contains(block.Text, "sha256sum") {
		t.Fatalf("block text inlined script content")
	}
	if len(block.Scripts) != 1 || block.Scripts[0] != "scripts/checksum.sh" {
		t.Fatalf("block scripts = %+v", block.Scripts)
	}
	if loader.Calls() != 1 {
		t.Fatalf("loader calls = %d, want 1", loader.Calls())
	}
	if loader.callers[0].Scope != string(testScope) || loader.requests[0].Scope != string(testScope) {
		t.Fatalf("loader caller/request scope = %q/%q, want %q",
			loader.callers[0].Scope, loader.requests[0].Scope, testScope)
	}
	if loader.callers[0].Subject != "service:agent" {
		t.Fatalf("loader caller = %+v", loader.callers[0])
	}
}

func TestServiceSkipsRefusedOrFailedSkillLoad(t *testing.T) {
	cases := []struct {
		name   string
		result contracts.SkillLoadResult
		err    error
	}{
		{"refused", contracts.SkillLoadResult{Admitted: false, Reason: "review_missing"}, nil},
		{"loader error", contracts.SkillLoadResult{}, errors.New("audit down")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			model := &captureModel{}
			loader := &fakeSkillLoader{results: []contracts.SkillLoadResult{tc.result}, errs: []error{tc.err}}
			svc, err := NewService(Config{
				Store:         NewMemoryStore(),
				Model:         model,
				SkillLoader:   loader,
				SkillCaller:   contracts.TrustedCaller{Subject: "service:agent"},
				SkillRequests: []contracts.SkillLoadRequest{skillRequestFixture()},
			})
			if err != nil {
				t.Fatalf("NewService: %v", err)
			}
			t.Cleanup(svc.Close)
			h := &harness{svc: svc, store: NewMemoryStore()}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			started, err := svc.StartTurn(ctx, testScope, testSession, "req-skill-2", testAdmittedInput("input-skill-2"))
			if err != nil {
				t.Fatalf("StartTurn: %v", err)
			}
			waitTerminalTight(t, h, started.Turn.RunID)
			requests := model.Requests()
			if len(requests) != 1 || len(requests[0].SkillBlocks) != 0 {
				t.Fatalf("skill blocks = %+v, want none for a refused/failed load", requests)
			}
		})
	}
}

// TestSkillBlocksReloadEveryRound proves the per-round load path reads the
// authority again: once the loader starts refusing (e.g. the release was
// revoked between rounds), the next round contributes no block.
func TestSkillBlocksReloadEveryRound(t *testing.T) {
	loader := &fakeSkillLoader{results: []contracts.SkillLoadResult{
		admittedResult(),
		{Admitted: false, Reason: "release_revoked"},
	}}
	svc, err := NewService(Config{
		Store:         NewMemoryStore(),
		Model:         &captureModel{},
		SkillLoader:   loader,
		SkillCaller:   contracts.TrustedCaller{Subject: "service:agent"},
		SkillRequests: []contracts.SkillLoadRequest{skillRequestFixture()},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(svc.Close)
	turn := Turn{Scope: sessioninput.Scope("dev:local")}
	first := svc.skillBlocksForRound(context.Background(), turn)
	second := svc.skillBlocksForRound(context.Background(), turn)
	if len(first) != 1 {
		t.Fatalf("first round blocks = %+v, want 1", first)
	}
	if len(second) != 0 {
		t.Fatalf("second round blocks = %+v, want none after refusal", second)
	}
	if loader.Calls() != 2 {
		t.Fatalf("loader calls = %d, want 2 (every round reloads)", loader.Calls())
	}
}
