// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillcatalog"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

type fakeSkillCatalog struct {
	entries     []contracts.SkillCatalogEntry
	descriptors map[string]contracts.SkillDescriptor
	err         error
	calls       int
}

func (f *fakeSkillCatalog) ListSkills(_ context.Context, caller contracts.TrustedCaller) ([]contracts.SkillCatalogEntry, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	if caller.Subject == "" {
		return nil, errors.New("empty caller")
	}
	return f.entries, nil
}

func (f *fakeSkillCatalog) DescribeSkill(_ context.Context, _ contracts.TrustedCaller, ref contracts.CapabilityAssetRef) (contracts.SkillDescriptor, error) {
	if f.err != nil {
		return contracts.SkillDescriptor{}, f.err
	}
	descriptor, ok := f.descriptors[ref.ID+"@"+ref.Version]
	if !ok {
		return contracts.SkillDescriptor{}, skillcatalog.ErrUnknownSkill
	}
	return descriptor, nil
}

func skillCatalogFixture() *fakeSkillCatalog {
	ref := contracts.CapabilityAssetRef{
		Type: contracts.CapabilityAssetTypeSkill, ID: "evidence-checklist", Version: "v1",
		Digest: "sha256:" + strings.Repeat("a", 64),
	}
	return &fakeSkillCatalog{
		entries: []contracts.SkillCatalogEntry{{
			Ref: ref, Name: "evidence-checklist",
			ShortDescription: "Checklist for evidence review.", SourceLevel: "internal_shared",
		}},
		descriptors: map[string]contracts.SkillDescriptor{
			"evidence-checklist@v1": {
				Ref: ref, Name: "evidence-checklist", Version: "v1",
				Description: "Checklist for evidence review.", License: "Apache-2.0",
				Files: []string{"SKILL.md", "references/checklist.md"}, HasScripts: true,
			},
		},
	}
}

func skillConfigWith(t *testing.T, gate Gate, catalog contracts.SkillCatalog) Config {
	t.Helper()
	cfg := validConfig(t, gate, writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
	cfg.Skills = &SkillHostConfig{Catalog: catalog, Caller: contracts.TrustedCaller{Subject: "service:agent", Scope: string(testScope)}}
	return cfg
}

func TestSkillRoutesServeCatalogAndDescriptor(t *testing.T) {
	gate := &fakeGate{}
	catalog := skillCatalogFixture()
	cfg := skillConfigWith(t, gate, catalog)
	h, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	rec := do(t, h, http.MethodGet, "/skills", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /skills = %d %s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	for _, want := range []string{`"outcome":"ok"`, `"short_description":"Checklist for evidence review."`, `"source_level":"internal_shared"`, `"development_only":true`} {
		if !strings.Contains(body, want) {
			t.Fatalf("GET /skills body missing %q: %s", want, body)
		}
	}
	// The listing never carries body text.
	if strings.Contains(body, "Read the checklist") {
		t.Fatalf("catalog route leaked body text: %s", body)
	}
	rec = do(t, h, http.MethodGet, "/skills/evidence-checklist/v1", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /skills/{id}/{version} = %d %s", rec.Code, rec.Body.String())
	}
	var descriptor contracts.SkillDescriptor
	if err := json.Unmarshal(rec.Body.Bytes(), &descriptor); err != nil {
		t.Fatalf("decode descriptor: %v", err)
	}
	if descriptor.Description != "Checklist for evidence review." || !descriptor.HasScripts || len(descriptor.Files) != 2 {
		t.Fatalf("descriptor = %+v", descriptor)
	}
	rec = do(t, h, http.MethodGet, "/api/skills", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/skills = %d", rec.Code)
	}
	rec = do(t, h, http.MethodGet, "/skills/unknown/v1", "")
	if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), "skill_unknown") {
		t.Fatalf("GET unknown skill = %d %s", rec.Code, rec.Body.String())
	}
}

func TestSkillRoutesAbsentByDefault(t *testing.T) {
	h := newTestHandler(t, &fakeGate{})
	rec := do(t, h, http.MethodGet, "/skills", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("GET /skills with skills off = %d, want 404", rec.Code)
	}
}

func TestSkillRoutesReportUnavailableCatalog(t *testing.T) {
	gate := &fakeGate{}
	cfg := skillConfigWith(t, gate, &fakeSkillCatalog{err: errors.New("store unreachable")})
	h, err := NewHandler(cfg)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	rec := do(t, h, http.MethodGet, "/skills", "")
	if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "skill_catalog_unavailable") {
		t.Fatalf("GET /skills unavailable = %d %s", rec.Code, rec.Body.String())
	}
}

func TestSkillHostConfigValidation(t *testing.T) {
	gate := &fakeGate{}
	cfg := validConfig(t, gate, writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
	cfg.Skills = &SkillHostConfig{Caller: contracts.TrustedCaller{Subject: "service:agent"}}
	if _, err := NewHandler(cfg); err == nil {
		t.Fatal("NewHandler accepted a skill host without a catalog")
	}
	cfg.Skills = &SkillHostConfig{Catalog: skillCatalogFixture()}
	if _, err := NewHandler(cfg); err == nil {
		t.Fatal("NewHandler accepted a skill host without a caller")
	}
}
