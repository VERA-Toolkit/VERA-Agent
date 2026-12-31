// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillcatalog"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

const testSkillDigest = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func skillFlagsForTest(skills, root string, apply ...string) *devFlags {
	list := skillApplyList(apply)
	return &devFlags{skills: &skills, skillAssetRoot: &root, skillApply: &list}
}

func TestParseSkillSelectors(t *testing.T) {
	requests, err := parseSkillSelectors([]string{"evidence-checklist@v1#" + testSkillDigest})
	if err != nil {
		t.Fatalf("parseSkillSelectors: %v", err)
	}
	if len(requests) != 1 {
		t.Fatalf("requests = %+v, want 1", requests)
	}
	request := requests[0]
	if request.Ref.Type != contracts.CapabilityAssetTypeSkill || request.Ref.ID != "evidence-checklist" ||
		request.Ref.Version != "v1" || request.Ref.Digest != testSkillDigest ||
		request.SubKey != "skill:evidence-checklist" {
		t.Fatalf("request = %+v", request)
	}
	cases := []struct {
		name   string
		values []string
	}{
		{"missing digest", []string{"evidence-checklist@v1"}},
		{"missing version", []string{"evidence-checklist#" + testSkillDigest}},
		{"bad digest", []string{"evidence-checklist@v1#sha256:xyz"}},
		{"wildcard id", []string{"skill-*@v1#" + testSkillDigest}},
		{"empty id", []string{"@v1#" + testSkillDigest}},
		{"duplicate selector", []string{"evidence-checklist@v1#" + testSkillDigest, "evidence-checklist@v1#" + testSkillDigest}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := parseSkillSelectors(tc.values); err == nil {
				t.Fatalf("parseSkillSelectors(%v) accepted an invalid selector", tc.values)
			}
		})
	}
}

func TestInitSkillsFlagGates(t *testing.T) {
	ctx := context.Background()
	t.Run("default off keeps the subsystem nil", func(t *testing.T) {
		host := &devHost{}
		opts := skillFlagsForTest("off", "")
		if code := host.initSkills(ctx, opts); code != 0 {
			t.Fatalf("initSkills(off) = %d, want 0", code)
		}
		if host.skills != nil || host.skillHostConfig() != nil || host.skillsLine != "" {
			t.Fatalf("skills subsystem configured with --skills=off")
		}
	})
	t.Run("unknown mode is a configuration error", func(t *testing.T) {
		host := &devHost{}
		if code := host.initSkills(ctx, skillFlagsForTest("maybe", t.TempDir())); code != 2 {
			t.Fatalf("initSkills(maybe) = %d, want 2", code)
		}
	})
	t.Run("non absolute asset root is a configuration error", func(t *testing.T) {
		host := &devHost{}
		if code := host.initSkills(ctx, skillFlagsForTest("on", "relative/store")); code != 2 {
			t.Fatalf("initSkills(on, relative) = %d, want 2", code)
		}
	})
	t.Run("bad selector is a configuration error", func(t *testing.T) {
		host := &devHost{}
		if code := host.initSkills(ctx, skillFlagsForTest("on", t.TempDir(), "bad-selector")); code != 2 {
			t.Fatalf("initSkills(on, bad selector) = %d, want 2", code)
		}
	})
	t.Run("skills on without the governed authority fails startup", func(t *testing.T) {
		host := &devHost{}
		root := t.TempDir()
		if code := host.initSkills(ctx, skillFlagsForTest("on", root)); code != 1 {
			t.Fatalf("initSkills(on, ungoverned) = %d, want 1", code)
		}
	})
}

func TestSkillsLineEmptyByDefault(t *testing.T) {
	host := &devHost{}
	if code := host.initSkills(context.Background(), &devFlags{skills: strPtr("")}); code != 0 {
		t.Fatalf("initSkills(empty mode) = %d, want 0", code)
	}
	if strings.TrimSpace(host.skillsLine) != "" {
		t.Fatalf("skillsLine = %q, want empty when off", host.skillsLine)
	}
}

func strPtr(value string) *string { return &value }

func TestSelectorsKnownChecksDigest(t *testing.T) {
	release := skillcatalog.Release{
		Ref: contracts.CapabilityAssetRef{
			Type: contracts.CapabilityAssetTypeSkill, ID: "evidence-checklist", Version: "v1", Digest: testSkillDigest,
		},
		SourceClass: skillcatalog.SourceClassDepartment,
	}
	matching := contracts.SkillLoadRequest{Ref: release.Ref, SubKey: contracts.SkillSubKey(release.Ref.ID)}
	if err := selectorsKnown([]contracts.SkillLoadRequest{matching}, []skillcatalog.Release{release}); err != nil {
		t.Fatalf("selectorsKnown matching digest: %v", err)
	}
	stale := matching
	stale.Ref.Digest = "sha256:" + strings.Repeat("b", 64)
	if err := selectorsKnown([]contracts.SkillLoadRequest{stale}, []skillcatalog.Release{release}); err == nil {
		t.Fatal("selectorsKnown accepted a selector whose digest differs from the configured release")
	}
	if err := selectorsKnown(nil, []skillcatalog.Release{release}); err != nil {
		t.Fatalf("selectorsKnown empty requests: %v", err)
	}
}

func TestSkillFlagHelpers(t *testing.T) {
	if skillFlagOn(nil) || skillFlagOn(&devFlags{}) || skillFlagOn(skillFlagsForTest("off", "")) {
		t.Fatal("skillFlagOn must be false by default")
	}
	if !skillFlagOn(skillFlagsForTest("on", t.TempDir())) {
		t.Fatal("skillFlagOn must be true for --skills=on")
	}
	if warning := skillFlagsIgnoredWarning(skillFlagsForTest("off", "")); warning != "" {
		t.Fatalf("unexpected warning with no skill flags: %q", warning)
	}
	warning := skillFlagsIgnoredWarning(skillFlagsForTest("off", "/abs/store", "evidence-checklist@v1#"+testSkillDigest))
	if !strings.Contains(warning, "--skills=off") || !strings.Contains(warning, "ignores") {
		t.Fatalf("warning = %q, want an explicit ignored notice", warning)
	}
	if warning := skillFlagsIgnoredWarning(&devFlags{skills: strPtr("off")}); warning != "" {
		t.Fatalf("unexpected warning without skill flags: %q", warning)
	}
	rootOnly := &devFlags{skillAssetRoot: strPtr("/abs/store")}
	if warning := skillFlagsIgnoredWarning(rootOnly); warning == "" {
		t.Fatal("expected a warning when only --skill-asset-root is given with --skills=off")
	}
}
