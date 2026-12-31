// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"strings"
	"testing"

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
