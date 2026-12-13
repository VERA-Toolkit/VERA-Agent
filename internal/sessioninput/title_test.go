// SPDX-License-Identifier: Apache-2.0

package sessioninput

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestAutoTitleFromInput(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"first non-blank line", "  \n\n  hello world\nsecond line", "hello world"},
		{"first latin sentence", "Fix the bug. Then review it.", "Fix the bug."},
		{"dotted word is not a sentence", "fix server.go now", "fix server.go now"},
		{"collapse whitespace", "a \t b   c", "a b c"},
		{"first CJK sentence", "你好世界。第二句", "你好世界。"},
		{"truncate to 60 code points", strings.Repeat("x", 70), strings.Repeat("x", 60)},
		{"truncate multibyte by code point", strings.Repeat("好", 70), strings.Repeat("好", 60)},
		{"blank input", "  \t\n \r\n ", ""},
		{"strip stray control characters", "a\x7fb", "ab"},
		{"emoji stays intact", "🚀 launch the rocket", "🚀 launch the rocket"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := AutoTitleFromInput(tc.in); got != tc.want {
				t.Fatalf("AutoTitleFromInput(%q) = %q; want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestNormalizeTitle(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
		ok   bool
	}{
		{"trim", "  hello  ", "hello", true},
		{"exact bound", strings.Repeat("x", MaxTitleLength), strings.Repeat("x", MaxTitleLength), true},
		{"multibyte exact bound", strings.Repeat("好", MaxTitleLength), strings.Repeat("好", MaxTitleLength), true},
		{"over bound", strings.Repeat("x", MaxTitleLength+1), "", false},
		{"multibyte over bound", strings.Repeat("好", MaxTitleLength+1), "", false},
		{"newline", "two\nlines", "", false},
		{"tab", "two\tlines", "", false},
		{"nul", "a\x00b", "", false},
		{"blank", "   ", "", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := NormalizeTitle(tc.in)
			if ok != tc.ok || got != tc.want {
				t.Fatalf("NormalizeTitle(%q) = (%q,%v); want (%q,%v)", tc.in, got, ok, tc.want, tc.ok)
			}
		})
	}
}

func TestGateRenameSession(t *testing.T) {
	store := NewFakeStore()
	store.AddSession("session-1", testScope)
	store.AddSession("session-2", Scope("scope-b"))
	g := NewGate(store, nil, testAccessVerifier())
	ctx := context.Background()

	first, err := g.RenameSession(ctx, testAccess(), "session-1", RenameTitleQuery{Title: "  New title  "})
	if err != nil {
		t.Fatalf("RenameSession: %v", err)
	}
	renamed, ok := first.(SessionFound)
	if !ok {
		t.Fatalf("RenameSession = %T; want SessionFound", first)
	}
	if renamed.Entry.Title != "New title" || renamed.Entry.TitleSource != TitleSourceUser || renamed.Entry.TitleVersion != 1 {
		t.Fatalf("renamed entry = (%q,%q,%d); want (New title,user,1)",
			renamed.Entry.Title, renamed.Entry.TitleSource, renamed.Entry.TitleVersion)
	}

	second, err := g.RenameSession(ctx, testAccess(), "session-1", RenameTitleQuery{Title: "Newer title"})
	if err != nil {
		t.Fatalf("second RenameSession: %v", err)
	}
	if got := second.(SessionFound).Entry; got.TitleVersion != 2 || got.Title != "Newer title" {
		t.Fatalf("second rename = (%q,%d); want (Newer title,2)", got.Title, got.TitleVersion)
	}

	stale := 1
	conflict, err := g.RenameSession(ctx, testAccess(), "session-1", RenameTitleQuery{Title: "Stale", ExpectedVersion: &stale})
	if err != nil {
		t.Fatalf("stale RenameSession: %v", err)
	}
	refusal, ok := conflict.(Refused)
	if !ok || refusal.Reason != RefusalConflict || refusal.Detail != RefusalDetailTitleVersionMismatch {
		t.Fatalf("stale rename = %+v; want refused conflict title_version_mismatch", conflict)
	}
	if got := store.mustSession(t, "session-1").title; got != "Newer title" {
		t.Fatalf("title after stale rename = %q; want the newer title", got)
	}

	for _, bad := range []string{"", "   ", "two\nlines", strings.Repeat("x", MaxTitleLength+1)} {
		result, err := g.RenameSession(ctx, testAccess(), "session-1", RenameTitleQuery{Title: bad})
		if err != nil {
			t.Fatalf("invalid RenameSession(%q): %v", bad, err)
		}
		if refusal, ok := result.(Refused); !ok || refusal.Reason != RefusalInvalid {
			t.Fatalf("invalid title %q = %+v; want refused invalid", bad, result)
		}
	}

	// The compare-and-swap precondition is bounded to the non-negative int32
	// range of the persisted column; an out-of-range value is structurally
	// invalid (never a backend-specific error) and nothing is written.
	tooLarge := MaxTitleVersion
	tooLarge++
	outOfRange := []int{-1, tooLarge}
	if maxInt := int(^uint(0) >> 1); maxInt > MaxTitleVersion {
		// 1<<32 would wrap to 0 under a naive int32 conversion; it must be
		// refused rather than accidentally matching a version-0 session.
		outOfRange = append(outOfRange, int(int64(1)<<32), maxInt)
	}
	for _, badVersion := range outOfRange {
		version := badVersion
		result, err := g.RenameSession(ctx, testAccess(), "session-1", RenameTitleQuery{Title: "bounded", ExpectedVersion: &version})
		if err != nil {
			t.Fatalf("out-of-range expected version %d: %v", badVersion, err)
		}
		refusal, ok := result.(Refused)
		if !ok || refusal.Reason != RefusalInvalid || refusal.Detail != RefusalDetailInvalidExpectedVersion {
			t.Fatalf("expected version %d = %+v; want refused invalid invalid_expected_version", badVersion, result)
		}
	}
	if got := store.mustSession(t, "session-1").title; got != "Newer title" {
		t.Fatalf("title after out-of-range preconditions = %q; want the newer title", got)
	}

	if result, err := g.RenameSession(ctx, testAccess(), "", RenameTitleQuery{Title: "x"}); err != nil ||
		result.(Refused).Reason != RefusalInvalid {
		t.Fatalf("empty ref = %+v,%v; want refused invalid", result, err)
	}

	if result, err := g.RenameSession(ctx, Access{}, "session-1", RenameTitleQuery{Title: "x"}); err != nil ||
		result.(Refused).Reason != RefusalDenied {
		t.Fatalf("empty access = %+v,%v; want refused denied", result, err)
	}
	denying := NewGate(store, nil, func(context.Context, Access, Scope) error { return errors.New("denied") })
	if result, err := denying.RenameSession(ctx, testAccess(), "session-1", RenameTitleQuery{Title: "x"}); err != nil ||
		result.(Refused).Reason != RefusalDenied {
		t.Fatalf("verifier denial = %+v,%v; want refused denied", result, err)
	}

	// An unknown session and another scope's session are the same unknown-record
	// gap, and neither is written.
	for _, ref := range []SessionRef{"missing-session", "session-2"} {
		result, err := g.RenameSession(ctx, testAccess(), ref, RenameTitleQuery{Title: "nope"})
		if err != nil {
			t.Fatalf("RenameSession(%q): %v", ref, err)
		}
		gap, ok := result.(Gap)
		if !ok || gap.Reason != GapReasonUnknown || gap.Scope != GapScopeRecord {
			t.Fatalf("RenameSession(%q) = %+v; want gap unknown record", ref, result)
		}
	}
	if got := store.mustSession(t, "session-2").title; got != fakeTitle("session-2") {
		t.Fatalf("cross-scope session title changed to %q", got)
	}
}

// mustSession returns the fake store's session row or fails the test.
func (s *FakeStore) mustSession(t *testing.T, ref SessionRef) fakeSession {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.sessions[ref]
	if !ok {
		t.Fatalf("fake store has no session %q", ref)
	}
	return entry
}
