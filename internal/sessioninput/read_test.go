// SPDX-License-Identifier: Apache-2.0

package sessioninput

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func testReadIdentity(scope Scope, id string) Identity {
	return Identity{
		Version: SupportedContractVersion,
		Scope:   scope,
		Kind:    OperationKindSessionInput,
		ID:      OperationID(id),
	}
}

func mustInputList(t *testing.T, result SessionInputListResult) SessionInputList {
	t.Helper()
	list, ok := result.(SessionInputList)
	if !ok {
		t.Fatalf("ListInputs = %T; want SessionInputList", result)
	}
	return list
}

func TestInputEntryBoundsBodies(t *testing.T) {
	acceptedAt := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	id := testReadIdentity(testScope, "op-1")

	t.Run("complete body", func(t *testing.T) {
		entry := NewInputEntry(id, mustBody(t, "hello"), acceptedAt)
		if entry.OperationID != "op-1" || entry.Content.Text != "hello" || entry.Truncated {
			t.Fatalf("entry = %+v; want the complete body", entry)
		}
		if entry.BodyBytes != len("hello") {
			t.Fatalf("BodyBytes = %d; want 5", entry.BodyBytes)
		}
		if !entry.AcceptedAt.Equal(acceptedAt) {
			t.Fatalf("AcceptedAt = %v; want %v", entry.AcceptedAt, acceptedAt)
		}
	})

	t.Run("exact bound is not truncated", func(t *testing.T) {
		text := strings.Repeat("a", MaxInputContentBytes)
		entry := NewInputEntry(id, mustBody(t, text), acceptedAt)
		if entry.Truncated || entry.BodyBytes != MaxInputContentBytes || entry.Content.Text != text {
			t.Fatalf("an exactly-bounded body was treated as truncated: %+v", entry.Truncated)
		}
	})

	t.Run("over bound cuts on a rune boundary", func(t *testing.T) {
		// The first rune that cannot fit whole straddles the byte bound, so a
		// byte-exact cut would leave an invalid UTF-8 prefix.
		text := strings.Repeat("a", MaxInputContentBytes-1) + "中" + "tail"
		entry := NewInputEntry(id, mustBody(t, text), acceptedAt)
		if !entry.Truncated {
			t.Fatal("a body over the bound is not marked truncated")
		}
		if entry.BodyBytes != len(text) {
			t.Fatalf("BodyBytes = %d; want the full %d", entry.BodyBytes, len(text))
		}
		if len(entry.Content.Text) > MaxInputContentBytes {
			t.Fatalf("truncated text is %d bytes; want at most %d", len(entry.Content.Text), MaxInputContentBytes)
		}
		if !utf8.ValidString(entry.Content.Text) {
			t.Fatalf("truncated text is not valid UTF-8: %q", entry.Content.Text)
		}
		if !strings.HasPrefix(text, entry.Content.Text) {
			t.Fatal("truncated text is not a prefix of the admitted body")
		}
		if want := strings.Repeat("a", MaxInputContentBytes-1); entry.Content.Text != want {
			t.Fatalf("truncated text length = %d; want the cut before the straddling rune (%d)",
				len(entry.Content.Text), len(want))
		}
	})

	t.Run("reference is carried unresolved", func(t *testing.T) {
		entry := NewInputEntry(id, mustRef(t, "content-7"), acceptedAt)
		if entry.Truncated || entry.BodyBytes != 0 {
			t.Fatalf("reference entry = %+v; want no body bound", entry)
		}
		if entry.Content.Kind != ContentKindReference || entry.Content.Ref != "content-7" {
			t.Fatalf("reference content = %+v; want content-7", entry.Content)
		}
	})
}

func TestTruncateBody(t *testing.T) {
	if got, cut := TruncateBody("hello", 5); cut || got != "hello" {
		t.Fatalf("TruncateBody(exact) = (%q,%v); want (hello,false)", got, cut)
	}
	if got, cut := TruncateBody("hello", 3); !cut || got != "hel" {
		t.Fatalf("TruncateBody(3) = (%q,%v); want (hel,true)", got, cut)
	}
	if got, cut := TruncateBody("héllo", 2); !cut || !utf8.ValidString(got) || got != "h" {
		t.Fatalf("TruncateBody(split rune) = (%q,%v); want (h,true)", got, cut)
	}
	if got, cut := TruncateBody("hello", -1); !cut || got != "" {
		t.Fatalf("TruncateBody(negative) = (%q,%v); want (\"\",true)", got, cut)
	}
}

func TestGateListInputsOrderLimitAndScope(t *testing.T) {
	store := NewFakeStore()
	session := SessionRef("session-1")
	foreign := SessionRef("session-2")
	store.AddSession(session, testScope)
	store.AddSession(foreign, "scope-b")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for i, text := range []string{"one", "two", "three"} {
		store.PutReceipt(Receipt{
			Identity:   testReadIdentity(testScope, fmt.Sprintf("op-%d", i+1)),
			Binding:    ContentBinding{Target: Target{Session: session}, Premise: mustPremise(t, "basis-1"), Content: mustBody(t, text)},
			Session:    session,
			AcceptedAt: base.Add(time.Duration(i) * time.Second),
		})
	}
	refID := testReadIdentity(testScope, "op-4")
	store.PutReceipt(Receipt{
		Identity:   refID,
		Binding:    ContentBinding{Target: Target{Session: session}, Premise: mustPremise(t, "basis-1"), Content: mustRef(t, "content-7")},
		Session:    session,
		AcceptedAt: base.Add(5 * time.Second),
	})
	expiredID := testReadIdentity(testScope, "op-5")
	store.PutReceipt(Receipt{
		Identity:   expiredID,
		Binding:    ContentBinding{Target: Target{Session: session}, Premise: mustPremise(t, "basis-1"), Content: mustBody(t, "expired")},
		Session:    session,
		AcceptedAt: base.Add(6 * time.Second),
		ExpiredAt:  base.Add(7 * time.Second),
	})

	var resolved bool
	resolver := func(context.Context, ContentRef) error {
		resolved = true
		return errors.New("reference unavailable")
	}
	g := NewGate(store, resolver, testAccessVerifier())
	ctx := context.Background()

	list := mustInputList(t, mustListInputs(t, g, ctx, testAccess(), SessionInputListQuery{Session: session}))
	if store.LastInputListLimit() != DefaultSessionInputListLimit {
		t.Fatalf("default limit reached the store = %d; want %d", store.LastInputListLimit(), DefaultSessionInputListLimit)
	}
	if list.HasMore {
		t.Fatal("HasMore = true for a complete page")
	}
	if len(list.Inputs) != 4 {
		t.Fatalf("inputs = %d; want the 4 live inputs", len(list.Inputs))
	}
	wantOffsets := []time.Duration{0, time.Second, 2 * time.Second, 5 * time.Second}
	for i, wantID := range []OperationID{"op-1", "op-2", "op-3", "op-4"} {
		if list.Inputs[i].OperationID != wantID {
			t.Fatalf("input[%d] = %q; want %q (ascending acceptance order)", i, list.Inputs[i].OperationID, wantID)
		}
		if !list.Inputs[i].AcceptedAt.Equal(base.Add(wantOffsets[i])) {
			t.Fatalf("input[%d] accepted_at = %v; want ascending acceptance times", i, list.Inputs[i].AcceptedAt)
		}
	}
	if list.Inputs[0].Content.Text != "one" || list.Inputs[3].Content.Ref != "content-7" {
		t.Fatalf("contents = %+v; want the stored bodies/reference", list.Inputs)
	}
	if resolved {
		t.Fatal("ListInputs resolved a content reference; it must not resolve")
	}

	page := mustInputList(t, mustListInputs(t, g, ctx, testAccess(), SessionInputListQuery{Session: session, Limit: 2}))
	if len(page.Inputs) != 2 || !page.HasMore || page.Inputs[1].OperationID != "op-2" {
		t.Fatalf("page = %+v; want the first two inputs and has_more", page)
	}
	if store.LastInputListLimit() != 2 {
		t.Fatalf("explicit limit reached the store = %d; want 2", store.LastInputListLimit())
	}

	// A session owned by another scope is indistinguishable from an unknown
	// session: the same unknown-record gap, with no input data.
	foreignResult := mustGapInputs(t, g, ctx, testAccess(), SessionInputListQuery{Session: foreign})
	if foreignResult.Reason != GapReasonUnknown || foreignResult.Scope != GapScopeRecord {
		t.Fatalf("foreign session = %+v; want the unknown-record gap", foreignResult)
	}
	// The trusted scope, not the session's owner, decides: a basis for scope-b
	// cannot see this scope-a session and vice versa.
	if res := mustGapInputs(t, g, ctx, Access{GrantedScope: "scope-b"}, SessionInputListQuery{Session: session}); res.Reason != GapReasonUnknown {
		t.Fatalf("cross-scope read = %+v; want the unknown-record gap", res)
	}
}

func TestGateListInputsRefusals(t *testing.T) {
	store := NewFakeStore()
	store.AddSession("session-1", testScope)
	g := NewGate(store, nil, testAccessVerifier())
	ctx := context.Background()

	for _, tc := range []struct {
		name   string
		access Access
		query  SessionInputListQuery
		reason RefusalReason
	}{
		{name: "empty session", access: testAccess(), query: SessionInputListQuery{}, reason: RefusalInvalid},
		{name: "limit over max", access: testAccess(), query: SessionInputListQuery{Session: "session-1", Limit: MaxSessionInputListLimit + 1}, reason: RefusalInvalid},
		{name: "negative limit", access: testAccess(), query: SessionInputListQuery{Session: "session-1", Limit: -1}, reason: RefusalInvalid},
		{name: "empty access", access: Access{}, query: SessionInputListQuery{Session: "session-1"}, reason: RefusalDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := g.ListInputs(ctx, tc.access, tc.query)
			if err != nil {
				t.Fatalf("ListInputs: %v", err)
			}
			refused, ok := res.(Refused)
			if !ok || refused.Reason != tc.reason {
				t.Fatalf("ListInputs = %T %+v; want refusal %v", res, res, tc.reason)
			}
			if store.InputListCalls() != 0 {
				t.Fatalf("store input reads = %d; a refused request must never reach the read", store.InputListCalls())
			}
		})
	}
}

func mustListInputs(t *testing.T, g *Gate, ctx context.Context, access Access, q SessionInputListQuery) SessionInputListResult {
	t.Helper()
	result, err := g.ListInputs(ctx, access, q)
	if err != nil {
		t.Fatalf("ListInputs: %v", err)
	}
	return result
}

func mustGapInputs(t *testing.T, g *Gate, ctx context.Context, access Access, q SessionInputListQuery) Gap {
	t.Helper()
	result := mustListInputs(t, g, ctx, access, q)
	gap, ok := result.(Gap)
	if !ok {
		t.Fatalf("ListInputs = %T; want Gap", result)
	}
	return gap
}
