// SPDX-License-Identifier: Apache-2.0

package sessioninput

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const testScope Scope = "scope-a"

func testAccess() Access { return Access{GrantedScope: testScope} }

// testAccessVerifier is the structural verifier used by most tests: it
// approves access only when the trusted granted scope covers the requested
// scope. It is a test double, not a production authorization.
func testAccessVerifier() AccessVerifier {
	return func(ctx context.Context, access Access, scope Scope) error {
		if access.GrantedScope == "" || access.GrantedScope != scope {
			return errors.New("access does not cover scope")
		}
		return nil
	}
}

func testRequest(target Target, premise Premise, content Content) Request {
	return Request{
		Identity: Identity{
			Version: SupportedContractVersion,
			Scope:   testScope,
			Kind:    OperationKindSessionInput,
			ID:      OperationID("op-1"),
		},
		Binding: ContentBinding{Target: target, Premise: premise, Content: content},
	}
}

func mustBody(t *testing.T, text string) Content {
	t.Helper()
	c, err := BodyContent(text)
	if err != nil {
		t.Fatalf("BodyContent(%q): %v", text, err)
	}
	return c
}

func mustRef(t *testing.T, ref string) Content {
	t.Helper()
	c, err := ReferenceContent(ContentRef(ref))
	if err != nil {
		t.Fatalf("ReferenceContent(%q): %v", ref, err)
	}
	return c
}

func mustPremise(t *testing.T, basis string) Premise {
	t.Helper()
	p, err := FrozenBasisPremise(BasisRef(basis))
	if err != nil {
		t.Fatalf("FrozenBasisPremise(%q): %v", basis, err)
	}
	return p
}

func mustExistingTarget(t *testing.T, session string) Target {
	t.Helper()
	tg, err := ExistingSessionTarget(SessionRef(session))
	if err != nil {
		t.Fatalf("ExistingSessionTarget(%q): %v", session, err)
	}
	return tg
}

// 1. Same identity, same content resend returns the original receipt with no
// duplicate side effect.
func TestAdmitSameIdentitySameContentIsIdempotent(t *testing.T) {
	store := NewFakeStore()
	g := NewGate(store, nil, testAccessVerifier())
	req := testRequest(NewSessionTarget(), mustPremise(t, "basis-1"), mustBody(t, "hello"))
	ctx := context.Background()

	first, err := g.Admit(ctx, testAccess(), req)
	if err != nil {
		t.Fatalf("first Admit: %v", err)
	}
	firstAccepted, ok := first.(Accepted)
	if !ok {
		t.Fatalf("first Admit = %T; want Accepted", first)
	}
	if firstAccepted.Replayed {
		t.Fatal("first Admit Replayed = true; want false")
	}
	if store.CreateCalls() != 1 {
		t.Fatalf("CreateCalls after first Admit = %d; want 1", store.CreateCalls())
	}
	if store.SessionCount() != 1 {
		t.Fatalf("SessionCount after first Admit = %d; want 1", store.SessionCount())
	}

	second, err := g.Admit(ctx, testAccess(), req)
	if err != nil {
		t.Fatalf("resend Admit: %v", err)
	}
	secondAccepted, ok := second.(Accepted)
	if !ok {
		t.Fatalf("resend Admit = %T; want Accepted", second)
	}
	if !secondAccepted.Replayed {
		t.Fatal("resend Admit Replayed = false; want true")
	}
	if firstAccepted.Receipt != secondAccepted.Receipt {
		t.Fatalf("resend changed the receipt:\n first = %+v\nsecond = %+v", firstAccepted.Receipt, secondAccepted.Receipt)
	}
	if store.CreateCalls() != 1 {
		t.Fatalf("CreateCalls after resend = %d; want 1 (no duplicate session)", store.CreateCalls())
	}
	if store.BindCalls() != 0 {
		t.Fatalf("BindCalls after resend = %d; want 0", store.BindCalls())
	}
	if store.SessionCount() != 1 {
		t.Fatalf("SessionCount after resend = %d; want 1", store.SessionCount())
	}
}

// 2. Same identity with changed content, target or premise is a conflict; the
// old binding is never updated.
func TestAdmitSameIdentityDifferentBindingConflicts(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(ContentBinding) ContentBinding
		detail RefusalDetail
	}{
		{
			name: "content",
			mutate: func(b ContentBinding) ContentBinding {
				b.Content = mustBody(t, "world")
				return b
			},
			detail: RefusalDetailContentMismatch,
		},
		{
			name: "target",
			mutate: func(b ContentBinding) ContentBinding {
				b.Target = mustExistingTarget(t, "session-x")
				return b
			},
			detail: RefusalDetailTargetMismatch,
		},
		{
			name: "premise",
			mutate: func(b ContentBinding) ContentBinding {
				b.Premise = mustPremise(t, "basis-2")
				return b
			},
			detail: RefusalDetailPremiseMismatch,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := NewFakeStore()
			g := NewGate(store, nil, testAccessVerifier())
			ctx := context.Background()

			firstReq := testRequest(NewSessionTarget(), mustPremise(t, "basis-1"), mustBody(t, "hello"))
			if res, err := g.Admit(ctx, testAccess(), firstReq); err != nil {
				t.Fatalf("first Admit: %v", err)
			} else if _, ok := res.(Accepted); !ok {
				t.Fatalf("first Admit = %T; want Accepted", res)
			}
			before, ok := store.Receipt(firstReq.Identity)
			if !ok {
				t.Fatal("first receipt missing from store")
			}

			changedReq := firstReq
			changedReq.Binding = tc.mutate(changedReq.Binding)
			res, err := g.Admit(ctx, testAccess(), changedReq)
			if err != nil {
				t.Fatalf("conflict Admit: %v", err)
			}
			if res != (Refused{Reason: RefusalConflict, Detail: tc.detail}) {
				t.Fatalf("conflict Admit = %+v; want Refused{RefusalConflict,%v}", res, tc.detail)
			}

			after, ok := store.Receipt(firstReq.Identity)
			if !ok {
				t.Fatal("old receipt erased after conflict")
			}
			if before != after {
				t.Fatalf("old binding changed after conflict:\n before = %+v\n after  = %+v", before, after)
			}
			if store.CreateCalls() != 1 || store.SessionCount() != 1 {
				t.Fatalf("conflict created side effects: CreateCalls=%d SessionCount=%d", store.CreateCalls(), store.SessionCount())
			}
		})
	}
}

// 3. A content reference that becomes unavailable does not erase the old
// acceptance; Lookup reports a Gap with reason and scope.
func TestLookupReferenceUnavailablePreservesAcceptance(t *testing.T) {
	available := true
	resolver := ReferenceResolver(func(ctx context.Context, ref ContentRef) error {
		if !available {
			return errors.New("referenced content is gone")
		}
		return nil
	})

	store := NewFakeStore()
	g := NewGate(store, resolver, testAccessVerifier())
	ctx := context.Background()
	req := testRequest(NewSessionTarget(), mustPremise(t, "basis-1"), mustRef(t, "content-1"))

	res, err := g.Admit(ctx, testAccess(), req)
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	accepted, ok := res.(Accepted)
	if !ok {
		t.Fatalf("Admit = %T; want Accepted", res)
	}

	available = false
	lookup, err := g.Lookup(ctx, testAccess(), Query{Identity: req.Identity})
	if err != nil {
		t.Fatalf("Lookup with unavailable reference: %v", err)
	}
	if lookup != (Gap{Reason: GapReasonUnavailable, Scope: GapScopeContent}) {
		t.Fatalf("Lookup = %+v; want Gap{unavailable, content}", lookup)
	}

	// The old acceptance fact is still valid and present.
	if _, ok := store.Receipt(req.Identity); !ok {
		t.Fatal("old acceptance erased when the reference became unavailable")
	}
	if store.CreateCalls() != 1 || store.SessionCount() != 1 {
		t.Fatalf("acceptance side effects lost: CreateCalls=%d SessionCount=%d", store.CreateCalls(), store.SessionCount())
	}

	// Once available again, Lookup returns the original receipt.
	available = true
	lookup, err = g.Lookup(ctx, testAccess(), Query{Identity: req.Identity})
	if err != nil {
		t.Fatalf("Lookup with available reference: %v", err)
	}
	found, ok := lookup.(Found)
	if !ok {
		t.Fatalf("Lookup = %T; want Found", lookup)
	}
	if found.Receipt != accepted.Receipt {
		t.Fatalf("Lookup receipt = %+v; want %+v", found.Receipt, accepted.Receipt)
	}
}

// 4. Insufficient access is Refused (not a technical error) and does not leak
// target existence.
func TestAdmitDeniedDoesNotLeak(t *testing.T) {
	t.Run("scope not covered by access", func(t *testing.T) {
		store := NewFakeStore()
		g := NewGate(store, nil, testAccessVerifier())
		req := testRequest(NewSessionTarget(), mustPremise(t, "basis-1"), mustBody(t, "hello"))
		req.Identity.Scope = "scope-b"

		res, err := g.Admit(context.Background(), testAccess(), req)
		if err != nil {
			t.Fatalf("Admit: %v", err)
		}
		if res != (Refused{Reason: RefusalDenied}) {
			t.Fatalf("Admit = %+v; want Refused{RefusalDenied}", res)
		}
		// Access denial must not touch the store at all.
		if store.TxCalls() != 0 || store.LookupCalls() != 0 {
			t.Fatalf("denied Admit touched the store: TxCalls=%d LookupCalls=%d", store.TxCalls(), store.LookupCalls())
		}
	})

	t.Run("existing session owned by another scope", func(t *testing.T) {
		store := NewFakeStore()
		store.AddSession("session-1", "other-scope")
		g := NewGate(store, nil, testAccessVerifier())
		req := testRequest(mustExistingTarget(t, "session-1"), mustPremise(t, "basis-1"), mustBody(t, "hello"))

		res, err := g.Admit(context.Background(), testAccess(), req)
		if err != nil {
			t.Fatalf("Admit: %v", err)
		}
		if res != (Refused{Reason: RefusalDenied}) {
			t.Fatalf("Admit = %+v; want Refused{RefusalDenied}", res)
		}
		if store.CreateCalls() != 0 || store.BindCalls() != 0 {
			t.Fatalf("denied Admit created a session: CreateCalls=%d BindCalls=%d", store.CreateCalls(), store.BindCalls())
		}
	})

	t.Run("existing session does not exist", func(t *testing.T) {
		store := NewFakeStore()
		g := NewGate(store, nil, testAccessVerifier())
		req := testRequest(mustExistingTarget(t, "session-1"), mustPremise(t, "basis-1"), mustBody(t, "hello"))

		res, err := g.Admit(context.Background(), testAccess(), req)
		if err != nil {
			t.Fatalf("Admit: %v", err)
		}
		// Identical to "exists but belongs to another scope": no existence leak.
		if res != (Refused{Reason: RefusalDenied}) {
			t.Fatalf("Admit = %+v; want Refused{RefusalDenied}", res)
		}
	})
}

// The injected AccessVerifier is the authorization seam: when it rejects,
// Admit and Lookup return Refused{denied} and never touch the store.
func TestAccessVerifierRejectsWithoutStore(t *testing.T) {
	verifier := AccessVerifier(func(ctx context.Context, access Access, scope Scope) error {
		return errors.New("access basis revoked")
	})

	t.Run("admit", func(t *testing.T) {
		store := NewFakeStore()
		g := NewGate(store, nil, verifier)
		req := testRequest(NewSessionTarget(), mustPremise(t, "basis-1"), mustBody(t, "hello"))

		res, err := g.Admit(context.Background(), testAccess(), req)
		if err != nil {
			t.Fatalf("Admit: %v", err)
		}
		if res != (Refused{Reason: RefusalDenied}) {
			t.Fatalf("Admit = %+v; want Refused{RefusalDenied}", res)
		}
		if store.TxCalls() != 0 || store.LookupCalls() != 0 {
			t.Fatalf("verifier rejection touched the store: TxCalls=%d LookupCalls=%d", store.TxCalls(), store.LookupCalls())
		}
	})

	t.Run("lookup", func(t *testing.T) {
		store := NewFakeStore()
		g := NewGate(store, nil, verifier)
		q := Query{Identity: Identity{Version: SupportedContractVersion, Scope: testScope, Kind: OperationKindSessionInput, ID: "op-1"}}

		res, err := g.Lookup(context.Background(), testAccess(), q)
		if err != nil {
			t.Fatalf("Lookup: %v", err)
		}
		if res != (Refused{Reason: RefusalDenied}) {
			t.Fatalf("Lookup = %+v; want Refused{RefusalDenied}", res)
		}
		if store.LookupCalls() != 0 {
			t.Fatalf("verifier rejection touched the store: LookupCalls=%d", store.LookupCalls())
		}
	})
}

// 5. An indeterminate commit is an IndeterminateError with the original
// identity and stage, recognizable with errors.As.
func TestAdmitIndeterminateError(t *testing.T) {
	store := NewFakeStore()
	store.SetTxIndeterminate()
	g := NewGate(store, nil, testAccessVerifier())
	req := testRequest(NewSessionTarget(), mustPremise(t, "basis-1"), mustBody(t, "hello"))

	res, err := g.Admit(context.Background(), testAccess(), req)
	if res != nil {
		t.Fatalf("Admit result = %+v; want nil on indeterminate", res)
	}
	if err == nil {
		t.Fatal("Admit error = nil; want IndeterminateError")
	}
	var ie *IndeterminateError
	if !errors.As(err, &ie) {
		t.Fatalf("errors.As(err, *IndeterminateError) failed for %v", err)
	}
	if ie.Identity != req.Identity {
		t.Fatalf("IndeterminateError.Identity = %+v; want %+v", ie.Identity, req.Identity)
	}
	if ie.Stage != StageCommit {
		t.Fatalf("IndeterminateError.Stage = %v; want StageCommit", ie.Stage)
	}
	if !errors.Is(err, ErrIndeterminate) {
		t.Fatalf("errors.Is(err, ErrIndeterminate) = false; want true")
	}
	if s := ie.Error(); strings.Contains(s, "%!") {
		t.Fatalf("IndeterminateError.Error() has a format bug: %q", s)
	}
}

// 6. Lookup is strictly read-only: it never opens a write transaction,
// creates a session or binds one.
func TestLookupIsReadOnly(t *testing.T) {
	store := NewFakeStore()
	g := NewGate(store, nil, testAccessVerifier())
	ctx := context.Background()
	req := testRequest(NewSessionTarget(), mustPremise(t, "basis-1"), mustBody(t, "hello"))

	// Lookup with no record: Gap, and no write path touched.
	res, err := g.Lookup(ctx, testAccess(), Query{Identity: req.Identity})
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if res != (Gap{Reason: GapReasonUnknown, Scope: GapScopeRecord}) {
		t.Fatalf("Lookup = %+v; want Gap{unknown, record}", res)
	}
	if store.TxCalls() != 0 || store.CreateCalls() != 0 || store.BindCalls() != 0 {
		t.Fatalf("Lookup touched write paths: TxCalls=%d CreateCalls=%d BindCalls=%d", store.TxCalls(), store.CreateCalls(), store.BindCalls())
	}

	// Admit once, then Lookup must return Found without any further write.
	if _, err := g.Admit(ctx, testAccess(), req); err != nil {
		t.Fatalf("Admit: %v", err)
	}
	txBefore, createBefore, bindBefore := store.TxCalls(), store.CreateCalls(), store.BindCalls()
	res, err = g.Lookup(ctx, testAccess(), Query{Identity: req.Identity})
	if err != nil {
		t.Fatalf("Lookup after Admit: %v", err)
	}
	if _, ok := res.(Found); !ok {
		t.Fatalf("Lookup after Admit = %T; want Found", res)
	}
	if store.TxCalls() != txBefore || store.CreateCalls() != createBefore || store.BindCalls() != bindBefore {
		t.Fatalf("Lookup wrote: TxCalls %d->%d CreateCalls %d->%d BindCalls %d->%d",
			txBefore, store.TxCalls(), createBefore, store.CreateCalls(), bindBefore, store.BindCalls())
	}
}

// 7. A premise without a frozen basis is unsupported, never silently accepted.
func TestUnsupportedPremiseIsRefused(t *testing.T) {
	cases := []struct {
		name    string
		premise Premise
		want    RefusalReason
	}{
		{"zero premise", Premise{}, RefusalUnsupported},
		{"unknown shape", Premise{Shape: PremiseShape(99)}, RefusalUnsupported},
		{"frozen basis with empty ref", Premise{Shape: PremiseShapeFrozenBasis}, RefusalInvalid},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := NewFakeStore()
			g := NewGate(store, nil, testAccessVerifier())
			req := testRequest(NewSessionTarget(), tc.premise, mustBody(t, "hello"))

			res, err := g.Admit(context.Background(), testAccess(), req)
			if err != nil {
				t.Fatalf("Admit: %v", err)
			}
			if res != (Refused{Reason: tc.want}) {
				t.Fatalf("Admit = %+v; want Refused{%v}", res, tc.want)
			}
			if store.CreateCalls() != 0 || store.BindCalls() != 0 {
				t.Fatalf("unsupported premise was accepted: CreateCalls=%d BindCalls=%d", store.CreateCalls(), store.BindCalls())
			}
		})
	}
}

// 8. A deterministic storage failure is a technical error (definitely not
// admitted), and is not an IndeterminateError and not a domain refusal.
func TestAdmitDeterministicStorageFailure(t *testing.T) {
	store := NewFakeStore()
	store.SetCreateErr(errors.New("disk full"))
	g := NewGate(store, nil, testAccessVerifier())
	req := testRequest(NewSessionTarget(), mustPremise(t, "basis-1"), mustBody(t, "hello"))

	res, err := g.Admit(context.Background(), testAccess(), req)
	if res != nil {
		t.Fatalf("Admit result = %+v; want nil on storage failure", res)
	}
	if err == nil {
		t.Fatal("Admit error = nil; want technical error")
	}
	var ie *IndeterminateError
	if errors.As(err, &ie) {
		t.Fatalf("deterministic failure misreported as indeterminate: %v", err)
	}
	if _, ok := store.Receipt(req.Identity); ok {
		t.Fatal("receipt written despite deterministic storage failure")
	}
	if store.SessionCount() != 0 {
		t.Fatalf("session created despite deterministic storage failure: %d", store.SessionCount())
	}
}

// Existing-session target binds to the referenced session without creating a
// new one.
func TestAdmitExistingSessionBinds(t *testing.T) {
	store := NewFakeStore()
	store.AddSession("session-1", testScope)
	g := NewGate(store, nil, testAccessVerifier())
	req := testRequest(mustExistingTarget(t, "session-1"), mustPremise(t, "basis-1"), mustBody(t, "hello"))

	res, err := g.Admit(context.Background(), testAccess(), req)
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	accepted, ok := res.(Accepted)
	if !ok {
		t.Fatalf("Admit = %T; want Accepted", res)
	}
	if accepted.Receipt.Session != "session-1" {
		t.Fatalf("Receipt.Session = %q; want session-1", accepted.Receipt.Session)
	}
	if store.BindCalls() != 1 || store.CreateCalls() != 0 {
		t.Fatalf("BindCalls=%d CreateCalls=%d; want 1 and 0", store.BindCalls(), store.CreateCalls())
	}
}

// A content reference that is unavailable at admission is Refused{unavailable},
// not a technical error and not a conflict.
func TestAdmitReferenceUnavailableIsRefused(t *testing.T) {
	store := NewFakeStore()
	resolver := ReferenceResolver(func(ctx context.Context, ref ContentRef) error {
		return errors.New("cannot resolve")
	})
	g := NewGate(store, resolver, testAccessVerifier())
	req := testRequest(NewSessionTarget(), mustPremise(t, "basis-1"), mustRef(t, "content-1"))

	res, err := g.Admit(context.Background(), testAccess(), req)
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	if res != (Refused{Reason: RefusalUnavailable}) {
		t.Fatalf("Admit = %+v; want Refused{RefusalUnavailable}", res)
	}
	if store.TxCalls() != 0 {
		t.Fatalf("unavailable Admit opened a transaction: TxCalls=%d", store.TxCalls())
	}
}

// 9. Maintenance expiry preserves the original admission fact: lookup reports a
// Gap with reason expired, and the same identity can never be re-admitted.
func TestExpiredAdmissionIsGapAndConflict(t *testing.T) {
	store := NewFakeStore()
	g := NewGate(store, nil, testAccessVerifier())
	ctx := context.Background()
	req := testRequest(NewSessionTarget(), mustPremise(t, "basis-1"), mustBody(t, "hello"))

	res, err := g.Admit(ctx, testAccess(), req)
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	if _, ok := res.(Accepted); !ok {
		t.Fatalf("Admit = %T; want Accepted", res)
	}
	if !store.Expire(req.Identity) {
		t.Fatal("Expire: receipt not found")
	}

	lookup, err := g.Lookup(ctx, testAccess(), Query{Identity: req.Identity})
	if err != nil {
		t.Fatalf("Lookup after expire: %v", err)
	}
	if lookup != (Gap{Reason: GapReasonExpired, Scope: GapScopeRecord}) {
		t.Fatalf("Lookup after expire = %+v; want Gap{expired, record}", lookup)
	}

	// The same identity and binding is still a conflict after expiry: an
	// expired identity never becomes re-admittable under the same operation ID.
	res, err = g.Admit(ctx, testAccess(), req)
	if err != nil {
		t.Fatalf("Admit after expire: %v", err)
	}
	if res != (Refused{Reason: RefusalConflict, Detail: RefusalDetailIdentityExpired}) {
		t.Fatalf("Admit after expire = %+v; want Refused{conflict,identity_expired}", res)
	}
	if store.CreateCalls() != 1 || store.BindCalls() != 0 || store.SessionCount() != 1 {
		t.Fatalf("expired re-admit created a fact: CreateCalls=%d BindCalls=%d SessionCount=%d",
			store.CreateCalls(), store.BindCalls(), store.SessionCount())
	}
	if receipt, ok := store.Receipt(req.Identity); !ok || !receipt.Expired() {
		t.Fatalf("expired fact missing or not marked expired: %+v", receipt)
	}
}
