// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// Expiry is a mark, not a delete: the original admission fact survives, lookup
// reports gap/expired, and the same identity is refused as conflict with reason
// identity_expired instead of being re-admitted.
//
// The test uses its own scope and expires only that scope, so a shared test
// database is never mass-expired by this case.
func TestExpireInputsMarksFactAndBlocksReAdmission(t *testing.T) {
	dsn := testDSN(t)
	migrateForTest(t, dsn)
	admin := connectPool(t, dsn)
	store := admin.NewStore()
	gate, err := NewSessionInputGate(admin, nil, testAccessVerifier())
	if err != nil {
		t.Fatalf("NewSessionInputGate: %v", err)
	}
	ctx := context.Background()

	scope := sessioninput.Scope(fmt.Sprintf("scope-expire-%d", time.Now().UnixNano()))
	id := sessioninput.Identity{
		Version: sessioninput.SupportedContractVersion,
		Scope:   scope,
		Kind:    sessioninput.OperationKindSessionInput,
		ID:      sessioninput.OperationID("op-expire-1"),
	}
	binding := testBindingNew(t)
	req := sessioninput.Request{Identity: id, Binding: binding}
	access := sessioninput.Access{GrantedScope: id.Scope}

	res, err := gate.Admit(ctx, access, req)
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	if _, ok := res.(sessioninput.Accepted); !ok {
		t.Fatalf("Admit = %T; want Accepted", res)
	}

	if _, err := admin.pool.Exec(ctx,
		`UPDATE agent.inputs SET accepted_at = now() - interval '2 hours' WHERE original_operation_id = $1`,
		encodeIdentity(id),
	); err != nil {
		t.Fatalf("backdate input: %v", err)
	}

	expired, err := admin.ExpireInputs(ctx, time.Hour, scope)
	if err != nil {
		t.Fatalf("ExpireInputs: %v", err)
	}
	if expired < 1 {
		t.Fatalf("ExpireInputs marked %d rows; want at least the backdated row", expired)
	}

	found, receipt, err := store.Lookup(ctx, id)
	if err != nil {
		t.Fatalf("Lookup: %v", err)
	}
	if !found {
		t.Fatal("Lookup after expire: admission fact was deleted")
	}
	if !receipt.Expired() {
		t.Fatalf("Lookup after expire: ExpiredAt = %v; want non-zero", receipt.ExpiredAt)
	}

	lookup, err := gate.Lookup(ctx, access, sessioninput.Query{Identity: id})
	if err != nil {
		t.Fatalf("gate.Lookup after expire: %v", err)
	}
	if lookup != (sessioninput.Gap{Reason: sessioninput.GapReasonExpired, Scope: sessioninput.GapScopeRecord}) {
		t.Fatalf("gate.Lookup after expire = %+v; want Gap{expired, record}", lookup)
	}

	res, err = gate.Admit(ctx, access, req)
	if err != nil {
		t.Fatalf("re-Admit after expire: %v", err)
	}
	if res != (sessioninput.Refused{Reason: sessioninput.RefusalConflict, Detail: sessioninput.RefusalDetailIdentityExpired}) {
		t.Fatalf("re-Admit after expire = %+v; want Refused{conflict, identity_expired}", res)
	}

	if got := countRows(t, admin, `SELECT count(*) FROM agent.inputs WHERE original_operation_id = $1`, encodeIdentity(id)); got != 1 {
		t.Fatalf("input rows after expired re-admit = %d; want 1 (no new fact)", got)
	}
}

// expire mutates agent.inputs, so it needs the migration/owner role. The runtime
// app role holds only SELECT/INSERT and must fail with ErrPermissionDenied.
func TestExpireInputsRequiresMigratorRole(t *testing.T) {
	dsn := testDSN(t)
	migrateForTest(t, dsn)
	admin := connectPool(t, dsn)
	ctx := context.Background()

	dropRestrictedRole(t, admin, ctx, dsn)
	password := createRestrictedRole(t, admin, ctx, dsn)
	t.Cleanup(func() { dropRestrictedRole(t, admin, context.Background(), dsn) })

	restricted := connectPool(t, restrictedDSN(t, dsn, restrictedRole, password))
	if _, err := restricted.ExpireInputs(ctx, 0, ""); !errors.Is(err, ErrPermissionDenied) {
		t.Fatalf("ExpireInputs with restricted role = %v; want ErrPermissionDenied", err)
	}
}
