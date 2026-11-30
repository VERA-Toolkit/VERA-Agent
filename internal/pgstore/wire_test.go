// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

func testValidRequest(t *testing.T) sessioninput.Request {
	t.Helper()
	target := sessioninput.NewSessionTarget()
	premise, err := sessioninput.FrozenBasisPremise("basis-1")
	if err != nil {
		t.Fatalf("FrozenBasisPremise: %v", err)
	}
	content, err := sessioninput.BodyContent("hello")
	if err != nil {
		t.Fatalf("BodyContent: %v", err)
	}
	return sessioninput.Request{
		Identity: sessioninput.Identity{
			Version: sessioninput.SupportedContractVersion,
			Scope:   "scope-a",
			Kind:    sessioninput.OperationKindSessionInput,
			ID:      "op-1",
		},
		Binding: sessioninput.ContentBinding{Target: target, Premise: premise, Content: content},
	}
}

// The wiring entry news a real pgstore.Store and hands it to a real Gate. With
// the still-undecided access supplier in place, Admit must refuse deterministically
// and never reach the (unconnected) store.
func TestNewSessionInputGateRefusesUntilAccessSupplierDecided(t *testing.T) {
	p, err := NewPool("postgres://nobody@127.0.0.1:1/nope?sslmode=disable")
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}

	gate, err := NewSessionInputGate(p, nil, UndecidedAccessVerifier)
	if err != nil {
		t.Fatalf("NewSessionInputGate: %v", err)
	}
	if gate == nil {
		t.Fatal("NewSessionInputGate returned nil gate")
	}

	req := testValidRequest(t)
	res, err := gate.Admit(context.Background(), sessioninput.Access{GrantedScope: "scope-a"}, req)
	if err != nil {
		t.Fatalf("Admit returned a technical error before reaching the store: %v", err)
	}
	if res != (sessioninput.Refused{Reason: sessioninput.RefusalDenied}) {
		t.Fatalf("Admit = %+v; want Refused{denied} from the undecided access supplier", res)
	}
}

func TestNewSessionInputGateValidatesInputs(t *testing.T) {
	if _, err := NewSessionInputGate(nil, nil, UndecidedAccessVerifier); err == nil {
		t.Fatal("NewSessionInputGate(nil pool) succeeded; want error")
	}
	p, err := NewPool("postgres://nobody@127.0.0.1:1/nope?sslmode=disable")
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	if _, err := NewSessionInputGate(p, nil, nil); err == nil {
		t.Fatal("NewSessionInputGate(nil access) succeeded; want error")
	}
}
