// SPDX-License-Identifier: Apache-2.0

package titlegen

import (
	"context"
	"errors"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall"
)

// fakeTitleCaller records the managed-call request and returns a scripted
// result. It proves the Router generator only converts and never adds policy.
type fakeTitleCaller struct {
	request managedcall.TitleRequest
	result  managedcall.TitleResult
	err     error
	calls   int
}

func (f *fakeTitleCaller) GenerateTitle(_ context.Context, req managedcall.TitleRequest) (managedcall.TitleResult, error) {
	f.calls++
	f.request = req
	return f.result, f.err
}

func TestRouterGeneratorConvertsRequestAndResult(t *testing.T) {
	caller := &fakeTitleCaller{result: managedcall.TitleResult{
		Title: "Fix the parser bug",
		Model: "fake-model",
		Usage: managedcall.TokenUsage{PromptTokens: 3, CompletionTokens: 5, TotalTokens: 8},
	}}
	gen := newRouterGenerator(caller)

	candidate, err := gen.GenerateTitle(context.Background(), GeneratorRequest{
		Scope: testScope, Session: testSession, CallID: "call-1", Text: "fix it",
	})
	if err != nil {
		t.Fatalf("GenerateTitle: %v", err)
	}
	if caller.request.Session != string(testSession) || caller.request.Scope != string(testScope) ||
		caller.request.CallID != "call-1" || caller.request.Text != "fix it" {
		t.Fatalf("managed request = %+v; want the converted request", caller.request)
	}
	if candidate.Title != "Fix the parser bug" || candidate.Model != "fake-model" ||
		candidate.Usage != (TokenUsage{PromptTokens: 3, CompletionTokens: 5, TotalTokens: 8}) {
		t.Fatalf("candidate = %+v; want the converted result", candidate)
	}
}

func TestRouterGeneratorPropagatesFailure(t *testing.T) {
	caller := &fakeTitleCaller{err: errors.New("provider down")}
	gen := newRouterGenerator(caller)
	if _, err := gen.GenerateTitle(context.Background(), GeneratorRequest{Scope: testScope, Session: testSession, Text: "fix it"}); err == nil {
		t.Fatal("GenerateTitle = nil error; want the caller failure")
	}
}

func TestNewRouterGeneratorRequiresAnAdapter(t *testing.T) {
	if _, err := NewRouterGenerator(nil); err == nil {
		t.Fatal("NewRouterGenerator(nil) = nil error")
	}
}
