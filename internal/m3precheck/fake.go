// SPDX-License-Identifier: Apache-2.0

package m3precheck

import (
	"context"
	"sync"
)

// FakeSemanticModel is the deterministic semantic seam for tests and wiring
// exercises. It never calls a provider and never runs any candidate content; it
// records each request so a test can assert what evidence was reviewed and that
// the request carried no execution handle.
type FakeSemanticModel struct {
	// Model is the same-model reference reported to the host.
	Model string
	// Response is the returned review when Err is nil.
	Response ReviewResponse
	// Err, when non-nil, makes every review fail.
	Err error

	mu       sync.Mutex
	requests []ReviewRequest
}

// NewFakeSemanticModel returns a fake that reports the given verdict under the
// "same-model:fake" reference with no findings.
func NewFakeSemanticModel(verdict Verdict) *FakeSemanticModel {
	return &FakeSemanticModel{
		Model:    "same-model:fake",
		Response: ReviewResponse{Model: "same-model:fake", Verdict: verdict},
	}
}

// Review implements SemanticModel.
func (f *FakeSemanticModel) Review(_ context.Context, req ReviewRequest) (ReviewResponse, error) {
	f.mu.Lock()
	f.requests = append(f.requests, req)
	response := f.Response
	err := f.Err
	f.mu.Unlock()
	if response.Model == "" {
		response.Model = f.Model
	}
	return response, err
}

// Requests returns a copy of the recorded review requests.
func (f *FakeSemanticModel) Requests() []ReviewRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]ReviewRequest(nil), f.requests...)
}

// Calls reports how many semantic reviews this fake received.
func (f *FakeSemanticModel) Calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}
