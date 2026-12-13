// SPDX-License-Identifier: Apache-2.0

package titlegen

import (
	"context"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// Store is the narrow persistence seam the title service needs. Both the
// PostgreSQL authority and the SQLite bootstrap backend implement it through
// sessioninput.Store; the service never sees a backend-specific type.
type Store interface {
	// GetSession reads one session in scope. A session owned by another scope is
	// reported exactly like a missing one (found=false).
	GetSession(ctx context.Context, ref sessioninput.SessionRef, scope sessioninput.Scope) (found bool, entry sessioninput.SessionEntry, err error)

	// SetSessionTitle writes a title with its source and the optional
	// compare-and-swap precondition. A stale precondition writes nothing and
	// reports VersionMismatch.
	SetSessionTitle(ctx context.Context, ref sessioninput.SessionRef, scope sessioninput.Scope, title string, source sessioninput.TitleSource, expectedVersion *int) (sessioninput.TitleUpdateResult, error)
}

// Generator performs one real title generation. It is the only place a model is
// contacted; the production implementation is RouterGenerator over the
// managed-call adapter, and tests inject a fake so no test needs a provider.
type Generator interface {
	GenerateTitle(ctx context.Context, req GeneratorRequest) (TitleCandidate, error)
}

// GeneratorRequest is one generation attempt. CallID is the canonical UUID v4
// the managed wire keys the call by; the service supplies a fresh one per
// attempt, so a later compaction refresh is a distinct managed call.
type GeneratorRequest struct {
	Scope   sessioninput.Scope
	Session sessioninput.SessionRef
	CallID  string
	// Text is the bounded content the model sees: the admitted first input or
	// the compaction summary. The service never passes full session history.
	Text string
}

// TitleCandidate is raw model output plus the metadata the service records. The
// title is not cleaned here; the service applies CleanTitle.
type TitleCandidate struct {
	Title string
	Model string
	Usage TokenUsage
}

// TokenUsage is the provider usage of one title call. It is audit metadata, not
// a bill.
type TokenUsage struct {
	PromptTokens     int64
	CompletionTokens int64
	TotalTokens      int64
}
