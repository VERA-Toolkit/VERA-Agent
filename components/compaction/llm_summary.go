// SPDX-License-Identifier: Apache-2.0

package compaction

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall"
	"github.com/VERA-Toolkit/VERA-Agent/internal/storeid"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// Bounds of the llm-summary-v0 policy. The transcript is rendered from the
// frozen snapshot and bounded to maxTranscriptBytes before the managed call;
// the summary must be non-empty and at most maxSummaryTextBytes after trim. A
// violation is a reported failure, never a truncated "success".
const (
	maxTranscriptBytes   = 24 << 10
	maxSummaryTextBytes  = 16 << 10
	transcriptCutMarker  = "\n[transcript truncated]"
	reasonEmptySummary   = "empty_summary"
	reasonSummaryTooLong = "summary_too_long"
)

// summaryCaller is the one managed-call operation llm-summary-v0 needs: the
// production implementation is the managed-call adapter over the configured
// Router, and tests inject a fake without any provider.
type summaryCaller interface {
	GenerateSummary(ctx context.Context, req managedcall.SummaryRequest) (managedcall.SummaryResult, error)
}

// LLMSummaryConfig carries the component's injectable collaborators. The zero
// value uses a random canonical UUID v4 per call, time.Now and no call counter.
type LLMSummaryConfig struct {
	// OnModelCall, when non-nil, is invoked once before the single managed
	// call of one attempt. The development host uses it to count model calls.
	OnModelCall func()
	// NewCallID returns the managed-call UUID of one attempt. Nil means a
	// random canonical UUID v4.
	NewCallID func() (string, error)
	// Now is the clock recorded on the derived segment. Nil means time.Now.
	Now func() time.Time
}

// LLMSummaryV0 is the default Compactor: it asks the configured Router for one
// summary of the frozen snapshot through a single managed call, and returns a
// derived segment carrying its usage/cost facts. It performs no retry and no
// fallback; any failure produces no derived segment.
type LLMSummaryV0 struct {
	caller      summaryCaller
	onModelCall func()
	newCallID   func() (string, error)
	now         func() time.Time
}

var _ runflow.Compactor = (*LLMSummaryV0)(nil)

// NewLLMSummaryV0 wraps a managed-call adapter as the default compactor. It
// performs no I/O.
func NewLLMSummaryV0(adapter *managedcall.Adapter, cfg LLMSummaryConfig) (*LLMSummaryV0, error) {
	if adapter == nil {
		return nil, errors.New("compaction: managed-call adapter is required")
	}
	return newLLMSummaryV0(adapter, cfg), nil
}

// newLLMSummaryV0 wraps any summary caller; tests use it with a fake.
func newLLMSummaryV0(caller summaryCaller, cfg LLMSummaryConfig) *LLMSummaryV0 {
	component := &LLMSummaryV0{
		caller:      caller,
		onModelCall: cfg.OnModelCall,
		newCallID:   cfg.NewCallID,
		now:         cfg.Now,
	}
	if component.newCallID == nil {
		component.newCallID = defaultCallID
	}
	if component.now == nil {
		component.now = time.Now
	}
	return component
}

// Descriptor implements the component declaration.
func (c *LLMSummaryV0) Descriptor() Descriptor {
	return Descriptor{
		Name:             NameLLMSummaryV0,
		Version:          VersionLLMSummaryV0,
		DerivesSegment:   true,
		ManagedModelCall: true,
	}
}

// Compact implements runflow.Compactor with exactly one managed summary call
// per invocation. A failed call, an empty or over-long summary returns an error
// and a nil segment: no derived segment exists for a failed compaction. The
// returned segment preserves unknown usage/cost as nil/unknown, never zeros.
func (c *LLMSummaryV0) Compact(ctx context.Context, snapshot runflow.ContextSnapshot) (*runflow.DerivedSegment, error) {
	if err := snapshot.VerifyFrozen(); err != nil {
		return nil, err
	}
	callID, err := c.newCallID()
	if err != nil {
		return nil, fmt.Errorf("compaction: generate call id: %w", err)
	}
	if strings.TrimSpace(callID) == "" {
		return nil, errors.New("compaction: generated call id is empty")
	}
	if c.onModelCall != nil {
		c.onModelCall()
	}
	result, err := c.caller.GenerateSummary(ctx, managedcall.SummaryRequest{
		Session: string(snapshot.Session),
		Scope:   string(snapshot.Scope),
		CallID:  callID,
		Text:    renderTranscript(snapshot, maxTranscriptBytes),
	})
	if err != nil {
		return nil, err
	}
	summary := strings.TrimSpace(result.Summary)
	if summary == "" {
		return nil, runflow.NewModelFailure(reasonEmptySummary, nil)
	}
	if len(summary) > maxSummaryTextBytes {
		return nil, runflow.NewModelFailure(reasonSummaryTooLong, nil)
	}
	segment, err := runflow.NewDerivedSegment(snapshot, NameLLMSummaryV0, VersionLLMSummaryV0, summary, c.now(), accountingFrom(result))
	if err != nil {
		return nil, err
	}
	return &segment, nil
}

// accountingFrom maps the managed-call facts onto the kernel accounting record.
// Unknown usage stays nil and an absent estimate stays nil; the cost state is
// carried verbatim and falls back to "unknown", never to a zero amount.
func accountingFrom(result managedcall.SummaryResult) *runflow.CompactionAccounting {
	accounting := &runflow.CompactionAccounting{Model: result.Model, Cost: &runflow.CallCost{State: result.Cost.State}}
	if strings.TrimSpace(accounting.Cost.State) == "" {
		accounting.Cost.State = "unknown"
	}
	if result.Usage != nil {
		accounting.Usage = &runflow.CallUsage{
			PromptTokens:     result.Usage.PromptTokens,
			CompletionTokens: result.Usage.CompletionTokens,
			TotalTokens:      result.Usage.TotalTokens,
		}
		if result.Usage.CachedTokens != nil {
			cached := *result.Usage.CachedTokens
			accounting.Usage.CachedTokens = &cached
		}
	}
	if estimate := result.Cost.Estimate; estimate != nil {
		accounting.Cost.Estimate = &runflow.PriceEstimate{
			Currency:       estimate.Currency,
			Unit:           estimate.Unit,
			InputTokens:    estimate.InputTokens,
			OutputTokens:   estimate.OutputTokens,
			InputMicroUSD:  estimate.InputMicroUSD,
			OutputMicroUSD: estimate.OutputMicroUSD,
			TotalMicroUSD:  estimate.TotalMicroUSD,
			Basis:          estimate.Basis,
			Settled:        estimate.Settled,
		}
	}
	return accounting
}

// defaultCallID returns a random canonical UUID v4 for one summary attempt.
func defaultCallID() (string, error) {
	raw, err := storeid.NewUUIDv4()
	if err != nil {
		return "", err
	}
	return storeid.FormatUUID(raw), nil
}
