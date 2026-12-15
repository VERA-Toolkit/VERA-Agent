// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// ContextSnapshotSchema identifies the canonical snapshot encoding that enters
// the prefix hash. Changing the encoding changes every derived prefix hash and
// must therefore be a new schema value, never an in-place edit.
const ContextSnapshotSchema = "vera.context.snapshot/v1"

// ContextSnapshot is a frozen view of the model-visible context of one run:
// the admitted user prompt plus the paired tool rounds the model actually saw.
// It is built by the kernel from the run facts; a Compactor receives it by
// value and must treat it as read-only. PrefixHash covers the original sequence
// only: appending a derived segment never changes it. SizeBytes is the size of
// the canonical snapshot encoding (a deterministic budget proxy, not a provider
// token count).
type ContextSnapshot struct {
	SchemaVersion     string                  `json:"schema_version"`
	GovernanceVersion string                  `json:"governance_version"`
	Scope             sessioninput.Scope      `json:"scope"`
	Session           sessioninput.SessionRef `json:"session"`
	Prompt            string                  `json:"prompt"`
	ToolBatches       []ToolBatchSummary      `json:"tool_batches"`
	PrefixHash        string                  `json:"prefix_hash"`
	SizeBytes         int64                   `json:"size_bytes"`
}

// snapshotPrefix is the canonical hash input of a snapshot. Derived segments
// are intentionally absent: they are appended after the prefix and can never
// feed back into its hash.
type snapshotPrefix struct {
	SchemaVersion     string             `json:"schema_version"`
	GovernanceVersion string             `json:"governance_version"`
	Scope             string             `json:"scope"`
	Session           string             `json:"session"`
	Prompt            string             `json:"prompt"`
	ToolBatches       []ToolBatchSummary `json:"tool_batches"`
}

// NewContextSnapshot validates the call/result pairing and deep-copies the
// model-visible sequence into a frozen snapshot with its prefix hash and size.
func NewContextSnapshot(governanceVersion string, scope sessioninput.Scope, session sessioninput.SessionRef, prompt string, batches []ToolBatchSummary) (ContextSnapshot, error) {
	if strings.TrimSpace(governanceVersion) == "" {
		return ContextSnapshot{}, fmt.Errorf("%w: compaction needs a governance version", ErrInvalid)
	}
	if scope == "" || session == "" {
		return ContextSnapshot{}, fmt.Errorf("%w: compaction snapshot needs a scope and a session", ErrInvalid)
	}
	frozen, err := cloneToolBatches(batches)
	if err != nil {
		return ContextSnapshot{}, err
	}
	snapshot := ContextSnapshot{
		SchemaVersion:     ContextSnapshotSchema,
		GovernanceVersion: governanceVersion,
		Scope:             scope,
		Session:           session,
		Prompt:            prompt,
		ToolBatches:       frozen,
	}
	canonical, err := snapshot.canonicalPrefix()
	if err != nil {
		return ContextSnapshot{}, err
	}
	snapshot.PrefixHash = DigestText(string(canonical))
	snapshot.SizeBytes = int64(len(canonical))
	return snapshot, nil
}

// VerifyFrozen recomputes the canonical prefix hash and size from the snapshot
// content. A snapshot that was mutated after creation, or a literal that never
// carried a valid hash, is rejected.
func (s ContextSnapshot) VerifyFrozen() error {
	if s.SchemaVersion != ContextSnapshotSchema {
		return fmt.Errorf("%w: unsupported context snapshot schema %q", ErrInvalid, s.SchemaVersion)
	}
	if strings.TrimSpace(s.GovernanceVersion) == "" || s.Scope == "" || s.Session == "" {
		return fmt.Errorf("%w: context snapshot identity is incomplete", ErrInvalid)
	}
	if _, err := cloneToolBatches(s.ToolBatches); err != nil {
		return err
	}
	canonical, err := s.canonicalPrefix()
	if err != nil {
		return err
	}
	if got := DigestText(string(canonical)); got != s.PrefixHash {
		return fmt.Errorf("%w: context snapshot prefix hash does not match its content", ErrInvalid)
	}
	if int64(len(canonical)) != s.SizeBytes {
		return fmt.Errorf("%w: context snapshot size does not match its content", ErrInvalid)
	}
	return nil
}

// canonicalPrefix returns the deterministic bytes of the original sequence.
func (s ContextSnapshot) canonicalPrefix() ([]byte, error) {
	return json.Marshal(snapshotPrefix{
		SchemaVersion:     s.SchemaVersion,
		GovernanceVersion: s.GovernanceVersion,
		Scope:             string(s.Scope),
		Session:           string(s.Session),
		Prompt:            s.Prompt,
		ToolBatches:       s.ToolBatches,
	})
}

// cloneToolBatches deep-copies the paired rounds and rejects any broken call /
// result pairing: every call needs one result with the same call id and tool.
func cloneToolBatches(in []ToolBatchSummary) ([]ToolBatchSummary, error) {
	if in == nil {
		return nil, nil
	}
	out := make([]ToolBatchSummary, len(in))
	for i := range in {
		batch := &in[i]
		if len(batch.Calls) != len(batch.Results) {
			return nil, fmt.Errorf("%w: tool batch %q has %d calls and %d results", ErrInvalid, batch.BatchID, len(batch.Calls), len(batch.Results))
		}
		copied := ToolBatchSummary{BatchID: batch.BatchID, Partial: batch.Partial, Text: batch.Text}
		if batch.Calls != nil {
			copied.Calls = make([]ToolCall, len(batch.Calls))
		}
		if batch.Results != nil {
			copied.Results = make([]ToolCallResult, len(batch.Results))
		}
		for j := range batch.Calls {
			call, result := batch.Calls[j], batch.Results[j]
			if call.ToolCallID == "" || call.Tool == "" {
				return nil, fmt.Errorf("%w: tool batch %q has an incomplete call", ErrInvalid, batch.BatchID)
			}
			if result.ToolCallID != call.ToolCallID || result.Tool != call.Tool {
				return nil, fmt.Errorf("%w: tool batch %q pairs call %q with result %q", ErrInvalid, batch.BatchID, call.ToolCallID, result.ToolCallID)
			}
			copied.Calls[j] = ToolCall{ToolCallID: call.ToolCallID, Tool: call.Tool, Arguments: cloneRaw(call.Arguments)}
			copied.Results[j] = cloneToolResult(result)
		}
		out[i] = copied
	}
	return out, nil
}

func cloneRaw(raw json.RawMessage) json.RawMessage {
	if raw == nil {
		return nil
	}
	return append(json.RawMessage(nil), raw...)
}

func cloneToolResult(result ToolCallResult) ToolCallResult {
	out := result
	out.Output = cloneRaw(result.Output)
	if result.Error != nil {
		copied := *result.Error
		out.Error = &copied
	}
	return out
}

// CallUsage is the provider-reported token usage of one compaction call. A nil
// *CallUsage means the provider did not report usage: unknown is preserved and
// never zero-filled. CachedTokens is nil when prompt token details were absent.
type CallUsage struct {
	PromptTokens     int64  `json:"prompt_tokens"`
	CompletionTokens int64  `json:"completion_tokens"`
	TotalTokens      int64  `json:"total_tokens"`
	CachedTokens     *int64 `json:"cached_tokens"`
}

// CallCost keeps the Router's cost knowledge state verbatim and, separately,
// the optional local price estimate the Router labelled non-settled. A nil
// Estimate means no estimate was reported; it is never replaced by zeros.
type CallCost struct {
	State    string         `json:"state"`
	Estimate *PriceEstimate `json:"estimate"`
}

// PriceEstimate mirrors the Router's local price estimate. Settled is carried
// verbatim: this Agent never turns an estimate into a settled bill.
type PriceEstimate struct {
	Currency       string `json:"currency"`
	Unit           string `json:"unit"`
	InputTokens    int64  `json:"input_tokens"`
	OutputTokens   int64  `json:"output_tokens"`
	InputMicroUSD  int64  `json:"input_micro_usd"`
	OutputMicroUSD int64  `json:"output_micro_usd"`
	TotalMicroUSD  int64  `json:"total_micro_usd"`
	Basis          string `json:"basis"`
	Settled        bool   `json:"settled"`
}

// CompactionAccounting is the audit record of the managed call (if any) that
// produced a derived segment.
type CompactionAccounting struct {
	Model string     `json:"model,omitempty"`
	Usage *CallUsage `json:"usage"`
	Cost  *CallCost  `json:"cost"`
}

// DerivedSegment is one append-only derived context segment. Its ID is stable
// for the same frozen snapshot, compactor kind and implementation version, so
// an idempotent replay is recognisable and never produces a second segment.
// BasePrefixHash pins the original prefix the segment was derived from; the
// prefix itself is never rewritten.
type DerivedSegment struct {
	ID                string                `json:"id"`
	Kind              string                `json:"kind"`
	Version           string                `json:"version"`
	GovernanceVersion string                `json:"governance_version"`
	BasePrefixHash    string                `json:"base_prefix_hash"`
	Text              string                `json:"text"`
	CreatedAt         time.Time             `json:"created_at"`
	Accounting        *CompactionAccounting `json:"accounting,omitempty"`
}

// Compactor is the kernel-owned replacement seam: it derives at most one
// segment from a frozen snapshot. Returning (nil, nil) means the implementation
// deliberately derives nothing (the no-op component). It must not edit the
// snapshot or the original context. Policy (prompting, bounds, model choice)
// lives in components/compaction, never in the kernel.
type Compactor interface {
	Compact(ctx context.Context, snapshot ContextSnapshot) (*DerivedSegment, error)
}

// CompactionConfig turns the optional auto-compaction seam on for one service.
// The zero value of Config.Compaction (nil) is disabled: no snapshot is built
// and no Compactor is invoked. Enabling requires an explicit positive threshold,
// a governance version and a Compactor; there is no invented default.
type CompactionConfig struct {
	Compactor         Compactor
	ThresholdBytes    int64
	GovernanceVersion string
}

// maxTrackedCompactionSessions bounds the once-per-session trigger memory so a
// long-lived process cannot grow it without limit.
const maxTrackedCompactionSessions = 1024

// Bounded failure reasons recorded on a context.compaction_failed event.
const (
	CompactionReasonFailed          = "compaction_failed"
	CompactionReasonInvalidSegment  = "invalid_compaction_segment"
	CompactionReasonInvalidSnapshot = "invalid_context_snapshot"
	CompactionReasonRecordStorage   = "compaction_record_storage"
)

// compactionAppliedRecord is the durable event payload after a derived segment
// was validated and appended. The original snapshot prefix hash is repeated so
// a reader can prove the segment is anchored to the unchanged prefix.
type compactionAppliedRecord struct {
	Outcome       string         `json:"outcome"`
	PrefixHash    string         `json:"prefix_hash"`
	SnapshotBytes int64          `json:"snapshot_bytes"`
	Segment       DerivedSegment `json:"segment"`
}

// compactionFailedRecord reports a failed or invalid compaction attempt. It
// deliberately carries no segment: a failure never produces a derived segment.
type compactionFailedRecord struct {
	Outcome string `json:"outcome"`
	Reason  string `json:"reason"`
}

// DerivedSegmentID is the deterministic identity of a derived segment for a
// snapshot and implementation. It depends on the frozen prefix and the
// component version, never on wall-clock time or model output text.
func DerivedSegmentID(snapshot ContextSnapshot, kind, version string) string {
	sum := sha256.Sum256([]byte("vera.derived-segment/v1|" +
		string(snapshot.Scope) + "|" + string(snapshot.Session) + "|" +
		snapshot.GovernanceVersion + "|" + snapshot.PrefixHash + "|" + kind + "|" + version))
	return "derived:" + hex.EncodeToString(sum[:])
}

// NewDerivedSegment builds a derived segment anchored to the frozen snapshot.
// The snapshot must verify; the text must be non-empty; accounting is deep
// copied. The stable ID is derived from the snapshot and implementation only.
func NewDerivedSegment(snapshot ContextSnapshot, kind, version, text string, at time.Time, accounting *CompactionAccounting) (DerivedSegment, error) {
	if err := snapshot.VerifyFrozen(); err != nil {
		return DerivedSegment{}, err
	}
	if strings.TrimSpace(kind) == "" || strings.TrimSpace(version) == "" {
		return DerivedSegment{}, fmt.Errorf("%w: derived segment needs a compactor kind and version", ErrInvalid)
	}
	if strings.TrimSpace(text) == "" {
		return DerivedSegment{}, fmt.Errorf("%w: derived segment text is empty", ErrInvalid)
	}
	if at.IsZero() {
		return DerivedSegment{}, fmt.Errorf("%w: derived segment needs a creation time", ErrInvalid)
	}
	copied := cloneAccounting(accounting)
	if err := validateAccounting(copied); err != nil {
		return DerivedSegment{}, err
	}
	return DerivedSegment{
		ID:                DerivedSegmentID(snapshot, kind, version),
		Kind:              kind,
		Version:           version,
		GovernanceVersion: snapshot.GovernanceVersion,
		BasePrefixHash:    snapshot.PrefixHash,
		Text:              text,
		CreatedAt:         at,
		Accounting:        copied,
	}, nil
}

// VerifyDerivedSegment checks that a Compactor's output is anchored to the
// frozen snapshot: correct stable ID, unchanged governance version and prefix
// hash, non-empty text. It also re-verifies the snapshot, so a Compactor that
// mutated its copy of the snapshot cannot produce an accepted segment.
func VerifyDerivedSegment(snapshot ContextSnapshot, segment DerivedSegment) error {
	if err := snapshot.VerifyFrozen(); err != nil {
		return err
	}
	if strings.TrimSpace(segment.Kind) == "" || strings.TrimSpace(segment.Version) == "" {
		return fmt.Errorf("%w: derived segment needs a compactor kind and version", ErrInvalid)
	}
	if segment.GovernanceVersion != snapshot.GovernanceVersion {
		return fmt.Errorf("%w: derived segment governance version changed", ErrInvalid)
	}
	if segment.BasePrefixHash != snapshot.PrefixHash {
		return fmt.Errorf("%w: derived segment does not anchor to the frozen prefix", ErrInvalid)
	}
	if strings.TrimSpace(segment.Text) == "" {
		return fmt.Errorf("%w: derived segment text is empty", ErrInvalid)
	}
	if segment.CreatedAt.IsZero() {
		return fmt.Errorf("%w: derived segment needs a creation time", ErrInvalid)
	}
	if segment.ID != DerivedSegmentID(snapshot, segment.Kind, segment.Version) {
		return fmt.Errorf("%w: derived segment id is not stable for its snapshot and implementation", ErrInvalid)
	}
	return validateAccounting(segment.Accounting)
}

// AppendDerivedSegment appends one verified derived segment to existing without
// mutating existing (append-only; original prefix and earlier derived segments
// are never rewritten). Re-appending the identical stable ID and content is
// idempotent and returns an unchanged copy; the same ID with different content
// is a conflict.
func AppendDerivedSegment(existing []DerivedSegment, snapshot ContextSnapshot, segment DerivedSegment) ([]DerivedSegment, error) {
	if err := VerifyDerivedSegment(snapshot, segment); err != nil {
		return existing, err
	}
	for i := range existing {
		if existing[i].ID != segment.ID {
			continue
		}
		if reflect.DeepEqual(existing[i], segment) {
			out := make([]DerivedSegment, len(existing))
			copy(out, existing)
			return out, nil
		}
		return existing, fmt.Errorf("%w: derived segment id %s already exists with different content", ErrConflict, segment.ID)
	}
	out := make([]DerivedSegment, len(existing)+1)
	copy(out, existing)
	out[len(existing)] = segment
	return out, nil
}

func cloneAccounting(in *CompactionAccounting) *CompactionAccounting {
	if in == nil {
		return nil
	}
	out := *in
	if in.Usage != nil {
		usage := *in.Usage
		if in.Usage.CachedTokens != nil {
			cached := *in.Usage.CachedTokens
			usage.CachedTokens = &cached
		}
		out.Usage = &usage
	}
	if in.Cost != nil {
		cost := *in.Cost
		if in.Cost.Estimate != nil {
			estimate := *in.Cost.Estimate
			cost.Estimate = &estimate
		}
		out.Cost = &cost
	}
	return &out
}

func validateAccounting(accounting *CompactionAccounting) error {
	if accounting == nil || accounting.Cost == nil {
		return nil
	}
	if strings.TrimSpace(accounting.Cost.State) == "" {
		return fmt.Errorf("%w: compaction cost state is required when cost is reported", ErrInvalid)
	}
	return nil
}
