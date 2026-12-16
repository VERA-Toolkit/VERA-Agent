// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ThinkingMode is the explicit provider thinking switch of one run. It is
// decided once by the trusted host configuration and bound into the immutable
// run snapshot; a model never supplies or changes it.
type ThinkingMode string

const (
	ThinkingDisabled ThinkingMode = "disabled"
	ThinkingEnabled  ThinkingMode = "enabled"
)

// ReasoningEffort is the closed effort vocabulary of an enabled thinking run.
// Aliases such as none/minimal/medium/xhigh/ultra are deliberately absent: the
// provider accepts them, but the VERA contract does not.
type ReasoningEffort string

const (
	ReasoningEffortLow  ReasoningEffort = "low"
	ReasoningEffortHigh ReasoningEffort = "high"
	ReasoningEffortMax  ReasoningEffort = "max"
)

// Environment variables of the trusted host thinking configuration. Values are
// validated locally before any upstream request; an invalid value fails the
// host startup instead of reaching the provider.
const (
	EnvThinkingMode    = "VERA_AGENT_THINKING_MODE"
	EnvReasoningEffort = "VERA_AGENT_REASONING_EFFORT"
)

// ThinkingSnapshot is the immutable thinking policy of one run: mode plus the
// effort of an enabled run. The zero value normalizes to disabled.
type ThinkingSnapshot struct {
	Mode   ThinkingMode    `json:"mode"`
	Effort ReasoningEffort `json:"effort,omitempty"`
}

// NewThinkingSnapshot validates a raw host configuration pair. An empty mode
// means the default disabled mode; an empty effort is legal only for disabled.
func NewThinkingSnapshot(mode, effort string) (ThinkingSnapshot, error) {
	return ThinkingSnapshot{Mode: ThinkingMode(mode), Effort: ReasoningEffort(effort)}.Normalized()
}

// Normalized validates the snapshot and returns the canonical value. Enabled
// requires one of low/high/max; disabled forbids an effort.
func (t ThinkingSnapshot) Normalized() (ThinkingSnapshot, error) {
	if t.Mode == "" {
		if t.Effort != "" {
			return ThinkingSnapshot{}, fmt.Errorf("%w: reasoning effort requires enabled thinking", ErrInvalid)
		}
		return ThinkingSnapshot{Mode: ThinkingDisabled}, nil
	}
	switch t.Mode {
	case ThinkingDisabled:
		if t.Effort != "" {
			return ThinkingSnapshot{}, fmt.Errorf("%w: disabled thinking must not carry a reasoning effort", ErrInvalid)
		}
		return ThinkingSnapshot{Mode: ThinkingDisabled}, nil
	case ThinkingEnabled:
		switch t.Effort {
		case ReasoningEffortLow, ReasoningEffortHigh, ReasoningEffortMax:
			return ThinkingSnapshot{Mode: ThinkingEnabled, Effort: t.Effort}, nil
		default:
			return ThinkingSnapshot{}, fmt.Errorf("%w: enabled thinking requires reasoning effort low, high or max", ErrInvalid)
		}
	default:
		return ThinkingSnapshot{}, fmt.Errorf("%w: unknown thinking mode", ErrInvalid)
	}
}

// Enabled reports whether the snapshot is a validated enabled thinking policy.
func (t ThinkingSnapshot) Enabled() bool { return t.Mode == ThinkingEnabled && t.Effort != "" }

// LoadThinkingSnapshot reads the host thinking configuration from getenv. A
// missing mode selects the contract default disabled; an invalid value is an
// error that never contains a configured value.
func LoadThinkingSnapshot(getenv func(string) string) (ThinkingSnapshot, error) {
	if getenv == nil {
		return ThinkingSnapshot{Mode: ThinkingDisabled}, nil
	}
	snapshot, err := NewThinkingSnapshot(getenv(EnvThinkingMode), getenv(EnvReasoningEffort))
	if err != nil {
		return ThinkingSnapshot{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return snapshot, nil
}

// ModelIdentity is the transport-owned part of a run's model binding. A model
// adapter exposes it so the run persists what it actually asked for; the run
// owns the thinking snapshot, protocol-independent tool digest and binding.
type ModelIdentity struct {
	RequestedModel string `json:"requested_model,omitempty"`
	Protocol       string `json:"protocol,omitempty"`
}

// ModelIdentitySource is the optional seam a Model implements when it has a
// transport identity to bind into the persisted run snapshot.
type ModelIdentitySource interface {
	ModelIdentity() ModelIdentity
}

// ModelBinding is the immutable binding persisted with every controlled model
// round: configured/requested model, protocol, thinking mode/effort and the
// digest of the provider-ready host function tool declarations. Recovery can
// compare it against the reconstructed run before reusing any history.
type ModelBinding struct {
	RequestedModel        string          `json:"requested_model,omitempty"`
	Protocol              string          `json:"protocol,omitempty"`
	ThinkingMode          ThinkingMode    `json:"thinking_mode"`
	ReasoningEffort       ReasoningEffort `json:"reasoning_effort,omitempty"`
	ToolDefinitionsDigest string          `json:"tool_definitions_digest"`
	// PromptVersion is the compiled prompt-template version of this run
	// snapshot. It participates in binding equality and is persisted on
	// input.accepted and every controlled model round.
	PromptVersion string `json:"prompt_version,omitempty"`
}

// ModelPromptVersionV1 is the compiled prompt-template version bound into every
// new run snapshot. A prompt change bumps it, so recovery refuses to continue a
// run whose persisted prompt version differs.
const ModelPromptVersionV1 = "vera.model-prompt/v1"

// Digest returns the stable sha256 digest of the full binding. It pins the
// history prefix a successor run continues.
func (b ModelBinding) Digest() string {
	encoded, err := json.Marshal(b)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Validate checks the binding's thinking rule consistency.
func (b ModelBinding) Validate() error {
	if strings.TrimSpace(b.RequestedModel) == "" {
		return fmt.Errorf("%w: model binding requires a requested model", ErrInvalid)
	}
	if b.Protocol != ModelProtocolOpenAIChat {
		return fmt.Errorf("%w: model binding protocol is unsupported", ErrInvalid)
	}
	if strings.TrimSpace(b.ToolDefinitionsDigest) == "" {
		return fmt.Errorf("%w: model binding requires a tool definitions digest", ErrInvalid)
	}
	if strings.TrimSpace(b.PromptVersion) == "" {
		return fmt.Errorf("%w: model binding requires a prompt version", ErrInvalid)
	}
	_, err := ThinkingSnapshot{Mode: b.ThinkingMode, Effort: b.ReasoningEffort}.Normalized()
	if err != nil {
		return fmt.Errorf("%w: model binding: %v", ErrInvalid, err)
	}
	return nil
}

// ToolDefinitionsDigest renders a deterministic sha256 digest of the
// provider-ready host function tool declarations in declaration order.
func ToolDefinitionsDigest(definitions []ToolDefinition) string {
	type digestTool struct {
		Name        string          `json:"name"`
		Description string          `json:"description,omitempty"`
		Parameters  json.RawMessage `json:"parameters,omitempty"`
	}
	projected := make([]digestTool, 0, len(definitions))
	for _, definition := range definitions {
		projected = append(projected, digestTool{
			Name: definition.Name, Description: definition.Description, Parameters: definition.Parameters,
		})
	}
	encoded, err := json.Marshal(projected)
	if err != nil {
		encoded = []byte("[]")
	}
	sum := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Reasoning provenance and state vocabulary of persisted model rounds. A
// present reasoning value is only ever accepted from the provider transport of
// the same run; legacy facts predate the controlled schema and stay
// legacy/unavailable without backfill.
const (
	ReasoningProvenanceProvider = "provider"
	ReasoningStatePresent       = "present"
	ReasoningStateAbsent        = "absent"
	ReasoningStateDisabled      = "disabled"
	ReasoningStateLegacy        = "legacy"
)

// ModelHistorySchemaV1 identifies the controlled per-round model history
// payload carried on the non-wire model.replied fact-plane fact.
const ModelHistorySchemaV1 = "vera.model-history/v1"

// ModelProtocolOpenAIChat is the only provider protocol bound into controlled
// model history in this slice.
const ModelProtocolOpenAIChat = "openai-chat"

// Controlled history status. Only complete (successful received reply with a
// complete finish reason) rounds may be replayed; incomplete rounds are kept
// for diagnostics but fail closed in VerifyBinding/ToolBatches.
const (
	HistoryStatusComplete   = "complete"
	HistoryStatusIncomplete = "incomplete"
)

// Bounds on controlled history loading/reconstruction.
const (
	maxModelHistoryRounds = 256
	maxModelHistoryFacts  = 4096
	maxModelHistoryBytes  = 32 << 20
)

// ErrModelHistoryUnavailable reports a controlled model history that cannot be
// reused: legacy/unavailable rounds, a missing or empty required reasoning
// value, an incomplete tool batch or a binding mismatch. Callers fail closed.
var ErrModelHistoryUnavailable = errors.New("runflow: controlled model history unavailable")

// providerPresentReasoning reports whether the provider returned the reasoning
// key at all (pointer presence) with the provider provenance of this run. The
// value may be the empty string: present-empty is distinct from absent and is
// persisted/read as present with an empty value.
func providerPresentReasoning(result GenerateResult) bool {
	return result.ReasoningPresent && result.ReasoningProvenance == ReasoningProvenanceProvider
}

// usableProviderReasoning reports whether a model result carries a non-empty
// reasoning value with provider provenance. This is the replay/tool-round
// capability predicate: C5 still refuses to replay an empty reasoning value,
// while persistence and history decoding preserve present-empty faithfully.
func usableProviderReasoning(result GenerateResult) bool {
	return providerPresentReasoning(result) && result.ReasoningContent != ""
}
