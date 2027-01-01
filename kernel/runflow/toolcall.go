// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/tools"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// This file defines the M2-B tool lifecycle vocabulary on top of the tool
// execution seam: the model-facing tool-call proposal, the host range permit,
// the precheck/approval binding, the per-call dispositions and the synthetic
// tool result that closes every call. The M2 host injects the compiled read-only
// table (internal/tools); the M3 task-bound host injects the task's read-only
// table plus its compiled write tools, and this vocabulary does not change.
//
// The contract follows the 2026-12-05 M2 grill decisions D5-D8:
//
//   - approval is a range permit for calls inside the fixed root; every
//     proposal still carries a version and a fingerprint, so a changed
//     proposal can never ride an old decision;
//   - denied, unavailable and expired are distinct outcomes; a call outside the
//     fixed root is unavailable, never an interactive approval;
//   - every call is closed by exactly one durable disposition record and one
//     paired synthetic result; partial is a batch-level fact only;
//   - supplementary input invalidates proposals prechecked but not yet
//     executed; Stop before the action admission point cancels, Stop after it
//     cancels the run context so a cancellation-aware executor (#477) can abort
//     the in-flight call, which still settles honestly and is never rewritten
//     as a pre-action cancellation.

// Bounds for model-supplied tool call fields. They are Go-side limits, not
// frozen wire values: a call beyond a bound is refused, never truncated into a
// half-shaped proposal.
const (
	// DefaultMaxToolRounds bounds how many model tool rounds one run may take.
	// The zero Config value means this default. Only a round that actually
	// executed at least one call consumes this budget: a refusal does not
	// consume a retry round (ADR-059 Q3).
	DefaultMaxToolRounds = 4
	// DefaultMaxRefusedToolRounds bounds how many consecutive tool rounds may be
	// refused without executing anything. It is the absolute termination bound
	// of a model that keeps proposing refused calls: an all-refused round does
	// not consume DefaultMaxToolRounds, so without this cap a refused-call loop
	// would never terminate. The zero Config value means this default.
	DefaultMaxRefusedToolRounds = 4
	// maxToolCallsPerProposal bounds one model turn's tool calls. A call beyond
	// the bound is closed as denied, so every proposed call still gets a record.
	maxToolCallsPerProposal = 8
	// maxToolCallIDBytes bounds the model-supplied tool call id.
	maxToolCallIDBytes = 128
	// maxToolArgumentsBytes bounds the raw argument JSON of one proposal.
	maxToolArgumentsBytes = 16 << 10
	// maxToolToolNameBytes bounds a model-supplied tool name.
	maxToolToolNameBytes = 64
	// maxToolFailureMessageBytes bounds a synthetic result error message.
	maxToolFailureMessageBytes = 200
)

// ToolCall is one complete tool proposal the model made. Arguments is the raw
// JSON object the model produced; it is validated against the compiled tool
// schema before any execution.
type ToolCall struct {
	ToolCallID string
	Tool       string
	Arguments  json.RawMessage
}

// ToolDisposition is the durable disposition of exactly one tool call. partial
// is intentionally not a per-call disposition: it is a batch-level fact, so a
// single call never claims to be partial.
type ToolDisposition string

const (
	// ToolExecuted means the call actually ran and produced a canonical result.
	ToolExecuted ToolDisposition = "executed"
	// ToolDenied means precheck, permit or policy refused the call; it never
	// ran and no success field is filled in.
	ToolDenied ToolDisposition = "denied"
	// ToolCancelled means Stop or cancellation arrived before the action
	// admission point; the call never ran.
	ToolCancelled ToolDisposition = "cancelled"
	// ToolUnknown means the execution or its result cannot be confirmed. It is
	// never rewritten as executed or cancelled.
	ToolUnknown ToolDisposition = "unknown"
	// ToolUnavailable means the call cannot be made available in this scope:
	// the executor is missing, the tool is not registered, the permit is absent
	// or the target is outside the fixed root. It never ran.
	ToolUnavailable ToolDisposition = "unavailable"
	// ToolExpired means the proposal was prechecked but its lifecycle context
	// changed before the action: a new supplementary input arrived, the
	// approval/fingerprint no longer binds, or the proposal was already
	// settled. It never ran again.
	ToolExpired ToolDisposition = "expired"
	// ToolPartial is a batch-level marker only. It is never set as the
	// disposition of one call.
	ToolPartial ToolDisposition = "partial"
)

// Valid reports whether d is one of the per-call dispositions. partial is not a
// per-call disposition.
func (d ToolDisposition) Valid() bool {
	switch d {
	case ToolExecuted, ToolDenied, ToolCancelled, ToolUnknown, ToolUnavailable, ToolExpired:
		return true
	default:
		return false
	}
}

// Reason codes carried by a tool call record and its synthetic result. Callers
// switch on these values, never on error text.
const (
	ToolReasonExecutorUnavailable = "tool_executor_unavailable"
	ToolReasonPermitUnavailable   = "permit_unavailable"
	ToolReasonPermitScope         = "permit_scope_mismatch"
	ToolReasonToolUnregistered    = "tool_unregistered"
	ToolReasonToolNotPermitted    = "tool_not_permitted"
	ToolReasonInvalidArguments    = "invalid_arguments"
	ToolReasonInvalidToolCallID   = "invalid_tool_call_id"
	ToolReasonTooManyCalls        = "too_many_tool_calls"
	ToolReasonStopBeforeAction    = "stop_before_action"
	ToolReasonInputSuperseded     = "input_superseded"
	ToolReasonProposalSettled     = "proposal_already_settled"
	ToolReasonApprovalStale       = "approval_stale"
	ToolReasonRoundLimit          = "tool_round_limit"
	ToolReasonResultUnknown       = "result_unknown"
	ToolReasonRootOutside         = "root_outside"
	ToolReasonTargetUnavailable   = "target_unavailable"
	// ToolReasonCapabilityDenied and ToolReasonCapabilityUnavailable are the
	// capability-authorization refusal vocabulary of the tool lifecycle. They
	// are distinct from the authority's closed AuthorizationReason set and from
	// the execution-policy refusal codes; a capability refusal never impersonates
	// a policy refusal.
	ToolReasonCapabilityDenied      = "capability_denied"
	ToolReasonCapabilityUnavailable = "capability_unavailable"
)

// ToolPermit is the host-injected permission surface of a run: the exact tool
// names a trusted scope may call without a per-call human approval, the permit
// version that binds each approval, and the non-secret root reference that is
// part of the proposal fingerprint. A model never supplies or extends a permit.
//
// The M2 seam injects a read-only range permit (the compiled read-only table's
// three names). The M3 task-bound seam injects a task-level permit whose tool
// list is the same read-only names plus the task's compiled write tools; the
// permit still only admits names the injected executor registers, so it can
// never widen the tool table. The permit vocabulary below is unchanged by that
// extension, and the M2 admission/backfill behaviour is byte-for-byte the same.
type ToolPermit struct {
	// Scope is the trusted scope this permit covers.
	Scope sessioninput.Scope
	// Version versions the permit. A changed permit version invalidates every
	// approval bound to the old one.
	Version int
	// RootRef is an opaque, non-secret host reference to the permitted root.
	// For the M3 task-bound seam it is the task reference.
	RootRef string
	// Tools is the set of tool names this permit covers.
	Tools []string
}

func (p ToolPermit) allows(tool string) bool {
	for _, allowed := range p.Tools {
		if allowed == tool {
			return true
		}
	}
	return false
}

func (p *ToolPermit) clone() *ToolPermit {
	if p == nil {
		return nil
	}
	out := *p
	out.Tools = append([]string(nil), p.Tools...)
	return &out
}

// ToolProposal is one model tool call after precheck. It identifies the exact
// proposal a decision binds to: the tool, its compiled version, the canonical
// arguments, the permit version, the input epoch and the run-assigned proposal
// version. Fingerprint covers the content; Version covers the occurrence.
type ToolProposal struct {
	ToolCallID string
	// Tool is the canonical compiled tool name: precheck, authorization,
	// execution and durable records carry it. For an executor whose
	// model-visible names are wire aliases (ModelToolResolver) it is the
	// canonical name the alias maps to; otherwise it equals ModelTool.
	Tool string
	// ModelTool is the exact model-supplied tool name (the provider wire
	// name). The capability gate binds the canonical identity to this name
	// (for MCP: it must equal the canonical's wire alias). It is never part
	// of the durable tool identity or fingerprint.
	ModelTool     string
	ToolVersion   int
	Arguments     json.RawMessage
	Fingerprint   string
	Version       int
	PermitVersion int
	InputEpoch    int64
	// Capability and CapabilitySubKey are the exact compiled capability identity
	// resolved before authorization. Both are zero for a proposal that never
	// entered capability evaluation (including early precheck refusals); only a
	// resolved non-empty ref is added to the fingerprint payload.
	Capability       contracts.CapabilityToolRef
	CapabilitySubKey string
}

// ToolPrecheck is the precheck outcome of one proposal. Admitted=true means the
// call may proceed to the action admission point. Otherwise Disposition is
// denied or unavailable and Reason is the machine-readable cause; the call is
// never executed. Refusal is set when the denial came from the host policy
// decision face, so the durable record carries the closed refusal fields.
type ToolPrecheck struct {
	Admitted    bool
	Disposition ToolDisposition
	Reason      string
	Refusal     *ToolRefusal
	// Capability is the optional capability decision evidence. It is nil for a
	// proposal refused before capability evaluation; a deny/unavailable carries
	// only determined objects (never fabricated matched IDs).
	Capability *CapabilityEvidence
	// Fatal is set when a recorded policy decision could not be committed.
	// The call never executes and the run terminates fatally (never completed).
	Fatal error
}

// ToolApprovalDecision is the decision bound to one proposal.
type ToolApprovalDecision string

const (
	// ToolApprovalAllowed lets the bound proposal proceed to the action point.
	ToolApprovalAllowed ToolApprovalDecision = "allowed"
	// ToolApprovalDenied refuses the bound proposal.
	ToolApprovalDenied ToolApprovalDecision = "denied"
)

// ToolApproval is one decision bound to a specific proposal fingerprint and
// version. It is never a bare approved=true: a changed fingerprint, version or
// permit version means the approval no longer binds and the proposal must be
// re-prechecked.
type ToolApproval struct {
	ToolCallID      string
	Fingerprint     string
	ProposalVersion int
	PermitVersion   int
	Decision        ToolApprovalDecision
}

// RangeApproval returns the automatic allow decision for a permit-covered
// proposal. It still carries the fingerprint and version, so it is a binding,
// not a global boolean.
func RangeApproval(proposal ToolProposal) ToolApproval {
	return ToolApproval{
		ToolCallID:      proposal.ToolCallID,
		Fingerprint:     proposal.Fingerprint,
		ProposalVersion: proposal.Version,
		PermitVersion:   proposal.PermitVersion,
		Decision:        ToolApprovalAllowed,
	}
}

// Binds reports whether the approval still binds the given proposal. A changed
// proposal (fingerprint or version) or a changed permit makes it stale.
func (a ToolApproval) Binds(proposal ToolProposal) bool {
	return a.Decision == ToolApprovalAllowed &&
		a.ToolCallID == proposal.ToolCallID &&
		a.Fingerprint == proposal.Fingerprint &&
		a.ProposalVersion == proposal.Version &&
		a.PermitVersion == proposal.PermitVersion
}

// ToolExecution is the canonical outcome of one executor invocation. Unknown
// means the executor cannot confirm the outcome; it is never reported as
// executed or cancelled.
type ToolExecution struct {
	Tool         string
	ToolVersion  int
	OK           bool
	Output       json.RawMessage
	ErrorCode    string
	ErrorMessage string
	Unknown      bool
	// SourceTrust and ScanReason carry the session-level provenance
	// annotation from runtime injection scanning (never persisted).
	SourceTrust string
	ScanReason  string
}

// ToolExecutor is the execution seam a host injects into a run. The M2 seam
// wraps the compiled read-only table and never offers a write operation; the M3
// task-bound seam wraps the task's read-only table plus its compiled write table,
// so a write tool is just another tool this interface describes and executes.
// The interface itself is unchanged: a caller still only looks up, validates and
// executes a tool, and every failed call is classified by the host adapter.
type ToolExecutor interface {
	// Lookup reports the compiled version of a registered tool.
	Lookup(tool string) (version int, ok bool)
	// Validate checks the raw arguments against the tool's narrow parameter
	// schema without executing anything.
	Validate(tool string, arguments json.RawMessage) bool
	// Execute runs one already-validated call. A read-only tool has no external
	// side effect, so a failed call is a known non-execution unless Unknown is
	// set; a write executor must set Unknown when it cannot prove the outcome.
	Execute(tool string, arguments json.RawMessage) ToolExecution
}

// ContextToolExecutor is the optional cancellation-aware extension of
// ToolExecutor. A host whose tool call can be in flight for a long time (the
// bounded shell tool) implements it so the run-level context reaches the
// execution boundary: a turn Stop cancels that context and the tool can abort
// the external side effect instead of running to its own timeout. The context is
// the run's cancellation context, never a proposal rewriting channel: an
// executor may abort the decided call, but it may not re-target or re-parameter
// it (ADR-059 Q6).
//
// The interface is optional on purpose. Every existing executor stays valid and
// is still called through Execute; a host opts in only when it can honour
// cancellation.
type ContextToolExecutor interface {
	ToolExecutor
	// ExecuteContext runs one already-validated call under the run's context.
	// A cancelled context must abort the call and still report an honest
	// ToolExecution (for the shell tool, an executed output whose code is
	// cancelled and whose kill reason is the host-observed one).
	ExecuteContext(ctx context.Context, tool string, arguments json.RawMessage) ToolExecution
}

// ToolRefusal is the host-policy refusal carried by a precheck denial. Its
// fields are the closed execution-policy refusal set (#468): code, axis,
// action, target, scope, message, hint, escalation, audit event id and the
// per-axis enforcement statement. The runflow lifecycle only carries it; the
// host policy owns its meaning.
type ToolRefusal struct {
	Code         string
	Axis         string
	Action       string
	Target       string
	Scope        string
	Message      string
	Hint         string
	Escalation   bool
	AuditEventID string
	Enforcement  string
}

// closedPolicyRefusalCodes mirrors the eight closed execution-policy refusal
// codes (#468). It is the kernel-side carrier check only: the host policy owns
// the code's meaning, but a code outside this set must never enter a durable
// record as if it were one of the eight (README "未列出的情况不新造 code").
var closedPolicyRefusalCodes = map[string]bool{
	"FORBIDDEN_WRITE_DOMAIN": true,
	"FORBIDDEN_TOOL":         true,
	"NETWORK_DENIED":         true,
	"SANDBOX_UNAVAILABLE":    true,
	"APPROVAL_REQUIRED":      true,
	"INVALID_REQUEST":        true,
	"POLICY_UNAVAILABLE":     true,
	"REFUSED_UNKNOWN":        true,
}

// closedPolicyRefusalAxes is the closed axis vocabulary shared with the audit
// events (#93/#94). cleanup is the fourth guarantee axis and never a refusal
// axis, but the carrier accepts it so the guarantee statement can travel.
var closedPolicyRefusalAxes = map[string]bool{
	"file": true, "network": true, "process": true, "enforcement": true,
	"policy": true, "input": true, "cleanup": true,
}

// Valid reports whether the refusal carries the required closed fields and a
// code/axis inside the closed sets. A host policy that returns an invalid
// refusal is treated as REFUSED_UNKNOWN by the precheck: a malformed denial
// never becomes an admission.
func (r ToolRefusal) Valid() bool {
	return closedPolicyRefusalCodes[r.Code] && closedPolicyRefusalAxes[r.Axis] &&
		r.Action != "" && r.Scope != "" && r.Message != "" && r.Hint != "" && r.AuditEventID != ""
}

// ToolPolicy is the optional single pre-execution policy decision face. The host
// injects it; the M3 task-bound host decides reads, writes and shell calls
// through one implementation, so the runflow lifecycle never grows a second
// permission rule. Decide must not execute anything and must not rewrite the
// proposal (ADR-059 Q6): it receives a detached copy of the arguments. A nil
// refusal admits the call; the policy itself writes the allow/deny/suspend
// audit event.
type ToolPolicy interface {
	Decide(ctx context.Context, proposal ToolProposal) *ToolRefusal
}

// RecordedToolPolicy is the optional extension of ToolPolicy for a policy face
// whose final decision must be committed durably before it takes effect (the
// journal-backed execution-policy path). DecideRecorded returns the same
// refusal as Decide; a non-nil error means the decision fact could not be
// committed. The run then fails closed as fatal: an allow never executes, a
// deny/suspend is not reported as recorded and the run cannot complete.
type RecordedToolPolicy interface {
	ToolPolicy
	DecideRecorded(ctx context.Context, proposal ToolProposal) (*ToolRefusal, error)
}

// ToolCallResult is the structured synthetic tool result paired with one
// proposal. Exactly one of Output (executed) and Error (not executed) is set; a
// non-executed result never carries a success field.
type ToolCallResult struct {
	ToolCallID      string          `json:"tool_call_id"`
	Tool            string          `json:"tool"`
	ToolVersion     int             `json:"tool_version,omitempty"`
	ToolDisposition ToolDisposition `json:"tool_disposition"`
	Reason          string          `json:"reason,omitempty"`
	Output          json.RawMessage `json:"output,omitempty"`
	Error           *ToolCallError  `json:"error,omitempty"`
	// SourceTrust and ScanReason make the runtime scan annotation visible in
	// the model-facing tool result; omitted when empty so existing bytes stay
	// unchanged for unscanned tools.
	SourceTrust string `json:"source_trust,omitempty"`
	ScanReason  string `json:"scan_reason,omitempty"`
}

// ToolCallError is the structured, bounded error half of a synthetic tool
// result. It never carries provider or operating-system text. The optional
// execution-policy fields (#468) make a precheck refusal readable end to end:
// the closed code, its axis, the bounded target/scope, the deterministic
// machine-readable hint, the escalation flag and the id of the audit event that
// explains the denial. They are empty for a lifecycle-level refusal that is not
// a policy decision.
type ToolCallError struct {
	Code         string `json:"code"`
	Message      string `json:"message"`
	Axis         string `json:"axis,omitempty"`
	Target       string `json:"target,omitempty"`
	Scope        string `json:"scope,omitempty"`
	Hint         string `json:"hint,omitempty"`
	Escalation   bool   `json:"escalation,omitempty"`
	AuditEventID string `json:"audit_event_id,omitempty"`
	Enforcement  string `json:"enforcement,omitempty"`
}

// ToolBatchSummary is the paired result of one model tool round. Partial is the
// batch-level fact: true only when a multi-call batch both executed and did not
// execute at least one call (or returned an unconfirmed result). A single call
// never makes a batch partial.
type ToolBatchSummary struct {
	BatchID string `json:"batch_id"`
	Partial bool   `json:"partial"`
	// Text is the assistant text the model streamed in this round before it
	// proposed the calls. A continuing model replays it as the assistant turn
	// of the Chat history; it is empty for a round that only proposed calls.
	Text string `json:"text,omitempty"`
	// ReasoningContent is the provider-returned reasoning of this round when
	// thinking is enabled. It is replayed as the sibling reasoning_content of
	// the assistant history message; it is never concatenated into Text.
	// ReasoningPresent and ReasoningProvenance bind it to this run's provider
	// reply so a missing, empty or non-provenance value fails closed before a
	// request with enabled thinking and tools is built.
	ReasoningContent    string `json:"reasoning_content,omitempty"`
	ReasoningPresent    bool   `json:"reasoning_present,omitempty"`
	ReasoningProvenance string `json:"reasoning_provenance,omitempty"`
	// Calls are the complete proposals of this round, in projection order.
	// Results is paired with Calls by position: Results[i] is the synthetic
	// result of Calls[i]. Both are carried so a model adapter can replay the
	// exact assistant tool_calls (id, name, arguments) together with the tool
	// messages the Chat protocol requires them to pair with.
	Calls   []ToolCall       `json:"calls,omitempty"`
	Results []ToolCallResult `json:"results"`
}

// toolCallRecord is the durable per-call record persisted as a
// tool_call.settled event. It carries every D6 field: tool_call_id, tool, the
// proposal fingerprint/version, tool_disposition, reason, output reference and
// the batch-level partial fact, plus the paired synthetic result.
type toolCallRecord struct {
	ToolCallID      string              `json:"tool_call_id"`
	Tool            string              `json:"tool"`
	ToolVersion     int                 `json:"tool_version,omitempty"`
	Fingerprint     string              `json:"fingerprint,omitempty"`
	ProposalVersion int                 `json:"proposal_version,omitempty"`
	PermitVersion   int                 `json:"permit_version,omitempty"`
	ToolDisposition ToolDisposition     `json:"tool_disposition"`
	Reason          string              `json:"reason,omitempty"`
	Capability      *CapabilityEvidence `json:"capability,omitempty"`
	OutputRef       string              `json:"output_ref,omitempty"`
	OutputBytes     int                 `json:"output_bytes,omitempty"`
	BatchID         string              `json:"batch_id"`
	Partial         bool                `json:"partial"`
	Result          ToolCallResult      `json:"result"`
}

// toolBatchRecord is the durable per-batch record persisted as a
// tool_batch.settled event. Partial lives only here and on the call records of
// the same batch; no call disposition is ever partial.
type toolBatchRecord struct {
	BatchID      string         `json:"batch_id"`
	Round        int            `json:"round"`
	Calls        int            `json:"calls"`
	Executed     int            `json:"executed"`
	Partial      bool           `json:"partial"`
	Dispositions map[string]int `json:"dispositions"`
}

// PrecheckToolCall validates one model tool call against the compiled tool
// table, the host range permit and the optional host policy without executing
// it. It always returns a proposal carrying a stable fingerprint, including for
// a refused call, so the durable record can name the exact proposal that was
// refused. The policy runs only after the call is registered, canonical,
// permitted and shape-valid, so a host decision never has to repeat those
// lifecycle checks; it receives a detached arguments copy (ADR-059 Q6).
func PrecheckToolCall(ctx context.Context, call ToolCall, executor ToolExecutor, permit *ToolPermit, scope sessioninput.Scope, inputEpoch int64, proposalVersion int, policy ToolPolicy, gate CapabilityGate) (ToolProposal, ToolPrecheck) {
	return precheckToolCall(ctx, call, executor, permit, scope, inputEpoch, proposalVersion, policy, &gate)
}

// precheckToolCall is the shared implementation. A nil gate is only reachable
// from the same-package legacy test helper; the exported PrecheckToolCall and
// every production Service always pass a gate, and a zero gate fails closed as
// capability_unavailable rather than skipping authorization.
func precheckToolCall(ctx context.Context, call ToolCall, executor ToolExecutor, permit *ToolPermit, scope sessioninput.Scope, inputEpoch int64, proposalVersion int, policy ToolPolicy, gate *CapabilityGate) (ToolProposal, ToolPrecheck) {
	modelTool := boundField(call.Tool, maxToolToolNameBytes)
	proposal := ToolProposal{
		ToolCallID: boundField(call.ToolCallID, maxToolCallIDBytes),
		Tool:       modelTool,
		ModelTool:  modelTool,
		Version:    proposalVersion,
		InputEpoch: inputEpoch,
	}
	arguments, canonical := canonicalToolArguments(call.Arguments)
	proposal.Arguments = arguments

	refuse := func(disposition ToolDisposition, reason string) (ToolProposal, ToolPrecheck) {
		proposal.Fingerprint = toolFingerprint(proposal, permit)
		return proposal, ToolPrecheck{Disposition: disposition, Reason: reason}
	}
	gateResult := validateAndAuthorizePrecheck(ctx, call, executor, permit, scope, canonical, gate, &proposal)
	if !gateResult.ok {
		if gateResult.evidence != nil {
			proposal.Fingerprint = toolFingerprint(proposal, permit)
			return proposal, ToolPrecheck{
				Disposition: gateResult.disposition, Reason: gateResult.reason, Capability: gateResult.evidence,
			}
		}
		return refuse(gateResult.disposition, gateResult.reason)
	}
	if precheck := decidePrecheckPolicy(ctx, policy, proposal, scope, gateResult.evidence); precheck != nil {
		proposal.Fingerprint = toolFingerprint(proposal, permit)
		return proposal, *precheck
	}
	proposal.Fingerprint = toolFingerprint(proposal, permit)
	return proposal, ToolPrecheck{Admitted: true, Capability: gateResult.evidence}
}

// precheckGateResult is the outcome of lifecycle validation plus the single
// capability authorization step. ok=true means the proposal may reach the
// policy face; evidence may carry a capability allow even when ok=true.
type precheckGateResult struct {
	disposition ToolDisposition
	reason      string
	evidence    *CapabilityEvidence
	ok          bool
}

// validateAndAuthorizePrecheck runs the ordered lifecycle checks
// (id/executor/permit/lookup/canonical/permit membership/arguments validate)
// and then the unique capability Authorize step. It never calls policy or the
// executor.
func validateAndAuthorizePrecheck(ctx context.Context, call ToolCall, executor ToolExecutor, permit *ToolPermit, scope sessioninput.Scope, canonical bool, gate *CapabilityGate, proposal *ToolProposal) precheckGateResult {
	if !validToolCallID(call.ToolCallID) {
		return precheckGateResult{disposition: ToolDenied, reason: ToolReasonInvalidToolCallID}
	}
	if executor == nil {
		return precheckGateResult{disposition: ToolUnavailable, reason: ToolReasonExecutorUnavailable}
	}
	if permit == nil {
		return precheckGateResult{disposition: ToolUnavailable, reason: ToolReasonPermitUnavailable}
	}
	proposal.PermitVersion = permit.Version
	if permit.Scope != scope {
		return precheckGateResult{disposition: ToolDenied, reason: ToolReasonPermitScope}
	}
	// Map the model-supplied wire name onto the canonical compiled tool name
	// before precheck, authorization and execution, so every downstream
	// identity stays canonical. An executor that does not expose wire names
	// keeps the model name as the canonical name. An unresolved wire name
	// keeps the raw model name so Lookup fails closed as unregistered.
	if resolver, ok := executor.(ModelToolResolver); ok && resolver != nil {
		if canonical, ok := resolver.CanonicalToolName(proposal.ModelTool); ok {
			proposal.Tool = canonical
		}
	}
	version, registered := executor.Lookup(proposal.Tool)
	if !registered {
		return precheckGateResult{disposition: ToolUnavailable, reason: ToolReasonToolUnregistered}
	}
	proposal.ToolVersion = version
	if !canonical {
		return precheckGateResult{disposition: ToolDenied, reason: ToolReasonInvalidArguments}
	}
	if !permit.allows(proposal.Tool) {
		return precheckGateResult{disposition: ToolDenied, reason: ToolReasonToolNotPermitted}
	}
	if !executor.Validate(proposal.Tool, proposal.Arguments) {
		return precheckGateResult{disposition: ToolDenied, reason: ToolReasonInvalidArguments}
	}
	if gate != nil {
		outcome := resolveAndAuthorize(ctx, *gate, executor, scope, proposal)
		if !outcome.Allowed {
			return precheckGateResult{
				disposition: outcome.Disposition, reason: outcome.Reason, evidence: outcome.Evidence,
			}
		}
		return precheckGateResult{evidence: outcome.Evidence, ok: true}
	}
	return precheckGateResult{ok: true}
}

// decidePrecheckPolicy runs the optional host policy face on a detached
// canonical argument copy. It returns nil when the proposal may be admitted.
func decidePrecheckPolicy(ctx context.Context, policy ToolPolicy, proposal ToolProposal, scope sessioninput.Scope, capabilityEvidence *CapabilityEvidence) *ToolPrecheck {
	if policy == nil {
		return nil
	}
	// ADR-059 Q6: the policy sees a detached copy of the canonical arguments,
	// so a decision can never mutate the executed proposal; the fingerprint
	// still covers the canonical bytes only.
	checkProposal := proposal
	checkProposal.Arguments = append(json.RawMessage(nil), proposal.Arguments...)
	var (
		refusal *ToolRefusal
		fatal   error
	)
	if recorded, ok := policy.(RecordedToolPolicy); ok {
		refusal, fatal = recorded.DecideRecorded(ctx, checkProposal)
	} else {
		refusal = policy.Decide(ctx, checkProposal)
	}
	if fatal != nil {
		return &ToolPrecheck{
			Disposition: ToolDenied, Reason: "POLICY_UNAVAILABLE", Fatal: fatal, Capability: capabilityEvidence,
		}
	}
	if refusal != nil {
		sanitized := sanitizedRefusal(*refusal, proposal, scope)
		return &ToolPrecheck{
			Disposition: dispositionOfPolicyRefusal(sanitized.Code),
			Reason:      sanitized.Code,
			Refusal:     sanitized,
			Capability:  capabilityEvidence,
		}
	}
	return nil
}

// sanitizedRefusal turns a malformed host refusal into the fail-closed
// REFUSED_UNKNOWN refusal instead of admitting the call or losing the denial.
func sanitizedRefusal(refusal ToolRefusal, proposal ToolProposal, scope sessioninput.Scope) *ToolRefusal {
	if refusal.Valid() {
		return &refusal
	}
	return &ToolRefusal{
		Code:         "REFUSED_UNKNOWN",
		Axis:         "policy",
		Action:       proposal.Tool,
		Scope:        string(scope),
		Message:      "the host policy returned an invalid refusal; the call is refused fail-closed",
		Hint:         "do_not_retry_without_review",
		Escalation:   true,
		AuditEventID: "policy-unavailable",
	}
}

// dispositionOfPolicyRefusal maps the closed policy code onto the honest call
// disposition: an unreadable policy or an unavailable sandbox is unavailable in
// this scope; every other refusal is denied.
func dispositionOfPolicyRefusal(code string) ToolDisposition {
	switch code {
	case "SANDBOX_UNAVAILABLE", "POLICY_UNAVAILABLE":
		return ToolUnavailable
	default:
		return ToolDenied
	}
}

// SettleExecuted closes an admitted proposal that actually ran. The canonical
// output is the only success payload; no error is attached.
func SettleExecuted(proposal ToolProposal, output json.RawMessage) ToolCallResult {
	return ToolCallResult{
		ToolCallID:      proposal.ToolCallID,
		Tool:            proposal.Tool,
		ToolVersion:     proposal.ToolVersion,
		ToolDisposition: ToolExecuted,
		Output:          output,
	}
}

// SettleRefused closes a proposal that never ran. The synthetic result carries
// only the disposition, a reason and a bounded structured error; it never
// carries an output or any success field.
func SettleRefused(proposal ToolProposal, disposition ToolDisposition, reason string) ToolCallResult {
	return ToolCallResult{
		ToolCallID:      proposal.ToolCallID,
		Tool:            proposal.Tool,
		ToolVersion:     proposal.ToolVersion,
		ToolDisposition: disposition,
		Reason:          reason,
		Error:           &ToolCallError{Code: reason, Message: dispositionMessage(disposition)},
	}
}

// SettlePolicyRefusal closes a proposal the host policy refused before its
// action admission point. The synthetic result carries the closed refusal code
// plus its axis, bounded target/scope, deterministic hint, escalation flag and
// audit event id, so the model can act on the exact reason and an auditor can
// find the event that explains the denial.
func SettlePolicyRefusal(proposal ToolProposal, disposition ToolDisposition, refusal ToolRefusal) ToolCallResult {
	return ToolCallResult{
		ToolCallID:      proposal.ToolCallID,
		Tool:            proposal.Tool,
		ToolVersion:     proposal.ToolVersion,
		ToolDisposition: disposition,
		Reason:          refusal.Code,
		Error: &ToolCallError{
			Code:         refusal.Code,
			Message:      refusal.Message,
			Axis:         refusal.Axis,
			Target:       refusal.Target,
			Scope:        refusal.Scope,
			Hint:         refusal.Hint,
			Escalation:   refusal.Escalation,
			AuditEventID: refusal.AuditEventID,
			Enforcement:  refusal.Enforcement,
		},
	}
}

// SettleCapabilityRefusal closes a proposal refused by capability
// authorization. It is deliberately distinct from SettlePolicyRefusal: the
// synthetic result carries only the generic capability reason code and a
// bounded message, with no policy axis/target/enforcement/audit fields and no
// grant, release or review identifiers (which stay in the host-side record).
func SettleCapabilityRefusal(proposal ToolProposal, disposition ToolDisposition, reason string) ToolCallResult {
	message := "tool call was denied by capability authorization"
	if disposition == ToolUnavailable || reason == ToolReasonCapabilityUnavailable {
		disposition = ToolUnavailable
		reason = ToolReasonCapabilityUnavailable
		message = "tool call capability authorization is unavailable"
	} else {
		disposition = ToolDenied
		reason = ToolReasonCapabilityDenied
	}
	return ToolCallResult{
		ToolCallID:      proposal.ToolCallID,
		Tool:            proposal.Tool,
		ToolVersion:     proposal.ToolVersion,
		ToolDisposition: disposition,
		Reason:          reason,
		Error:           &ToolCallError{Code: reason, Message: message},
	}
}

// toolRoundStats is the honest outcome of one model tool round, used by the
// round-budget accounting. Refused counts only calls the policy/lifecycle
// refused before execution (denied or unavailable); expired replays, cancelled
// calls and unconfirmed executions are neither executed nor refused, so a round
// that contains one consumes the normal tool-round budget instead of being
// treated as "all refused".
type toolRoundStats struct {
	Calls    int
	Executed int
	Refused  int
}

// allRefused reports whether the round contained at least one call and every
// call was refused before execution. Only such a round is a "refusal round" that
// does not consume the tool-round retry budget (ADR-059 Q3).
func (s toolRoundStats) allRefused() bool {
	return s.Calls > 0 && s.Executed == 0 && s.Refused == s.Calls
}

// refused reports whether one disposition is a refusal before execution: the
// call never ran and the model is expected to propose a corrected call.
func refused(disposition ToolDisposition) bool {
	return disposition == ToolDenied || disposition == ToolUnavailable
}

// SettleExecution classifies one executor invocation into a disposition and its
// paired synthetic result. A result the executor cannot confirm is unknown; a
// policy/argument refusal is denied; a missing or unreadable target is
// unavailable; only a confirmed canonical output is executed.
func SettleExecution(proposal ToolProposal, execution ToolExecution) (ToolDisposition, string, ToolCallResult) {
	if execution.Unknown {
		result := refusedExecutionResult(proposal, ToolUnknown, ToolReasonResultUnknown, "", "")
		return ToolUnknown, ToolReasonResultUnknown, result
	}
	if execution.OK {
		result := SettleExecuted(proposal, execution.Output)
		result.SourceTrust = execution.SourceTrust
		result.ScanReason = execution.ScanReason
		return ToolExecuted, "", result
	}
	disposition, reason := classifyToolFailure(execution.ErrorCode)
	result := refusedExecutionResult(proposal, disposition, reason, execution.ErrorCode, execution.ErrorMessage)
	return disposition, reason, result
}

func refusedExecutionResult(proposal ToolProposal, disposition ToolDisposition, reason, code, message string) ToolCallResult {
	if code == "" {
		code = reason
	}
	if message == "" {
		message = dispositionMessage(disposition)
	}
	return ToolCallResult{
		ToolCallID:      proposal.ToolCallID,
		Tool:            proposal.Tool,
		ToolVersion:     proposal.ToolVersion,
		ToolDisposition: disposition,
		Reason:          reason,
		Error:           &ToolCallError{Code: code, Message: boundField(message, maxToolFailureMessageBytes)},
	}
}

func dispositionMessage(disposition ToolDisposition) string {
	switch disposition {
	case ToolDenied:
		return "tool call was denied by the host policy"
	case ToolUnavailable:
		return "tool call is unavailable in the current scope"
	case ToolCancelled:
		return "tool call was cancelled before execution"
	case ToolExpired:
		return "tool call proposal expired before execution"
	case ToolUnknown:
		return "tool call outcome is unknown"
	default:
		return "tool call was not executed"
	}
}

// classifyToolFailure maps the M2-A canonical error code to the honest
// disposition. The mapping is a policy decision of this lifecycle layer, not a
// tool-table change: the M2-A codes are stable. The shell-tool codes (#467) are
// added here so a structurally refused or forbidden command stays a denied call
// and an unavailable sandbox stays unavailable instead of being flattened into
// one generic unavailability reason. The closed execution-policy codes (#468)
// are mapped too: they are normally carried by a precheck refusal, but a tool
// adapter can also return one as its backstop error code.
func classifyToolFailure(code string) (ToolDisposition, string) {
	switch code {
	case "invalid_arguments", "secret_path", "ignored_path", "invalid_command", "forbidden_command",
		"FORBIDDEN_WRITE_DOMAIN", "FORBIDDEN_TOOL", "NETWORK_DENIED", "APPROVAL_REQUIRED",
		"INVALID_REQUEST", "REFUSED_UNKNOWN":
		return ToolDenied, code
	case "path_outside_root", "symlink_escape":
		return ToolUnavailable, ToolReasonRootOutside
	case "sandbox_unavailable", "SANDBOX_UNAVAILABLE", "POLICY_UNAVAILABLE":
		return ToolUnavailable, code
	case "not_found", "not_a_file", "not_a_directory", "not_text", "read_failed":
		return ToolUnavailable, ToolReasonTargetUnavailable
	case "unknown_tool", "output_not_canonical":
		return ToolUnavailable, ToolReasonToolUnregistered
	case "invalid_request", "endpoint_not_approved":
		return ToolDenied, code
	case "cancelled":
		return ToolCancelled, "cancelled"
	case "credential_missing", "tls_invalid", "auth_failed", "server_unknown", "server_unavailable",
		"unsupported_protocol_version", "unsupported_capability", "protocol_error",
		"response_too_large", "too_many_pages", "too_many_tools", "disconnected", "module_disabled":
		return ToolUnavailable, code
	default:
		return ToolUnavailable, ToolReasonTargetUnavailable
	}
}

// toolFingerprint binds a proposal to its exact content and lifecycle context:
// the tool name and compiled version, the canonical arguments, the permit
// version and root reference, and the input epoch. A changed proposal or a new
// supplementary input therefore yields a different fingerprint, so an old
// approval cannot bind the new proposal.
// capabilityFingerprint is the optional canonical capability block of the
// proposal fingerprint. It is present only when a non-empty ref was resolved.
type capabilityFingerprint struct {
	ServerID string `json:"server_id"`
	Version  string `json:"version"`
	ToolName string `json:"tool_name"`
	Digest   string `json:"digest"`
	SubKey   string `json:"sub_key"`
}

func toolFingerprint(proposal ToolProposal, permit *ToolPermit) string {
	permitVersion := 0
	rootRef := ""
	if permit != nil {
		permitVersion = permit.Version
		rootRef = permit.RootRef
	}
	payload := struct {
		Tool        string                 `json:"tool"`
		ToolVersion int                    `json:"tool_version"`
		Arguments   json.RawMessage        `json:"arguments"`
		Permit      int                    `json:"permit_version"`
		Root        string                 `json:"root_ref"`
		InputEpoch  int64                  `json:"input_epoch"`
		Capability  *capabilityFingerprint `json:"capability,omitempty"`
	}{
		Tool:        proposal.Tool,
		ToolVersion: proposal.ToolVersion,
		Arguments:   proposal.Arguments,
		Permit:      permitVersion,
		Root:        rootRef,
		InputEpoch:  proposal.InputEpoch,
	}
	if proposal.Capability != (contracts.CapabilityToolRef{}) {
		payload.Capability = &capabilityFingerprint{
			ServerID: proposal.Capability.ServerID,
			Version:  proposal.Capability.Version,
			ToolName: proposal.Capability.ToolName,
			Digest:   proposal.Capability.Digest,
			SubKey:   proposal.CapabilitySubKey,
		}
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		// Marshaling a struct of plain values cannot fail; keep a defensive
		// fallback that is still deterministic.
		encoded = []byte(proposal.Tool)
	}
	sum := sha256.Sum256(encoded)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// canonicalToolArguments returns one canonical JSON value for the model-supplied
// arguments: object keys are sorted and numbers keep their literal form, so the
// same logical arguments always fingerprint identically. canonical=false means
// the arguments are not one complete JSON value (or exceed the bound) and the
// proposal must be denied.
func canonicalToolArguments(raw json.RawMessage) (json.RawMessage, bool) {
	if len(raw) == 0 {
		return json.RawMessage("{}"), true
	}
	if len(raw) > maxToolArgumentsBytes {
		return raw, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return raw, false
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return raw, false
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		return raw, false
	}
	return encoded, true
}

// validToolCallID reports whether a model-supplied call id is present, bounded
// and printable enough to become a durable pairing key.
func validToolCallID(id string) bool {
	if id == "" || len(id) > maxToolCallIDBytes {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// boundField bounds a model-supplied token that becomes a canonical field.
func boundField(text string, maxBytes int) string {
	if len(text) <= maxBytes {
		return text
	}
	return text[:maxBytes]
}

// toolsExecutor adapts the compiled M2-A tool table to ToolExecutor. It is the
// only adapter this package owns; the task-bound M3 adapter is host-side and
// lives with the development host, which imports both tool tables. A test may
// inject a scripted executor to exercise unknown, blocking and failing outcomes.
type toolsExecutor struct {
	table    *tools.Table
	resolver ToolCapabilityResolver
}

// NewToolsExecutor binds a compiled M2-A read-only table as the lifecycle
// executor. table must be non-nil; the returned executor offers no write path
// because the underlying table has none.
func NewToolsExecutor(table *tools.Table) ToolExecutor {
	if table == nil {
		return nil
	}
	return &toolsExecutor{table: table}
}

// NewToolsExecutorWithResolver binds a compiled read-only table and an explicit
// capability resolver (normally the static builtin catalog). Without a resolver
// a tool call under a capability gate fails closed as capability_unavailable.
func NewToolsExecutorWithResolver(table *tools.Table, resolver ToolCapabilityResolver) ToolExecutor {
	if table == nil {
		return nil
	}
	return &toolsExecutor{table: table, resolver: resolver}
}

// ResolveCapability implements ToolCapabilityResolver over the injected catalog.
func (e *toolsExecutor) ResolveCapability(tool string) (contracts.CapabilityToolRef, string, bool) {
	if e.resolver == nil {
		return contracts.CapabilityToolRef{}, "", false
	}
	return e.resolver.ResolveCapability(tool)
}

func (e *toolsExecutor) Lookup(tool string) (int, bool) {
	info, found := e.table.Tool(tool)
	if !found {
		return 0, false
	}
	return info.Version, true
}

func (e *toolsExecutor) Validate(tool string, arguments json.RawMessage) bool {
	info, found := e.table.Tool(tool)
	if !found {
		return false
	}
	return info.Params.ValidateRaw(arguments) == nil
}

func (e *toolsExecutor) Execute(tool string, arguments json.RawMessage) ToolExecution {
	result := e.table.Execute(tool, arguments)
	execution := ToolExecution{Tool: result.Tool, ToolVersion: result.ToolVersion, OK: result.OK}
	if result.OK {
		execution.Output = result.Output
		return execution
	}
	if result.Error != nil {
		execution.ErrorCode = string(result.Error.Code)
		execution.ErrorMessage = result.Error.Message
	}
	return execution
}
