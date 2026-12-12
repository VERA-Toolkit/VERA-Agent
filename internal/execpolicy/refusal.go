// SPDX-License-Identifier: Apache-2.0

package execpolicy

import (
	"fmt"
	"strings"
)

// Code is the closed machine-readable refusal set of the execution policy
// (design §4). Adding a value needs a design review; an unclassified refusal is
// reported as REFUSED_UNKNOWN instead of inventing a code.
type Code string

const (
	// CodeForbiddenWriteDomain means the write/delete target is outside the
	// task contract's write domain (including an escaping path).
	CodeForbiddenWriteDomain Code = "FORBIDDEN_WRITE_DOMAIN"
	// CodeForbiddenTool means the tool or command is not in the task's granted
	// tool set / command policy.
	CodeForbiddenTool Code = "FORBIDDEN_TOOL"
	// CodeNetworkDenied means the declared network tier does not admit the
	// effect, or this phase cannot enforce it.
	CodeNetworkDenied Code = "NETWORK_DENIED"
	// CodeSandboxUnavailable means the sandbox backend cannot execute; the
	// policy is fail-closed and never falls back to a bare host run.
	CodeSandboxUnavailable Code = "SANDBOX_UNAVAILABLE"
	// CodeApprovalRequired means a human must approve the operation (for
	// example a tier elevation); this development host has no interactive
	// approval channel, so the call is closed without executing.
	CodeApprovalRequired Code = "APPROVAL_REQUIRED"
	// CodeInvalidRequest means the tool arguments, schema or command structure
	// are not valid; it is a structural refusal.
	CodeInvalidRequest Code = "INVALID_REQUEST"
	// CodePolicyUnavailable means the policy inputs are unreadable, the decision
	// cannot be audited, or the tier declaration is not usable. Fail-closed.
	CodePolicyUnavailable Code = "POLICY_UNAVAILABLE"
	// CodeRefusedUnknown is the fail-closed catch-all for an unclassified
	// refusal. It is never used as a success path.
	CodeRefusedUnknown Code = "REFUSED_UNKNOWN"
)

// Valid reports whether code is one of the eight closed refusal codes.
func (c Code) Valid() bool {
	switch c {
	case CodeForbiddenWriteDomain, CodeForbiddenTool, CodeNetworkDenied, CodeSandboxUnavailable,
		CodeApprovalRequired, CodeInvalidRequest, CodePolicyUnavailable, CodeRefusedUnknown:
		return true
	default:
		return false
	}
}

// Axis is the closed refusal axis shared with the #93/#94 audit events.
type Axis string

const (
	AxisFile        Axis = "file"
	AxisNetwork     Axis = "network"
	AxisProcess     Axis = "process"
	AxisEnforcement Axis = "enforcement"
	AxisPolicy      Axis = "policy"
	AxisInput       Axis = "input"
	// AxisCleanup names the fourth guarantee axis of design §5. It is never a
	// refusal axis; it exists so the guarantee statement is a closed vocabulary
	// too.
	AxisCleanup Axis = "cleanup"
)

// Valid reports whether axis is one of the closed axes.
func (a Axis) Valid() bool {
	switch a {
	case AxisFile, AxisNetwork, AxisProcess, AxisEnforcement, AxisPolicy, AxisInput, AxisCleanup:
		return true
	default:
		return false
	}
}

// Decision is the closed audit decision vocabulary. A refusal with
// APPROVAL_REQUIRED is a suspend decision (the operation waits for a human);
// every other refusal is deny.
type AuditDecision string

const (
	// DecisionAllow means the policy admitted the call.
	DecisionAllow AuditDecision = "allow"
	// DecisionDeny means the policy refused the call.
	DecisionDeny AuditDecision = "deny"
	// DecisionSuspend means the call is held for human approval and was not
	// executed by this host.
	DecisionSuspend AuditDecision = "suspend"
)

// Valid reports whether d is one of the closed decision values.
func (d AuditDecision) Valid() bool {
	switch d {
	case DecisionAllow, DecisionDeny, DecisionSuspend:
		return true
	default:
		return false
	}
}

// Bounds of the bounded human/machine fields carried by one refusal and by the
// audit event. They are Go-side limits, so an oversized message is truncated
// instead of becoming an unbounded durable field.
const (
	maxMessageBytes = 200
	maxHintBytes    = 128
	maxTargetBytes  = 512
	maxActionBytes  = 64
	maxScopeBytes   = 256
)

// Refusal is one closed-set policy refusal. Every refusal carries the nine
// fields of design §4, including an audit event id: the id is generated before
// the event is written, so a refused call always names the event that explains
// it even when the sink write itself fails (the caller sees AuditErr).
type Refusal struct {
	Code         Code   `json:"code"`
	Axis         Axis   `json:"axis"`
	Action       string `json:"action"`
	Target       string `json:"target,omitempty"`
	Scope        string `json:"scope"`
	Message      string `json:"message"`
	Hint         string `json:"hint"`
	Escalation   bool   `json:"escalation"`
	AuditEventID string `json:"audit_event_id"`
	// Enforcement is the per-axis enforcement statement of the grant at the
	// moment of the decision (for example "file=partial network=full
	// process=partial cleanup=partial"). It lands in the model-visible refusal
	// and in the audit event, so a partial promise is visible on the refusal
	// path too and is never consumed as full (ADR-068 §二).
	Enforcement string `json:"enforcement,omitempty"`
}

// Error implements error so a refusal can be returned through ordinary Go error
// paths without losing the machine-readable code.
func (r Refusal) Error() string {
	return string(r.Code) + ": " + r.Message
}

// Decision derives the audit decision of the refusal: an approval requirement is
// a suspend decision, everything else is a deny decision.
func (r Refusal) Decision() AuditDecision {
	if r.Code == CodeApprovalRequired {
		return DecisionSuspend
	}
	return DecisionDeny
}

// Validate checks the closed set and the required fields. A refusal that does
// not validate must be replaced by a REFUSED_UNKNOWN fail-closed refusal by the
// caller; it is never silently admitted.
func (r Refusal) Validate() error {
	if !r.Code.Valid() {
		return fmt.Errorf("%w: refusal code %q", ErrTierInvalid, r.Code)
	}
	if !r.Axis.Valid() {
		return fmt.Errorf("%w: refusal axis %q", ErrTierInvalid, r.Axis)
	}
	if strings.TrimSpace(r.Action) == "" {
		return fmt.Errorf("%w: refusal action is empty", ErrTierInvalid)
	}
	if strings.TrimSpace(r.Scope) == "" {
		return fmt.Errorf("%w: refusal scope is empty", ErrTierInvalid)
	}
	if strings.TrimSpace(r.Message) == "" {
		return fmt.Errorf("%w: refusal message is empty", ErrTierInvalid)
	}
	if strings.TrimSpace(r.Hint) == "" {
		return fmt.Errorf("%w: refusal hint is empty", ErrTierInvalid)
	}
	if strings.TrimSpace(r.AuditEventID) == "" {
		return fmt.Errorf("%w: refusal audit event id is empty", ErrTierInvalid)
	}
	return nil
}

// DefaultAxis is the axis a refusal code belongs to; a tool-specific check may
// name a more precise axis explicitly.
func DefaultAxis(code Code) Axis {
	switch code {
	case CodeForbiddenWriteDomain:
		return AxisFile
	case CodeForbiddenTool:
		return AxisPolicy
	case CodeNetworkDenied:
		return AxisNetwork
	case CodeSandboxUnavailable:
		return AxisEnforcement
	case CodeApprovalRequired:
		return AxisPolicy
	case CodeInvalidRequest:
		return AxisInput
	default:
		return AxisPolicy
	}
}

// EscalationOf reports whether the code is an environment/policy escalation
// (design §4 escalation column). It is derived from the code, never supplied by
// a caller, so a refusal cannot claim a different escalation than its code.
func EscalationOf(code Code) bool {
	switch code {
	case CodeSandboxUnavailable, CodeApprovalRequired, CodePolicyUnavailable, CodeRefusedUnknown:
		return true
	default:
		return false
	}
}

// HintFor is the deterministic machine-readable rewrite suggestion of one code.
// A tool-specific check may pass its own more precise hint token instead; the
// adapter never invents free text.
func HintFor(code Code) string {
	switch code {
	case CodeForbiddenWriteDomain:
		return "write_only_inside_the_task_write_contract"
	case CodeForbiddenTool:
		return "use_only_tools_granted_to_this_task"
	case CodeNetworkDenied:
		return "network_effects_are_not_available_under_the_declared_tier"
	case CodeSandboxUnavailable:
		return "restore_the_sandbox_backend_then_retry"
	case CodeApprovalRequired:
		return "request_a_human_approved_tier_grant_then_retry"
	case CodeInvalidRequest:
		return "fix_the_request_shape_then_retry"
	case CodePolicyUnavailable:
		return "restore_the_policy_inputs_then_retry"
	default:
		return "do_not_retry_without_review"
	}
}

// boundsText truncates one bounded text field on a rune boundary so a durable
// field never carries half a UTF-8 sequence.
func boundedText(value string, maxBytes int) string {
	if len(value) <= maxBytes {
		return value
	}
	cut := maxBytes
	for cut > 0 && value[cut]&0xC0 == 0x80 {
		cut--
	}
	return value[:cut]
}
