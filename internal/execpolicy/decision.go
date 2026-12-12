// SPDX-License-Identifier: Apache-2.0

package execpolicy

import (
	"context"
	"errors"
	"path"
	"strings"
	"time"
)

// Effect is the closed effect class of one tool call, used as a decision input.
// The host adapter maps a compiled tool onto exactly one effect; an unmapped
// value is refused as REFUSED_UNKNOWN.
type Effect string

const (
	// EffectRead reads workspace content and has no write side effect.
	EffectRead Effect = "read"
	// EffectWrite creates, patches or deletes one path inside the write domain.
	EffectWrite Effect = "write"
	// EffectExecute runs a command in the sandbox (the bounded shell tool).
	EffectExecute Effect = "execute"
	// EffectNetwork performs a network effect (no tool exposes one in this
	// phase; the value exists so a future tool cannot bypass the network axis).
	EffectNetwork Effect = "network"
)

// Valid reports whether e is one of the closed effects.
func (e Effect) Valid() bool {
	switch e {
	case EffectRead, EffectWrite, EffectExecute, EffectNetwork:
		return true
	default:
		return false
	}
}

// Contract is the task write contract the policy consults for a write effect.
// It is the already-enforced m3workspace.WriteSet adapted by the host; the
// policy never re-implements the manifest.
type Contract interface {
	// WriteAllowed reports whether one worktree-relative slash path is
	// writable, with a bounded human reason when it is not.
	WriteAllowed(rel string) (bool, string)
	// DomainCovered reports whether the whole directory subtree is inside the
	// contract's allow rules, with a bounded human reason when it is not. The
	// shell write domain is a directory, so an intersection is only provable at
	// directory granularity (the mount is the enforcement unit).
	DomainCovered(rel string) (bool, string)
}

// Sandbox is the availability fact of the execution backend. It reports a fact;
// it never decides and never executes.
type Sandbox interface {
	Available(ctx context.Context) (bool, string)
}

// Request is one decision input: tool name, effect, target and write domain.
// The host adapter builds it; a model never supplies it directly.
type Request struct {
	// Tool is the compiled tool name, bounded before it becomes a refusal or
	// audit field.
	Tool string
	// Effect is the closed effect class.
	Effect Effect
	// Target is the path being written for a write effect, "" for a read, or a
	// bounded command / destination summary for an execute/network effect.
	Target string
	// WriteDomain is the resolved worktree-relative slash directory an execute
	// effect may write; "." means the whole workspace.
	WriteDomain string
}

// Decision is the outcome of one policy decision: Refusal is nil for an allow
// decision, and AuditErr records an audit-write failure that the caller must
// report as an explicit gap. A non-nil Refusal with a non-nil AuditErr means the
// call stayed refused but its audit row is missing (never silent).
type Decision struct {
	Refusal  *Refusal
	AuditErr error
}

// Allowed reports whether the decision admits the call.
func (d Decision) Allowed() bool { return d.Refusal == nil }

// ErrAuditUnavailable means the policy has no audit sink. An allow decision is
// then refused (POLICY_UNAVAILABLE) because a call is never allowed without its
// audit fact; a deny decision keeps its refusal and reports the audit gap.
var ErrAuditUnavailable = errors.New("execpolicy: no execution-policy audit sink is configured")

// auditUnavailableID marks a refusal whose audit event id could not be
// generated: the refusal still names an explicit audit gap instead of an empty
// field.
const auditUnavailableID = "audit-unavailable"

// Decider is the single execution-policy decision face. It holds the declared
// tiers, the task write contract and the sandbox availability fact, and it
// writes one audit event per decision. It never executes and never rewrites a
// proposal (ADR-059 Q6).
type Decider struct {
	Tiers    Tiers
	Contract Contract
	Sandbox  Sandbox
	Audit    AuditSink
	Scope    string
	// FilePartial reports whether a directory-granularity execution mount is
	// exposed. When it is, the per-file write-set filters cannot run inside the
	// mount, so every refusal and audit event reports the file axis as partial
	// instead of full (ADR-068 §二: partial stays visible and is never consumed
	// as full).
	FilePartial bool
	// Now and NewEventID are injectable for deterministic tests. Nil means the
	// system clock and NewEventID.
	Now        func() time.Time
	NewEventID func() (string, error)
}

// Decide is the single decision function of the execution policy. The order is
// fixed and is the documented policy order:
//
//  1. unreadable tier declaration -> POLICY_UNAVAILABLE (fail-closed)
//  2. danger-full-access -> POLICY_UNAVAILABLE (never dispatched)
//  3. unknown tool or effect -> REFUSED_UNKNOWN (fail-closed)
//  4. read -> allow at every supported file tier
//  5. write -> tier must grant workspace-write (else APPROVAL_REQUIRED), then
//     the target must be a safe relative path inside the write contract
//  6. execute -> tier must grant workspace-write (else FORBIDDEN_TOOL), the
//     declared network tier must be enforceable (else NETWORK_DENIED), the
//     write domain must be covered by the contract (else FORBIDDEN_WRITE_DOMAIN)
//     and the sandbox must be available (else SANDBOX_UNAVAILABLE)
//  7. network -> any non-none declared tier is refused NETWORK_DENIED in this
//     phase because no egress enforcement exists (an explicit fail-closed)
//
// A decision that cannot be audited is never allowed: an allow whose audit
// write fails becomes POLICY_UNAVAILABLE.
func (d *Decider) Decide(ctx context.Context, req Request) Decision {
	req = d.boundRequest(req)
	if err := d.Tiers.Validate(); err != nil {
		return d.refuse(ctx, req, CodePolicyUnavailable, AxisPolicy, "", "the declared execution policy tiers are not readable")
	}
	if d.Tiers.File == FileDangerFullAccess {
		return d.refuse(ctx, req, CodePolicyUnavailable, AxisPolicy, "", "danger-full-access is never dispatched to a provider")
	}
	if !req.Effect.Valid() {
		return d.refuse(ctx, req, CodeRefusedUnknown, AxisPolicy, "", "the call has an unclassified effect")
	}
	switch req.Effect {
	case EffectRead:
		return d.allow(ctx, req)
	case EffectWrite:
		return d.decideWrite(ctx, req)
	case EffectExecute:
		return d.decideExecute(ctx, req)
	default:
		return d.decideNetwork(ctx, req)
	}
}

// Refuse records one tool-specific refusal through the same construction and
// audit path as the policy's own refusals. The host adapter uses it for a
// structural command refusal so every denial still carries the nine fields and
// one audit event.
func (d *Decider) Refuse(ctx context.Context, req Request, code Code, target, message, hint string) Decision {
	req = d.boundRequest(req)
	return d.refuseWith(ctx, req, code, DefaultAxis(code), target, message, hint)
}

// decideWrite applies the file tier to a create/patch/delete effect and checks
// the target against the task write contract. A write under a tier that does not
// grant workspace-write is the design's "tier crossing": it needs a human
// approval (APPROVAL_REQUIRED, policy axis), never a silent elevation.
func (d *Decider) decideWrite(ctx context.Context, req Request) Decision {
	if !d.Tiers.SupportsWrites() {
		return d.refuse(ctx, req, CodeApprovalRequired, AxisPolicy, req.Target,
			"writing needs a workspace-write grant from a human-approved task contract")
	}
	if strings.TrimSpace(req.Target) == "" {
		return d.refuse(ctx, req, CodeInvalidRequest, AxisInput, "", "the write call does not name a target path")
	}
	target, ok := normalizeRelativePath(req.Target)
	if !ok {
		return d.refuse(ctx, req, CodeForbiddenWriteDomain, AxisFile, req.Target,
			"the target path is absolute or escapes the workspace")
	}
	req.Target = target
	if d.Contract == nil {
		return d.refuse(ctx, req, CodePolicyUnavailable, AxisPolicy, target, "the host has no task write contract")
	}
	if allowed, reason := d.Contract.WriteAllowed(target); !allowed {
		return d.refuse(ctx, req, CodeForbiddenWriteDomain, AxisFile, target, messageOr(reason, "the target path is outside the task write contract"))
	}
	return d.allow(ctx, req)
}

// decideExecute applies the tiers, the network axis, the write-domain
// intersection and the sandbox availability fact to one shell execution.
func (d *Decider) decideExecute(ctx context.Context, req Request) Decision {
	if !d.Tiers.SupportsExecution() {
		return d.refuse(ctx, req, CodeForbiddenTool, AxisPolicy, req.Target,
			"the shell tool needs a workspace-write grant and a sandbox")
	}
	if d.Tiers.Network != NetworkNone {
		return d.refuse(ctx, req, CodeNetworkDenied, AxisNetwork, req.Target,
			"the declared network tier cannot be enforced by this execution backend")
	}
	domain, ok := normalizeWriteDomain(req.WriteDomain)
	if !ok {
		return d.refuse(ctx, req, CodeForbiddenWriteDomain, AxisFile, req.WriteDomain,
			"the granted write domain is not a safe worktree-relative directory")
	}
	req.WriteDomain = domain
	if d.Contract == nil {
		return d.refuse(ctx, req, CodePolicyUnavailable, AxisPolicy, req.Target, "the host has no task write contract")
	}
	if covered, reason := d.Contract.DomainCovered(domain); !covered {
		return d.refuse(ctx, req, CodeForbiddenWriteDomain, AxisFile, domain, messageOr(reason, "the granted write domain is not covered by the task write contract"))
	}
	if d.Sandbox == nil {
		return d.refuse(ctx, req, CodeSandboxUnavailable, AxisEnforcement, req.Target, "no sandbox backend is available")
	}
	if available, reason := d.Sandbox.Available(ctx); !available {
		return d.refuse(ctx, req, CodeSandboxUnavailable, AxisEnforcement, req.Target, messageOr(reason, "the sandbox backend is unavailable"))
	}
	return d.allow(ctx, req)
}

// decideNetwork refuses every network effect in this phase. The tier vocabulary
// keeps none/allowlist/full, but no egress enforcement exists, so an effect is
// refused explicitly instead of silently running with less network than the
// declared tier promises.
func (d *Decider) decideNetwork(ctx context.Context, req Request) Decision {
	return d.refuse(ctx, req, CodeNetworkDenied, AxisNetwork, req.Target,
		"network effects are not enforceable under the declared network tier")
}

// allow writes the allow audit event and admits the call. An allow whose audit
// write fails (or that has no audit sink at all) is refused as
// POLICY_UNAVAILABLE: a call is never allowed without its audit fact.
func (d *Decider) allow(ctx context.Context, req Request) Decision {
	eventID, err := d.nextEventID()
	if err != nil {
		return Decision{
			AuditErr: err,
			Refusal:  d.newRefusal(CodePolicyUnavailable, AxisPolicy, req, "", "the policy audit event id could not be generated", "", auditUnavailableID),
		}
	}
	if d.Audit == nil {
		return Decision{
			AuditErr: ErrAuditUnavailable,
			Refusal: d.newRefusal(CodePolicyUnavailable, AxisPolicy, req, "",
				"the allow decision cannot be audited because no execution-policy audit sink is configured", "", eventID),
		}
	}
	if auditErr := d.Audit.Record(ctx, d.event(eventID, req, nil, DecisionAllow)); auditErr != nil {
		return Decision{
			AuditErr: auditErr,
			Refusal: d.newRefusal(CodePolicyUnavailable, AxisPolicy, req, "",
				"the allow decision could not be audited", "", eventID),
		}
	}
	return Decision{}
}

// refuse builds one closed-set denial refusal and writes its deny/suspend audit
// event. An audit write failure keeps the refusal and reports the gap in
// Decision.AuditErr.
func (d *Decider) refuse(ctx context.Context, req Request, code Code, axis Axis, target, message string) Decision {
	return d.refuseWith(ctx, req, code, axis, target, message, "")
}

// refuseWith is the one refusal constructor; hint "" means the deterministic
// default hint of the code.
func (d *Decider) refuseWith(ctx context.Context, req Request, code Code, axis Axis, target, message, hint string) Decision {
	eventID, idErr := d.nextEventID()
	if idErr != nil {
		eventID = auditUnavailableID
	}
	refusal := d.newRefusal(code, axis, req, target, message, hint, eventID)
	var auditErr error
	if idErr != nil {
		auditErr = idErr
	} else if d.Audit == nil {
		auditErr = ErrAuditUnavailable
	} else if err := d.Audit.Record(ctx, d.event(eventID, req, refusal, refusal.Decision())); err != nil {
		auditErr = err
	}
	return Decision{Refusal: refusal, AuditErr: auditErr}
}

// newRefusal fills the refusal fields with the closed-set defaults of its code.
func (d *Decider) newRefusal(code Code, axis Axis, req Request, target, message, hint, eventID string) *Refusal {
	if hint == "" {
		hint = HintFor(code)
	}
	if message == "" {
		message = string(code)
	}
	return &Refusal{
		Code:         code,
		Axis:         axis,
		Action:       req.Tool,
		Target:       boundedText(target, maxTargetBytes),
		Scope:        boundedText(d.Scope, maxScopeBytes),
		Message:      boundedText(message, maxMessageBytes),
		Hint:         boundedText(hint, maxHintBytes),
		Escalation:   EscalationOf(code),
		AuditEventID: eventID,
		Enforcement:  d.statement(),
	}
}

// statement is the per-axis enforcement fact of this grant and mount shape. It
// is attached to every refusal and audit event, so the model and the audit chain
// see the same partial facts (ADR-068 §二).
func (d *Decider) statement() string {
	return EnforcementStatement(d.Tiers, d.FilePartial)
}

// event builds the shared audit event of one decision.
func (d *Decider) event(eventID string, req Request, refusal *Refusal, decision AuditDecision) AuditEvent {
	event := AuditEvent{
		EventID:     eventID,
		Action:      boundedText(req.Tool, maxActionBytes),
		Target:      boundedText(req.Target, maxTargetBytes),
		Scope:       boundedText(d.Scope, maxScopeBytes),
		Decision:    decision,
		Tiers:       d.Tiers,
		Enforcement: d.statement(),
		At:          d.now(),
	}
	if refusal != nil {
		event.Code = refusal.Code
		event.Axis = refusal.Axis
		event.Escalation = refusal.Escalation
	}
	return event
}

// boundRequest bounds the model-supplied request fields before they become
// refusal/audit fields.
func (d *Decider) boundRequest(req Request) Request {
	req.Tool = boundedText(req.Tool, maxActionBytes)
	req.Target = boundedText(req.Target, maxTargetBytes)
	return req
}

func (d *Decider) now() time.Time {
	if d.Now != nil {
		return d.Now().UTC()
	}
	return time.Now().UTC()
}

func (d *Decider) nextEventID() (string, error) {
	if d.NewEventID != nil {
		return d.NewEventID()
	}
	return NewEventID()
}

// normalizeRelativePath cleans one worktree-relative slash path. Absolute
// paths, drive paths, ".." escapes and NUL are refused.
func normalizeRelativePath(value string) (string, bool) {
	slashed := strings.ReplaceAll(value, "\\", "/")
	if slashed == "" || strings.HasPrefix(slashed, "/") || isWindowsDrivePath(slashed) || strings.ContainsRune(slashed, 0) {
		return "", false
	}
	cleaned := path.Clean(slashed)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", false
	}
	return cleaned, true
}

// normalizeWriteDomain cleans one worktree-relative directory. "." means the
// whole workspace and is allowed; an escape or an absolute path is not.
func normalizeWriteDomain(value string) (string, bool) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return "", false
	}
	slashed := strings.ReplaceAll(trimmed, "\\", "/")
	if path.IsAbs(slashed) || isWindowsDrivePath(slashed) || strings.ContainsRune(slashed, 0) {
		return "", false
	}
	cleaned := path.Clean(slashed)
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", false
	}
	if strings.ContainsRune(cleaned, ':') {
		return "", false
	}
	return cleaned, true
}

// isWindowsDrivePath catches a drive-letter path on every host so a Windows
// absolute path is refused consistently.
func isWindowsDrivePath(slashed string) bool {
	if len(slashed) < 2 || slashed[1] != ':' {
		return false
	}
	letter := slashed[0]
	return (letter >= 'a' && letter <= 'z') || (letter >= 'A' && letter <= 'Z')
}

// messageOr returns message unless it is blank, in which case it returns fallback.
func messageOr(message, fallback string) string {
	if strings.TrimSpace(message) != "" {
		return message
	}
	return fallback
}
