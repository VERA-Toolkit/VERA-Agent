// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// ErrCapabilityRequired reports a service construction with a tool executor but
// no usable capability gate. A production tool surface never runs with a nil
// authorizer: the legacy nil-gate construction exists only for same-package
// tests that pin the historical wire/fingerprint shape.
var ErrCapabilityRequired = errors.New("runflow: a tool executor requires a capability authorizer and a trusted caller")

// CapabilityGate couples the read-only authority contract with the host-trusted
// caller identity. Subject and Roles are host configuration; Scope is always
// filled from the trusted turn/task scope by the runtime, never from the model
// or a tool argument.
type CapabilityGate struct {
	Authorizer contracts.CapabilityAuthorizer
	Caller     contracts.TrustedCaller
	// MCPDenied is an optional audit hook for well-formed MCP capability
	// denials (sub_key mcp:<tool_name>). It receives the exact ref and closed
	// authorization reason and never runs for legacy tools or skills.
	MCPDenied func(ctx context.Context, ref contracts.CapabilityToolRef, subKey string, reason contracts.AuthorizationReason)
}

// ToolCapabilityResolver is the consumer-side optional interface an executor
// implements to map an exact compiled tool name onto the capability ref and
// sub_key it is about to execute. It must be backed by the same compiled
// definition the executor validates and executes; a missing resolver fails
// closed. The method shape intentionally matches the static builtin catalog.
type ToolCapabilityResolver interface {
	ResolveCapability(tool string) (contracts.CapabilityToolRef, string, bool)
}

// CapabilityEvidence is the optional per-call capability evidence carried on a
// tool call record and tool precheck. It binds the exact ref/sub_key, the
// allowed flag, the closed authority reason (or the runtime unavailable code),
// the matched IDs when allowed and the authority evidence time. It never
// contains grant/review internals on the model-visible result.
type CapabilityEvidence struct {
	Ref        contracts.CapabilityToolRef `json:"ref"`
	SubKey     string                      `json:"sub_key"`
	Allowed    bool                        `json:"allowed"`
	Reason     string                      `json:"reason"`
	GrantID    string                      `json:"grant_id,omitempty"`
	ReleaseID  string                      `json:"release_id,omitempty"`
	ReviewID   string                      `json:"review_id,omitempty"`
	ObservedAt time.Time                   `json:"observed_at,omitempty"`
}

// capabilityOutcome is the runtime mapping of one authority decision. Allowed
// is true only for a well-formed allow decision with all three matched IDs.
type capabilityOutcome struct {
	Allowed     bool
	Disposition ToolDisposition
	Reason      string
	Evidence    *CapabilityEvidence
}

func unavailableOutcome(evidence *CapabilityEvidence) capabilityOutcome {
	if evidence == nil {
		evidence = &CapabilityEvidence{}
	}
	evidence.Allowed = false
	evidence.Reason = ToolReasonCapabilityUnavailable
	evidence.GrantID, evidence.ReleaseID, evidence.ReviewID = "", "", ""
	return capabilityOutcome{
		Allowed: false, Disposition: ToolUnavailable,
		Reason: ToolReasonCapabilityUnavailable, Evidence: evidence,
	}
}

func validTrustedCaller(caller contracts.TrustedCaller, scope sessioninput.Scope) bool {
	if strings.TrimSpace(caller.Subject) == "" || strings.TrimSpace(string(scope)) == "" || len(caller.Roles) == 0 {
		return false
	}
	for _, role := range caller.Roles {
		if strings.TrimSpace(role) == "" {
			return false
		}
	}
	return true
}

// resolveAndAuthorize resolves the exact capability identity from the executor
// and asks the authority for the current decision. It is the only resolver and
// Authorize call site of precheck. A malformed resolver result or an authority
// error/malformed decision is always unavailable (fail closed); a well-formed
// deny is a capability denial.
// resolverIdentityMatches binds the resolved capability identity to the model
// tool name. The legacy form requires ref.ToolName to equal the tool name
// exactly (builtin tools and skills). MCP tools keep the bare tool_name in the
// capability ref and expose the qualified name mcp:<server_id>:<tool_name> to
// the model; that qualified form is accepted only with the exact matching MCP
// sub_key mcp:<tool_name>.
func resolverIdentityMatches(ref contracts.CapabilityToolRef, subKey, tool string) bool {
	if strings.HasPrefix(subKey, "mcp:") {
		if subKey != "mcp:"+ref.ToolName || ref.ServerID == "" || len(tool) > 64 {
			return false
		}
		return tool == "mcp:"+ref.ServerID+":"+ref.ToolName
	}
	return ref.ToolName == tool
}

func resolveAndAuthorize(ctx context.Context, gate CapabilityGate, executor ToolExecutor, scope sessioninput.Scope, proposal *ToolProposal) capabilityOutcome {
	if gate.Authorizer == nil || !validTrustedCaller(gate.Caller, scope) {
		return unavailableOutcome(nil)
	}
	resolver, ok := executor.(ToolCapabilityResolver)
	if !ok || resolver == nil {
		return unavailableOutcome(nil)
	}
	ref, subKey, ok := resolver.ResolveCapability(proposal.Tool)
	if !ok || ref.Validate() != nil || !resolverIdentityMatches(ref, subKey, proposal.Tool) || strings.TrimSpace(subKey) == "" {
		return unavailableOutcome(nil)
	}
	// Bind the resolved identity to the proposal before authorizing so every
	// refusal from this point on carries the identity in its fingerprint.
	proposal.Capability = ref
	proposal.CapabilitySubKey = subKey
	return authorizeProposal(ctx, gate, scope, ref, subKey)
}

// authorizeProposal performs the single authorizer call and maps its outcome.
func authorizeProposal(ctx context.Context, gate CapabilityGate, scope sessioninput.Scope, ref contracts.CapabilityToolRef, subKey string) capabilityOutcome {
	if gate.Authorizer == nil || !validTrustedCaller(gate.Caller, scope) || strings.TrimSpace(subKey) == "" {
		return unavailableOutcome(&CapabilityEvidence{Ref: ref, SubKey: subKey})
	}
	caller := gate.Caller
	caller.Roles = append([]string(nil), gate.Caller.Roles...)
	caller.Scope = string(scope)
	decision, err := gate.Authorizer.Authorize(ctx, caller, ref, subKey)
	if err != nil {
		// A non-nil error is always unavailable, even if the decision value
		// carries fields. Do not copy any decision field into the evidence.
		return unavailableOutcome(&CapabilityEvidence{Ref: ref, SubKey: subKey})
	}
	// A decision must echo the exact request identity; a mismatched or missing
	// echo is malformed authority output and fails closed as unavailable.
	if decision.Ref != ref || decision.SubKey != subKey {
		return unavailableOutcome(&CapabilityEvidence{Ref: ref, SubKey: subKey})
	}
	if decision.Allowed {
		// A malformed allow (missing matched IDs, wrong reason or zero evidence
		// time) is an unavailable authority, never an allow.
		if decision.Reason != contracts.AuthorizationReasonAllowed ||
			decision.GrantID == "" || decision.ReleaseID == "" || decision.ReviewID == "" ||
			decision.ObservedAt.IsZero() {
			return unavailableOutcome(&CapabilityEvidence{Ref: ref, SubKey: subKey})
		}
		return capabilityOutcome{
			Allowed: true,
			Evidence: &CapabilityEvidence{
				Ref: ref, SubKey: subKey, Allowed: true, Reason: string(decision.Reason),
				GrantID: string(decision.GrantID), ReleaseID: string(decision.ReleaseID),
				ReviewID: string(decision.ReviewID), ObservedAt: decision.ObservedAt,
			},
		}
	}
	// A well-formed denial carries a closed capability_* reason. An invalid or
	// contradictory reason is malformed authority output: unavailable.
	if !decision.Reason.Valid() || decision.Reason == contracts.AuthorizationReasonAllowed {
		return unavailableOutcome(&CapabilityEvidence{Ref: ref, SubKey: subKey})
	}
	if gate.MCPDenied != nil && strings.HasPrefix(subKey, "mcp:") {
		gate.MCPDenied(ctx, ref, subKey, decision.Reason)
	}
	return capabilityOutcome{
		Allowed:     false,
		Disposition: ToolDenied,
		Reason:      ToolReasonCapabilityDenied,
		Evidence: &CapabilityEvidence{
			Ref: ref, SubKey: subKey, Allowed: false, Reason: string(decision.Reason),
			// Deny binds only objects determined by the authority; missed IDs
			// stay empty and are never fabricated.
			GrantID: string(decision.GrantID), ReleaseID: string(decision.ReleaseID),
			ReviewID: string(decision.ReviewID), ObservedAt: decision.ObservedAt,
		},
	}
}

// reauthorizeProposal is the action-admission point check. It asks the same
// authority again with the exact proposal ref/sub_key and the trusted scope.
func reauthorizeProposal(ctx context.Context, gate CapabilityGate, proposal ToolProposal, scope sessioninput.Scope) capabilityOutcome {
	if proposal.Capability == (contracts.CapabilityToolRef{}) || strings.TrimSpace(proposal.CapabilitySubKey) == "" {
		return unavailableOutcome(&CapabilityEvidence{Ref: proposal.Capability, SubKey: proposal.CapabilitySubKey})
	}
	return authorizeProposal(ctx, gate, scope, proposal.Capability, proposal.CapabilitySubKey)
}
