// SPDX-License-Identifier: Apache-2.0

package devhttp

// M3 execution-policy wiring (#468). The task-bound run has exactly one tool
// decision face: the m3ToolPolicy below implements runflow.ToolPolicy and is
// injected into the run service, so a read, a write and a shell call are all
// decided in the same place, before the action admission point. The policy
// delegates the tier/write-contract/sandbox decision to internal/execpolicy,
// writes one allow/deny/suspend audit event per decision, and never executes a
// tool or rewrites a proposal.
//
// The policy receives a detached copy of the canonical arguments, so a decision
// can never mutate the executed call (ADR-059 Q6). The shell structure/cwd
// check is delegated to shelltool.Check (validate-only) so a structurally
// refused command is refused at precheck time, not only at the execution
// boundary; shelltool.Run repeats the same check, so the decided command is the
// executed command.

import (
	"context"
	"encoding/json"
	"log"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/shelltool"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// m3WriteContract adapts the task's compiled write-set manifest to the
// execution-policy contract seam. The manifest remains the single owner of the
// allow/exclude/hard-deny rules; the policy only asks it.
type m3WriteContract struct {
	set m3workspace.WriteSet
}

// WriteAllowed reports whether one worktree-relative path is writable.
func (c m3WriteContract) WriteAllowed(rel string) (bool, string) {
	code, message := c.set.Denial(rel)
	return code == "", message
}

// DomainCovered reports whether the whole directory subtree is covered by one
// directory allow rule of the manifest.
func (c m3WriteContract) DomainCovered(rel string) (bool, string) {
	return c.set.CoversSubtree(rel)
}

// m3SandboxFact adapts the optional shell tool's availability to the policy
// seam. It reports a fact only; it never executes.
type m3SandboxFact struct {
	tool *shelltool.Tool
}

// Available reports the sandbox availability fact, re-probing a previously
// failed backend once.
func (f m3SandboxFact) Available(ctx context.Context) (bool, string) {
	if f.tool == nil {
		return false, "no sandbox backend is available"
	}
	return f.tool.Available(ctx)
}

// m3ToolPolicy is the single execution-policy decision face of one task-bound
// run. It classifies a compiled tool into the closed effect vocabulary, runs the
// tool-specific validate-only check and then the shared policy decision.
type m3ToolPolicy struct {
	decider *execpolicy.Decider
	shell   *shelltool.Tool
	reads   map[string]bool
	writes  map[string]bool
}

// newM3ToolPolicy binds the task contract, the declared tiers, the sandbox fact
// and the audit sink of one task-bound run.
func newM3ToolPolicy(tiers execpolicy.Tiers, contract m3WriteContract, scope string, audit execpolicy.AuditSink, shell *shelltool.Tool, reads, writes []string) *m3ToolPolicy {
	policy := &m3ToolPolicy{
		decider: &execpolicy.Decider{
			Tiers:    tiers,
			Contract: contract,
			Scope:    scope,
			Audit:    audit,
			Sandbox:  m3SandboxFact{tool: shell},
			// An exposed shell tool writes through a directory-granularity bind
			// mount: the per-file write-set filters cannot run inside it, so the
			// file axis is partial in every refusal/audit of this run. The partial
			// is only live when the shell can actually execute under the grant. A
			// read-only tier keeps the shell exposed and refuses every shell call at
			// the policy face before it can write, so the file axis stays full; a
			// network-allowlist tier is refused at host startup by ValidateForHost
			// and never starts a host. Without a shell tool the file axis is full
			// (the compiled write tools check every path).
			FilePartial: execpolicy.FileMountPartial(tiers, shell != nil),
		},
		shell:  shell,
		reads:  make(map[string]bool, len(reads)),
		writes: make(map[string]bool, len(writes)),
	}
	for _, name := range reads {
		policy.reads[name] = true
	}
	for _, name := range writes {
		policy.writes[name] = true
	}
	return policy
}

// Decide implements runflow.ToolPolicy. It returns nil for an admitted call and
// the full closed refusal otherwise; an audit write gap is logged explicitly so
// a missing audit row is never silent.
func (p *m3ToolPolicy) Decide(ctx context.Context, proposal runflow.ToolProposal) *runflow.ToolRefusal {
	decision := p.decide(ctx, proposal)
	if decision.AuditErr != nil {
		log.Printf("devhttp: execution policy audit gap for tool %q (decision is still carried; the audit event is missing): %v",
			proposal.Tool, decision.AuditErr)
	}
	if decision.Refusal == nil {
		return nil
	}
	return toRunflowRefusal(*decision.Refusal)
}

// decide classifies the tool and dispatches to the appropriate decision path.
func (p *m3ToolPolicy) decide(ctx context.Context, proposal runflow.ToolProposal) execpolicy.Decision {
	if p.shell != nil && proposal.Tool == p.shell.Name() {
		return p.decideShell(ctx, proposal)
	}
	if p.writes[proposal.Tool] {
		return p.decideWrite(ctx, proposal)
	}
	if p.reads[proposal.Tool] {
		return p.decider.Decide(ctx, execpolicy.Request{Tool: proposal.Tool, Effect: execpolicy.EffectRead})
	}
	return p.decider.Refuse(ctx, execpolicy.Request{Tool: proposal.Tool}, execpolicy.CodeRefusedUnknown, "",
		"the tool is not classified by the execution-policy face", "")
}

// decideShell validates the command structure first (validate-only) and then
// applies the tiers, the network axis, the write-domain intersection and the
// sandbox availability fact.
func (p *m3ToolPolicy) decideShell(ctx context.Context, proposal runflow.ToolProposal) execpolicy.Decision {
	target := shelltool.CommandTarget(proposal.Arguments)
	request := execpolicy.Request{
		Tool:        proposal.Tool,
		Effect:      execpolicy.EffectExecute,
		Target:      target,
		WriteDomain: p.shell.WriteDomain(),
	}
	if refusal := p.shell.Check(proposal.Arguments); refusal != nil {
		code, hint := policyCodeForShellRefusal(refusal)
		return p.decider.Refuse(ctx, request, code, target, refusal.Message, hint)
	}
	return p.decider.Decide(ctx, request)
}

// decideWrite reads the target path from the compiled write arguments and
// applies the file tier and the task write contract.
func (p *m3ToolPolicy) decideWrite(ctx context.Context, probe runflow.ToolProposal) execpolicy.Decision {
	request := execpolicy.Request{Tool: probe.Tool, Effect: execpolicy.EffectWrite}
	target, ok := writeTargetOf(probe.Arguments)
	if !ok {
		return p.decider.Refuse(ctx, request, execpolicy.CodeInvalidRequest, "",
			"the write call arguments are not the declared closed object", "")
	}
	request.Target = target
	return p.decider.Decide(ctx, request)
}

// writeTargetOf decodes the bounded target path of one compiled write call.
func writeTargetOf(arguments json.RawMessage) (string, bool) {
	var params struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal(arguments, &params); err != nil {
		return "", false
	}
	return params.Path, true
}

// policyCodeForShellRefusal maps the shell tool's own structural/forbidden
// refusal onto the closed execution-policy set, preserving its machine hint.
func policyCodeForShellRefusal(refusal *shelltool.Refusal) (execpolicy.Code, string) {
	hint := strings.TrimSpace(refusal.Hint)
	switch {
	case refusal.Code == shelltool.CodeForbiddenCommand:
		return execpolicy.CodeForbiddenTool, hint
	case refusal.Code == shelltool.CodeSandboxUnavailable:
		return execpolicy.CodeSandboxUnavailable, hint
	case refusal.Hint == shelltool.HintWriteDomain, refusal.Hint == shelltool.HintRelativeCwd, refusal.Hint == shelltool.HintCwdMissing:
		return execpolicy.CodeForbiddenWriteDomain, hint
	default:
		return execpolicy.CodeInvalidRequest, hint
	}
}

// toRunflowRefusal converts one policy refusal into the runflow carrier. The
// runflow layer only carries the fields; the host policy owns their meaning. The
// enforcement statement must travel with the refusal, otherwise the model-visible
// synthetic result and the recorded tool_call.settled error silently lose the
// partial fact (design §5, ADR-068 §二). For a task-bound M3 run that record is
// recorded in the run's process-local store (restart loses it); the durable audit
// fact is the PG signal_log row.
func toRunflowRefusal(refusal execpolicy.Refusal) *runflow.ToolRefusal {
	return &runflow.ToolRefusal{
		Code:         string(refusal.Code),
		Axis:         string(refusal.Axis),
		Action:       refusal.Action,
		Target:       refusal.Target,
		Scope:        refusal.Scope,
		Message:      refusal.Message,
		Hint:         refusal.Hint,
		Escalation:   refusal.Escalation,
		AuditEventID: refusal.AuditEventID,
		Enforcement:  refusal.Enforcement,
	}
}
