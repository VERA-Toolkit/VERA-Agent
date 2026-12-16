// SPDX-License-Identifier: Apache-2.0

package devhttp

// ExecutionJournal-backed M3 assembly (EJ-3). When M3HostConfig.Journal is set,
// the M3 surface is durable on PostgreSQL through one ExecutionJournal:
//
//   - the task-bound runflow service commits every run fact/terminal through the
//     journal fence (no MemoryStore);
//   - the real m3ToolPolicy becomes a runflow.RecordedToolPolicy: the pure
//     decision is computed first, then the policy.decision fact is committed and
//     only a commit success makes allow/deny/suspend take effect (D6);
//   - the task-level policy.tier_declared is the first fact of the task case
//     stream, and the host-level declaration lives on its own host case stream
//     (scope vera-agent-host) with its own trace;
//   - ControlledChange's task/gate/evidence/review rows and case facts commit in
//     one PostgreSQL transaction through the ChangeStore adapter (TxJournal).
//
// The legacy MemoryStore/FileStore, Audit sink and signalPolicyAudit writer stay
// only for the non-PG (SQLite bootstrap) and test path; this assembly never
// constructs them.

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/storeid"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Agent/runtime/controlledchange"
)

// CaseStreamLookup resolves one case stream by (scope, external key). The
// PostgreSQL journal adapter implements it for the M3 policy/tier path.
type CaseStreamLookup interface {
	CaseStreamByExternalKey(ctx context.Context, scope, externalKey string) (journal.StreamView, error)
	// LatestTaskCaseStream returns the current (newest-epoch) task case stream
	// of one task generation (initial or continuation stream).
	LatestTaskCaseStream(ctx context.Context, scope, taskID string, generation int64) (journal.StreamView, error)
}

// CaseStreamEnsurer lazily ensures the task case stream writable by the current
// fence epoch: it returns the existing current-epoch stream or opens the
// new-epoch continuation stream when the newest stream belongs to an older
// epoch. The PostgreSQL ChangeStore implements it in one transaction that locks
// the open cc_tasks row and runs OpenCaseTx for the continuation.
type CaseStreamEnsurer interface {
	EnsureTaskCaseStream(ctx context.Context, taskID string, generation int64) (journal.StreamView, error)
}

// M3JournalConfig is the host-injected ExecutionJournal assembly of the M3
// surface. All members are required when it is set.
type M3JournalConfig struct {
	// Journal is the ExecutionJournal seam for run and case facts.
	Journal journal.Journal
	// Store is the ControlledChange PG adapter (implements controlledchange.Store
	// and ReviewCommitter; every append writes domain rows + case facts in one
	// PostgreSQL transaction via TxJournal.AppendCaseTx).
	Store controlledchange.Store
	// RunReader is the compatibility mirror reader of the task-bound runflow
	// service (the same reader the M2 journal host uses).
	RunReader runflow.TurnReader
	// CaseStreams resolves task case streams for policy facts.
	CaseStreams CaseStreamLookup
	// EnsureCaseStream lazily ensures the current-epoch task case stream for
	// policy facts (creating the continuation stream when the first write after
	// a restart is a policy.decision).
	EnsureCaseStream CaseStreamEnsurer
	// Fence is the access-scope owner fence; HostFence is the vera-agent-host
	// scope owner fence of the host startup tier declaration.
	Fence     journal.OwnerFence
	HostFence journal.OwnerFence
	// EnsureRunSession registers the synthetic M3 run session row for the legacy
	// agent.turns compatibility mirror (the PG mirror keeps its sessions FK). It
	// is optional: a pure journal reader needs no mirror session.
	EnsureRunSession func(ctx context.Context, scope, sessionID string) error
}

// journalMode reports whether the M3 surface is journal-backed.
func (h *handler) journalMode() bool {
	return h.cfg.M3 != nil && h.cfg.M3.Journal != nil
}

// newM3JournalToken returns one fresh canonical UUID used as a startup
// generation / trace identity of the M3 journal path.
func newM3JournalToken() (string, error) {
	raw, err := storeid.NewUUIDv4()
	if err != nil {
		return "", fmt.Errorf("devhttp: generate journal id: %w", err)
	}
	return storeid.FormatUUID(raw), nil
}

// m3TaskTraceID returns the deterministic task trace of one (handler startup
// salt, access scope, task id). Determinism makes an ambiguous-commit retry of
// task open reuse the same trace as the committed task.opened fact, so the
// service can adopt the canonical committed Task and the run host joins the
// committed trace (one task, one trace).
func m3TaskTraceID(salt, scope, taskID string) string {
	sum := sha256.Sum256([]byte("vera-m3-task-trace:" + salt + "\x00" + scope + "\x00" + taskID))
	var b [16]byte
	copy(b[:], sum[:16])
	b[6] = (b[6] & 0x0f) | 0x50 // version 5 (name-based, SHA-256 derived)
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	return storeid.FormatUUID(b)
}

// declareHostTierDeclarationJournal writes the host startup tier declaration as
// a policy.tier_declared fact on its OWN host case stream (scope literal
// vera-agent-host, fresh trace, external key host:<instance>:<startup token>).
// It never joins a task trace. A commit failure fails host startup closed.
func (h *handler) declareHostTierDeclarationJournal(ctx context.Context, tiers execpolicy.Tiers, at time.Time) error {
	jcfg := h.cfg.M3.Journal
	if jcfg == nil || jcfg.Journal == nil {
		return errors.New("devhttp: M3 journal config is required for the host tier declaration")
	}
	if err := tiers.Validate(); err != nil {
		return fmt.Errorf("devhttp: tier declaration is outside the closed set: %w", err)
	}
	if jcfg.HostFence.Scope != policyHostScope || jcfg.HostFence.Epoch <= 0 {
		return errors.New("devhttp: M3 host journal fence is not for the vera-agent-host scope")
	}
	token, err := newM3JournalToken()
	if err != nil {
		return err
	}
	externalKey := fmt.Sprintf("host:%s:%s", h.cfg.InstanceID, token)
	if at.IsZero() {
		at = h.now()
	}
	_, err = jcfg.Journal.OpenCase(ctx, journal.CaseSpec{
		Fence:       jcfg.HostFence,
		Scope:       policyHostScope,
		ExternalKey: externalKey,
		Trace:       journal.TraceSpec{},
		First: []journal.FactDraft{{
			Kind:    journal.FactPolicyTierDeclared,
			At:      at.UTC(),
			Payload: map[string]any{"scope": policyHostScope, "tiers": tiers.String()},
		}},
	})
	if err != nil {
		return fmt.Errorf("devhttp: commit host policy.tier_declared fact: %w", err)
	}
	return nil
}

// m3TaskCaseStream resolves the task case stream of the task's current
// generation under the access-scope fence. Policy decisions are appended to
// this stream so they share the task's trace and stream with the tier
// declaration and the ControlledChange facts.
func (h *handler) m3TaskCaseStream(ctx context.Context, taskID string) (journal.StreamRef, error) {
	if !h.journalMode() {
		return journal.StreamRef{}, errors.New("devhttp: M3 is not journal-backed")
	}
	jcfg := h.cfg.M3.Journal
	task, err := h.cc.Get(ctx, taskID)
	if err != nil {
		return journal.StreamRef{}, fmt.Errorf("devhttp: resolve task %q for a policy fact: %w", taskID, err)
	}
	key := journal.TaskCaseExternalKey(task.TaskID, task.Generation)
	if jcfg.EnsureCaseStream == nil {
		return journal.StreamRef{}, fmt.Errorf("devhttp: resolve task case stream %q: no case-stream ensurer is configured", key)
	}
	// The first write of a new owner epoch may be a policy.decision (no prior
	// gate/ControlledChange write). Querying only existing streams would return
	// the old-epoch initial stream and fail with ErrFenced (D8); the ensurer
	// lazily opens the current-epoch continuation stream in that case.
	view, err := jcfg.EnsureCaseStream.EnsureTaskCaseStream(ctx, task.TaskID, task.Generation)
	if err != nil {
		return journal.StreamRef{}, fmt.Errorf("devhttp: ensure task case stream: %w", err)
	}
	if view.Kind != journal.KindCase || view.OwnerEpoch != jcfg.Fence.Epoch {
		return journal.StreamRef{}, fmt.Errorf("%w: task case stream is not owned by the current fence epoch", journal.ErrFenced)
	}
	return journal.StreamRef{Kind: journal.KindCase, ID: view.ID}, nil
}
