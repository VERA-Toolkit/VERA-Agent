// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/storeid"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// Counters is the injectable zero-call counter set the run increments for model
// calls. Tool calls stay at zero in M1 (no tools exist); the counter is carried
// so a run that takes no tool path can prove it never triggers one either.
type Counters struct {
	ModelCalls *atomic.Int64
	ToolCalls  *atomic.Int64
}

func (c Counters) addModel() {
	if c.ModelCalls != nil {
		c.ModelCalls.Add(1)
	}
}

func (c Counters) addTool() {
	if c.ToolCalls != nil {
		c.ToolCalls.Add(1)
	}
}

// Config is the run service configuration.
type Config struct {
	// Store is the legacy persistence path (durable turn/message/event facts
	// plus the synchronous SignalSink trace). Exactly one of Store and Journal
	// must be configured: a single Service instance has exactly one write path.
	Store Store
	// Journal is the ExecutionJournal-backed path of M1/M2 single turns. When
	// set, Store and Signals must be nil; every run fact, terminal transition
	// and audit outbox row is committed through the journal in one transaction,
	// and Reader supplies the compatibility read model (the legacy mirror rows
	// written by the same journal transaction). The legacy Store/SignalSink
	// path stays for M3/group and the old unit tests until their migration.
	Journal journal.Journal
	// Fence is the scope ownership fence of a journal-backed service. Every
	// journal write carries it; a stale fence is refused by the journal.
	Fence journal.OwnerFence
	// Reader is the read-only run-fact reader of a journal-backed service. It
	// is required when Journal is set; when it is nil the legacy Store (or a
	// test reader) is used.
	Reader TurnReader
	// TraceID optionally joins an existing journal trace for every run of this
	// service instead of allocating a fresh trace per turn. The M3 task-bound
	// host sets it to the task's case-stream trace so the run stream and the
	// task case stream (policy decisions, tier declaration, gate/evidence/review)
	// share one trace. Empty keeps the M1/M2 model (a trace per turn).
	TraceID string
	// Model is required: the only provider seam M1-A1 exercises (deterministic
	// fake).
	Model Model
	// Counters is exposed through the development host's GET /health.
	Counters Counters
	// Now is the clock. Nil means time.Now.
	Now func() time.Time
	// ReplayLimit bounds how many events a resuming consumer may lag behind
	// before it is told to read the history snapshot instead. Zero means
	// DefaultReplayLimit.
	ReplayLimit int
	// ToolExecutor is the tool execution seam. When nil no tool call can
	// execute and every proposal is closed as unavailable; the M1 text path is
	// unchanged. The M2 host injects the compiled read-only table; the M3
	// task-bound host injects the task's read-only table plus its compiled write
	// tools.
	ToolExecutor ToolExecutor
	// ToolPermit is the host-injected range permit. It is required for a tool
	// call to be admitted; a model never supplies one.
	ToolPermit *ToolPermit
	// ToolPolicy is the optional host policy decision face. When set, every
	// registered, permitted and shape-valid call is decided by it before its
	// action admission point; the host writes the allow/deny/suspend audit event
	// and the refusal is carried into the durable record. nil keeps the M2
	// lifecycle exactly as it was.
	ToolPolicy ToolPolicy
	// Capability is the read-only capability authority of the tool surface. When
	// ToolExecutor is non-nil it is required: every registered, permitted and
	// shape-valid tool call is authorized before policy and re-authorized at the
	// action admission point. The runflow kernel depends only on the neutral
	// contracts interface; the authority implementation is injected by the
	// composition root.
	Capability contracts.CapabilityAuthorizer
	// CapabilityCaller is the host-trusted caller identity (Subject/Roles) paired
	// with Capability. Its Scope is filled by the runtime from the trusted turn
	// scope and never from the model or a tool argument.
	CapabilityCaller contracts.TrustedCaller
	// MCPDenialAudit is an optional host hook invoked on well-formed MCP
	// capability denials so the composition root can write the closed
	// mcp_call_denied audit event. It is nil for legacy tool-only hosts.
	MCPDenialAudit func(ctx context.Context, ref contracts.CapabilityToolRef, subKey string, reason contracts.AuthorizationReason)
	// ToolDefinitions are the provider-ready declarations of the permit-covered
	// tools, built once by the host from the compiled tool table. They are
	// carried to every model round so a continuing adapter can replay the Chat
	// tool declarations with the paired tool results. Nil keeps the M1 text
	// request byte-for-byte unchanged.
	ToolDefinitions []ToolDefinition
	// MaxToolRounds bounds how many model tool rounds one run may take. Zero
	// means DefaultMaxToolRounds. A round whose calls were all refused does not
	// consume this budget (ADR-059 Q3); MaxRefusedToolRounds bounds that case.
	MaxToolRounds int
	// MaxRefusedToolRounds bounds how many tool rounds may be refused without
	// executing anything. Zero means DefaultMaxRefusedToolRounds.
	MaxRefusedToolRounds int
	// FinishTimeout bounds one journal terminal commit (Finish or
	// FinishUnknown). Zero means DefaultFinishTimeout; negative is invalid.
	FinishTimeout time.Duration
	// Signals is the optional append-only audit seam of the turn trace. When
	// nil no trace id is generated and no signal is written; that is the
	// unconfigured behavior of the SQLite bootstrap path. When set, one trace
	// id is generated per started turn and every signal of the turn shares it
	// (doc19 §六, ADR-024).
	Signals SignalSink
	// Compaction is the optional auto-compaction seam. Nil (the default) keeps
	// auto-compaction off: no snapshot is built, no Compactor is invoked and no
	// context.compacted event is appended. The assembly layer opts in
	// explicitly with a Compactor, a positive byte threshold and a governance
	// version.
	Compaction *CompactionConfig
	// SkillLoader, SkillCaller and SkillRequests are the optional skill seam.
	// All three empty (the default) keeps skill content off: no skill block is
	// loaded or assembled into any request. When SkillLoader is set, every
	// model round loads each configured skill for SkillCaller (the host-trusted
	// identity) through the loader, which authorizes against current authority
	// facts, verifies the asset digest and audits the outcome. The runtime fills
	// each request's Scope from the trusted turn scope.
	SkillLoader   contracts.SkillLoader
	SkillCaller   contracts.TrustedCaller
	SkillRequests []contracts.SkillLoadRequest
	// Thinking is the trusted host's immutable thinking policy for every run
	// of this service. The zero value is the contract default disabled:
	// enabled requires one of low/high/max and the journal-backed controlled
	// model history (PostgreSQL is the authority). A run never lets the model
	// choose or change the snapshot.
	Thinking ThinkingSnapshot
}

// Service owns the turn/run state machine, the live event fan-out and the
// bounded replay window. It is safe for concurrent use.
type Service struct {
	cfg           Config
	now           func() time.Time
	replayLimit   int
	finishTimeout time.Duration
	// journal is the runflow-facing view of cfg.Journal (Journal plus the two
	// adapter operations M1/M2 needs); nil on the legacy Store path.
	journal journalRunBackend

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
	// lifeMu guards closed and every positive wg.Add (beginRun). Close sets
	// closed under lifeMu before it waits, so a launch slot is either
	// registered before Close starts waiting or refused with ErrClosed: no
	// wg.Add can race with wg.Wait at counter zero and no run goroutine can
	// start after Close returned.
	lifeMu sync.Mutex
	closed bool

	mu   sync.Mutex
	live map[RunID]*liveRun
	// continueMu guards continueLocks: one per-predecessor lock serializes
	// explicit ContinueTurn validation/Start in this process.
	continueMu    sync.Mutex
	continueLocks map[string]*sync.Mutex

	// clockMu serializes start-time assignment so consecutive turns get strictly
	// increasing CreatedAt values. History orders by (created_at, turn_id); with
	// equal timestamps that order could differ from start order, so the start
	// clock is monotonic at the database's microsecond precision.
	clockMu       sync.Mutex
	lastTurnStart time.Time

	// maxToolRounds bounds one run's ReAct tool rounds that actually executed a
	// call. maxRefusedToolRounds bounds the all-refused rounds: a refusal does
	// not consume the retry budget, but it cannot loop without bound either.
	maxToolRounds        int
	maxRefusedToolRounds int
	// permit is the host range permit, cloned at construction so a caller
	// cannot mutate it after the service starts.
	permit *ToolPermit
	// compaction is the opted-in auto-compaction configuration; nil means off.
	compaction *CompactionConfig
	// thinking is the normalized immutable thinking snapshot of every run.
	thinking ThinkingSnapshot
	// binding is the immutable model binding persisted with every controlled
	// model round and checked by history readers before reuse.
	binding ModelBinding

	// compactionMu serializes the check-then-compact-then-append step inside
	// this process so two concurrent live runs of one session cannot both pass
	// the persistent fact check. It is not the authority: the Store's persisted
	// context.compacted/context.compaction_failed events are.
	compactionMu sync.Mutex
}

// NewService validates cfg and returns a run service. It starts no goroutines.
func NewService(cfg Config) (*Service, error) {
	return newService(cfg, false)
}

// newService is the shared constructor. allowLegacyTools is only ever true for
// the same-package legacy test helper; the exported NewService never admits a
// tool executor without a capability gate.
func newService(cfg Config, allowLegacyTools bool) (*Service, error) {
	journalBackend, err := validateServiceBase(&cfg, allowLegacyTools)
	if err != nil {
		return nil, err
	}
	limits, err := resolveServiceLimits(cfg)
	if err != nil {
		return nil, err
	}
	permit, err := validatedToolPermit(cfg.ToolPermit)
	if err != nil {
		return nil, err
	}
	compaction, err := validateCompactionConfig(cfg.Compaction)
	if err != nil {
		return nil, err
	}
	thinking, err := cfg.Thinking.Normalized()
	if err != nil {
		return nil, err
	}
	if err := prepareSkillSeam(&cfg); err != nil {
		return nil, err
	}
	if thinking.Enabled() && cfg.Journal == nil {
		return nil, fmt.Errorf("%w: enabled thinking requires the journal-backed controlled model history", ErrInvalid)
	}
	binding := modelBindingOf(cfg, thinking)
	if cfg.Journal != nil {
		// Controlled journal history is replayed by binding; every
		// journal-backed run must have the transport identity of its model
		// (requested model + protocol), never an empty binding.
		if err := binding.Validate(); err != nil {
			return nil, fmt.Errorf("%w: journal-backed run requires a model identity source with requested model and protocol", err)
		}
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Service{
		cfg:                  cfg,
		now:                  func() time.Time { return now().UTC() },
		replayLimit:          limits.replayLimit,
		finishTimeout:        limits.finishTimeout,
		maxToolRounds:        limits.maxToolRounds,
		maxRefusedToolRounds: limits.maxRefusedToolRounds,
		permit:               permit,
		compaction:           compaction,
		thinking:             thinking,
		binding:              binding,
		journal:              journalBackend,
		ctx:                  ctx,
		cancel:               cancel,
		live:                 make(map[RunID]*liveRun),
	}, nil
}

// validateServiceBase checks the persistence, model and capability-gate
// preconditions of a new service and returns its journal backend view. It
// copies the trusted caller roles so the stored config owns its slice.
func validateServiceBase(cfg *Config, allowLegacyTools bool) (journalRunBackend, error) {
	if (cfg.Store == nil) == (cfg.Journal == nil) {
		return nil, fmt.Errorf("%w: exactly one of store or journal is required", ErrInvalid)
	}
	if cfg.Model == nil {
		return nil, fmt.Errorf("%w: model is required", ErrInvalid)
	}
	if cfg.ToolExecutor != nil && !allowLegacyTools {
		if err := validateCapabilityGate(cfg.Capability, cfg.CapabilityCaller); err != nil {
			return nil, err
		}
		cfg.CapabilityCaller.Roles = append([]string(nil), cfg.CapabilityCaller.Roles...)
	}
	return journalRunBackendOf(*cfg)
}

// serviceLimits is the resolved positive-bound set of a Service.
type serviceLimits struct {
	replayLimit          int
	finishTimeout        time.Duration
	maxToolRounds        int
	maxRefusedToolRounds int
}

// resolveServiceLimits applies the zero-value defaults and rejects negative
// bounds, keeping the configured replay/tool/finish limits.
func resolveServiceLimits(cfg Config) (serviceLimits, error) {
	var limits serviceLimits
	var err error
	if limits.replayLimit, err = positiveLimitOrDefault(cfg.ReplayLimit, DefaultReplayLimit, "replay limit"); err != nil {
		return serviceLimits{}, err
	}
	limits.finishTimeout = cfg.FinishTimeout
	if limits.finishTimeout < 0 {
		return serviceLimits{}, fmt.Errorf("%w: finish timeout must not be negative", ErrInvalid)
	}
	if limits.finishTimeout == 0 {
		limits.finishTimeout = DefaultFinishTimeout
	}
	if limits.maxToolRounds, err = positiveLimitOrDefault(cfg.MaxToolRounds, DefaultMaxToolRounds, "max tool rounds"); err != nil {
		return serviceLimits{}, err
	}
	if limits.maxRefusedToolRounds, err = positiveLimitOrDefault(cfg.MaxRefusedToolRounds, DefaultMaxRefusedToolRounds, "max refused tool rounds"); err != nil {
		return serviceLimits{}, err
	}
	return limits, nil
}

// validatedToolPermit clones the optional host tool permit and rejects one
// that lacks a scope or a positive version.
func validatedToolPermit(raw *ToolPermit) (*ToolPermit, error) {
	permit := raw.clone()
	if permit != nil {
		if permit.Scope == "" || permit.Version < 1 {
			return nil, fmt.Errorf("%w: tool permit needs a scope and a positive version", ErrInvalid)
		}
	}
	return permit, nil
}

// journalRunBackendOf returns the journal adapter view of a journal-backed
// config and validates the reader/fence/signals invariants in one place.
func journalRunBackendOf(cfg Config) (journalRunBackend, error) {
	if cfg.Journal == nil {
		return nil, nil
	}
	if cfg.Signals != nil {
		return nil, fmt.Errorf("%w: a journal-backed service must not inject a legacy signal sink", ErrInvalid)
	}
	backend, ok := cfg.Journal.(journalRunBackend)
	if !ok {
		return nil, fmt.Errorf("%w: the journal adapter does not support runflow operations", ErrInvalid)
	}
	if cfg.Reader == nil {
		return nil, fmt.Errorf("%w: a journal-backed service requires a turn reader", ErrInvalid)
	}
	if cfg.Fence.Scope == "" || cfg.Fence.Holder == "" || cfg.Fence.Epoch <= 0 {
		return nil, fmt.Errorf("%w: a journal-backed service requires a valid owner fence", ErrInvalid)
	}
	return backend, nil
}

// positiveLimitOrDefault applies the zero-value default of a positive bound.
func positiveLimitOrDefault(value, fallback int, name string) (int, error) {
	if value == 0 {
		value = fallback
	}
	if value < 1 {
		return 0, fmt.Errorf("%w: %s must be positive", ErrInvalid, name)
	}
	return value, nil
}

// modelBindingOf builds the immutable run binding from the host model identity,
// the validated thinking snapshot and the projected tool declarations.
func modelBindingOf(cfg Config, thinking ThinkingSnapshot) ModelBinding {
	identity := ModelIdentity{}
	if source, ok := cfg.Model.(ModelIdentitySource); ok {
		identity = source.ModelIdentity()
	}
	return ModelBinding{
		RequestedModel:        identity.RequestedModel,
		Protocol:              identity.Protocol,
		ThinkingMode:          thinking.Mode,
		ReasoningEffort:       thinking.Effort,
		ToolDefinitionsDigest: ToolDefinitionsDigest(cfg.ToolDefinitions),
		PromptVersion:         ModelPromptVersionV1,
	}
}

// validateCapabilityGate rejects a tool-enabled configuration with a missing
// or unusable capability gate. The error wraps ErrCapabilityRequired so callers
// classify the refusal with errors.Is rather than by text.
func validateCapabilityGate(authorizer contracts.CapabilityAuthorizer, caller contracts.TrustedCaller) error {
	if authorizer == nil {
		return fmt.Errorf("%w: capability authorizer is nil", ErrCapabilityRequired)
	}
	if strings.TrimSpace(caller.Subject) == "" {
		return fmt.Errorf("%w: capability caller subject is empty", ErrCapabilityRequired)
	}
	if len(caller.Roles) == 0 {
		return fmt.Errorf("%w: capability caller roles are empty", ErrCapabilityRequired)
	}
	for _, role := range caller.Roles {
		if strings.TrimSpace(role) == "" {
			return fmt.Errorf("%w: capability caller contains an empty role", ErrCapabilityRequired)
		}
	}
	return nil
}

// capabilityGate returns the configured gate, or nil for the same-package
// legacy test constructor (which never sets Capability).
func (s *Service) capabilityGate() *CapabilityGate {
	if s.cfg.Capability == nil {
		return nil
	}
	return &CapabilityGate{Authorizer: s.cfg.Capability, Caller: s.cfg.CapabilityCaller, MCPDenied: s.cfg.MCPDenialAudit}
}

// Close marks the service closed, stops in-flight runs and waits for their
// goroutines. Once Close begins, StartTurn, ContinueTurn and
// ActivateContinuedRun are refused with ErrClosed before any durable write or
// goroutine registration; an operation that registered its run slot before
// Close began is waited for, so no goroutine outlives Close. A run interrupted
// this way is left non-terminal (a terminal commit cancelled by Close is
// logged as class=storage); a later fenced Recover marks it unknown.
func (s *Service) Close() {
	s.lifeMu.Lock()
	s.closed = true
	s.lifeMu.Unlock()
	s.cancel()
	s.wg.Wait()
	s.mu.Lock()
	for _, live := range s.live {
		live.closeAll()
	}
	s.live = make(map[RunID]*liveRun)
	s.mu.Unlock()
}

// beginRun reserves one goroutine slot before a launch does any work. It
// returns ErrClosed once Close has begun, so a launch either registers before
// Close starts waiting or never starts. Every successful beginRun is paired
// with exactly one wg.Done: by the launch's error/return path or by the run
// goroutine when the launch hands the slot off.
func (s *Service) beginRun() error {
	s.lifeMu.Lock()
	defer s.lifeMu.Unlock()
	if s.closed {
		return ErrClosed
	}
	s.wg.Add(1)
	return nil
}

// isClosed reports whether Close has begun.
func (s *Service) isClosed() bool {
	s.lifeMu.Lock()
	defer s.lifeMu.Unlock()
	return s.closed
}

// StartTurn starts one explicit turn that references an already-admitted input.
// It is idempotent: a replay returns the original turn, creates no second turn
// and does not call the model again. Once Close has begun it returns ErrClosed
// without writing anything.
//
// The caller (the HTTP host) is responsible for obtaining the admitted input
// value from the admission read-back; this service only checks that the carried
// value structurally belongs to the requested scope and session. It never
// re-admits or re-encodes the content.
func (s *Service) StartTurn(ctx context.Context, scope sessioninput.Scope, session sessioninput.SessionRef, requestOperationID string, input AdmittedInput) (StartResult, error) {
	if err := validateStartInput(scope, session, requestOperationID, input); err != nil {
		return StartResult{}, err
	}
	if s.isClosed() {
		return StartResult{}, ErrClosed
	}
	if s.journalBacked() {
		if err := s.checkJournalScope(scope); err != nil {
			return StartResult{}, err
		}
	}
	turn, started, err := s.newStartedTurn(scope, session, requestOperationID, input)
	if err != nil {
		return StartResult{}, err
	}
	if s.journalBacked() {
		return s.launchJournalTurn(ctx, turn, started, input)
	}
	return s.launchTurn(ctx, turn, started, input)
}

// validateStartInput checks the required identities of a start request and that
// the carried admitted value structurally belongs to the requested scope and
// session. It never re-admits or re-encodes the content.
func validateStartInput(scope sessioninput.Scope, session sessioninput.SessionRef, requestOperationID string, input AdmittedInput) error {
	if scope == "" || session == "" || requestOperationID == "" || input.OperationID == "" {
		return fmt.Errorf("%w: scope, session and both operation ids are required", ErrInvalid)
	}
	if _, err := storeid.ParseSessionID(session); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	if input.Session != "" && input.Session != session {
		return fmt.Errorf("%w: the admitted input belongs to a different session", ErrInvalid)
	}
	if input.Scope != "" && input.Scope != scope {
		return fmt.Errorf("%w: the admitted input belongs to a different scope", ErrInvalid)
	}
	if !input.Content.Valid() {
		return fmt.Errorf("%w: the admitted input value is not structurally valid", ErrInvalid)
	}
	return nil
}

// newStartedTurn allocates the three identities and the first event of a turn
// that is about to be persisted. The start clock is assigned here, under the
// service's monotonic clock lock.
func (s *Service) newStartedTurn(scope sessioninput.Scope, session sessioninput.SessionRef, requestOperationID string, input AdmittedInput) (Turn, EventDraft, error) {
	turnID, runID, messageID, err := newTurnIDs()
	if err != nil {
		return Turn{}, EventDraft{}, err
	}
	now := s.nextTurnStart()
	turn := Turn{
		TurnID:             turnID,
		RunID:              runID,
		SessionID:          session,
		Scope:              scope,
		InputOperationID:   input.OperationID,
		RequestOperationID: requestOperationID,
		State:              StateTurnStarted,
		MessageID:          messageID,
		CreatedAt:          now,
		StartedAt:          now,
	}
	started := EventDraft{
		Type: EventTurnStarted,
		At:   now,
		Payload: map[string]string{
			"turn_id":            string(turnID),
			"run_id":             string(runID),
			"session_id":         string(session),
			"input_operation_id": input.OperationID,
		},
	}
	return turn, started, nil
}

// launchTurn persists a prepared turn, opens its audit chain and starts the run
// goroutine. A request the store replays returns the original turn and starts
// nothing.
func (s *Service) launchTurn(ctx context.Context, turn Turn, started EventDraft, input AdmittedInput) (StartResult, error) {
	if err := s.beginRun(); err != nil {
		return StartResult{}, err
	}
	handedOff := false
	defer func() {
		if !handedOff {
			s.wg.Done()
		}
	}()
	// Register the live run before persisting so a Stop accepted immediately
	// after creation always finds the signal channel.
	live := newLiveRun(s.replayLimit)
	// The run-lifetime context is the parent of every tool execution the run
	// admits. Stop cancels it, so a cancellation-aware executor can abort an
	// in-flight call; finishLive cancels it too so a finished run leaves no
	// derived context behind.
	live.ctx, live.cancelRun = context.WithCancel(s.ctx)
	live.scope = turn.Scope
	live.session = turn.SessionID
	live.inputOperationID = turn.InputOperationID
	s.mu.Lock()
	s.live[turn.RunID] = live
	s.mu.Unlock()

	// Seeding the live window is part of the same "persist then publish" step as
	// every other event, so take the per-run publish lock before the first commit.
	live.publishMu.Lock()
	created, firstEvent, replayed, err := s.cfg.Store.CreateTurn(ctx, turn, started)
	if err != nil {
		live.publishMu.Unlock()
		live.cancelRun()
		s.removeLive(turn.RunID)
		return StartResult{}, err
	}
	if replayed {
		live.publishMu.Unlock()
		live.cancelRun()
		s.removeLive(turn.RunID)
		return StartResult{Turn: created, Replayed: true}, nil
	}
	live.prime(firstEvent)
	live.publishMu.Unlock()

	// The trace id is generated once per started turn and shared by every
	// signal of the turn. The opening two signals are written before the run
	// goroutine exists, so a turn whose trace cannot be opened is recorded as
	// failed instead of silently running without an audit chain.
	chain, err := newSignalChain(s.cfg.Signals, turn.StartedAt)
	if err != nil {
		s.abortUnstartedTurn(created, live, nil)
		return StartResult{}, err
	}
	if err := s.openTurnChain(chain, input.Content); err != nil {
		s.abortUnstartedTurn(created, live, chain)
		return StartResult{}, err
	}

	go func() {
		defer s.wg.Done()
		s.execute(created, live, input, chain, nil)
	}()
	handedOff = true
	return StartResult{Turn: created}, nil
}

// openTurnChain writes the two opening signals of a started turn. A failure is
// wrapped as ErrSignalUnavailable so the caller records the turn as failed
// instead of running it untraced.
func (s *Service) openTurnChain(chain *signalChain, content sessioninput.Content) error {
	if err := chain.clientInputAccepted(s.ctx, s.now(), content); err != nil {
		return fmt.Errorf("%w: %v", ErrSignalUnavailable, err)
	}
	if err := chain.turnStarted(s.ctx, s.now()); err != nil {
		return fmt.Errorf("%w: %v", ErrSignalUnavailable, err)
	}
	return nil
}

// abortUnstartedTurn records a turn whose opening audit signals could not be
// written as failed. The turn goroutine never starts, so an unstarted turn can
// never look like a normally running one; the audit failure is visible as an
// explicit failed terminal event.
func (s *Service) abortUnstartedTurn(turn Turn, live *liveRun, chain *signalChain) {
	log.Printf("runflow: cannot open the turn signal trace; the turn is recorded as failed (class=signal)")
	s.terminate(turn, live, chain, EventTurnFailed, StateFailed, OutcomeFailed, signalReasonAuditWriteFailed, "")
	s.finishLive(turn.RunID)
}

// nextTurnStart returns a strictly increasing start time at microsecond
// precision, so the persisted history order (created_at ASC, turn_id ASC) is
// always the start order even when several turns start back to back.
func (s *Service) nextTurnStart() time.Time {
	s.clockMu.Lock()
	defer s.clockMu.Unlock()
	now := s.now().Truncate(time.Microsecond)
	if !now.After(s.lastTurnStart) {
		now = s.lastTurnStart.Add(time.Microsecond)
	}
	s.lastTurnStart = now
	return now
}

// resumeState is the reconstructed clean-checkpoint prefix a successor run
// continues: the accumulated assistant rounds, the paired settled tool batches
// and the tool-round budget already consumed by the lineage.
type resumeState struct {
	roundBase      int
	toolBatches    []ToolBatchSummary
	executedRounds int
	refusedRounds  int
}

// execute runs one turn to a terminal state. input is the admitted value the
// turn reuses; it is passed to the model adapter verbatim. chain is the turn's
// audit chain (nil when the signal sink is not configured). A nil resume is a
// fresh run (round 0, empty history); a non-nil resume starts the model loop at
// the accumulated round count with the full preceding tool batches attached,
// without replaying any settled tool call.
func (s *Service) execute(turn Turn, live *liveRun, input AdmittedInput, chain *signalChain, resume *resumeState) {
	defer s.finishLive(turn.RunID)

	if s.stopRequested(turn.RunID) {
		s.terminate(turn, live, chain, EventTurnStopped, StateStopped, OutcomeStopped, "stopped", "")
		return
	}

	startedAt := s.now()
	msg, ok := s.startAssistantMessage(turn, live, startedAt)
	if !ok {
		if s.stopRequested(turn.RunID) {
			// A Stop accepted in the window between the entry check and
			// message.started leaves the stream in stopping, where
			// message.started is refused by the registry. Finish legally as
			// stopped from stopping instead of returning with no terminal state.
			s.terminate(turn, live, chain, EventTurnStopped, StateStopped, OutcomeStopped, "stopped", "")
		}
		return
	}
	// Restore the session's already-applied derived segments from durable
	// events before the first model round. This is read-only: original inputs,
	// tool batches and past events are never rewritten. It runs on the service
	// context, not live.ctx: Stop cancels live.ctx to abort tool execution, and
	// an accepted Stop must not turn this store read into a failed turn.
	derivedSegments, err := s.restoreDerivedSegments(s.ctx, turn.Scope, turn.SessionID)
	if err != nil {
		log.Printf("runflow: cannot read the session derived context (class=storage)")
		s.terminate(turn, live, chain, EventTurnFailed, StateFailed, OutcomeFailed, "context_history_unavailable", "")
		return
	}

	var (
		text        strings.Builder
		result      GenerateResult
		genErr      error
		toolBatches []ToolBatchSummary
		// budget tracks the executed-round and refusal-round bounds; a refused
		// round does not consume the retry budget (ADR-059 Q3), while an
		// expired replay, cancellation or unconfirmed execution does.
		budget    = toolRoundBudget{maxExecuted: s.maxToolRounds, maxRefused: s.maxRefusedToolRounds}
		roundBase = 0
		// newToolRounds counts only the tool rounds executed by this successor
		// stream; the completed-message text rule must not treat replayed
		// predecessor batches as deltas of this stream's message.
		newToolRounds = 0
	)
	if resume != nil {
		roundBase = resume.roundBase
		toolBatches = append([]ToolBatchSummary(nil), resume.toolBatches...)
		budget.executed = resume.executedRounds
		budget.refused = resume.refusedRounds
	}
	for round := roundBase; ; round++ {
		attempt := round + 1
		if budget.exhausted() {
			genErr = NewModelFailure(ToolReasonRoundLimit, nil)
			break
		}
		if err := s.recordDispatch(turn, live, chain, attempt); err != nil {
			// A round that cannot be audited is not dispatched: the turn fails
			// with the explicit audit reason instead of running untraced.
			genErr = NewModelFailure(s.admissionFailureReason(reasonModelDispatchUnrecorded), err)
			break
		}
		s.cfg.Counters.addModel()
		dispatchedAt := s.now()
		result, genErr = s.cfg.Model.Generate(s.ctx, GenerateRequest{
			SessionID:        turn.SessionID,
			TurnID:           turn.TurnID,
			RunID:            turn.RunID,
			InputOperationID: turn.InputOperationID,
			Input:            input,
			Stop:             live.stopSignal(),
			Round:            round,
			ToolBatches:      toolBatches,
			ToolDefinitions:  s.cfg.ToolDefinitions,
			DerivedSegments:  derivedSegments,
			SkillBlocks:      s.skillBlocksForRound(s.ctx, turn),
			Thinking:         s.thinking,
		}, func(delta string) error {
			if s.stopRequested(turn.RunID) {
				return ErrStopRequested
			}
			text.WriteString(delta)
			ev := EventDraft{
				Type:    EventMessageDelta,
				At:      s.now(),
				Payload: map[string]string{"message_id": string(msg.MessageID), "text": delta},
			}
			_, err := s.appendAndPublish(turn, live, ev, nil)
			return err
		})
		// The provider reply is audited before its result is acted on, so a
		// broken audit write fails the turn rather than letting it complete
		// untraced.
		repliedAt := s.now()
		if err := s.recordReply(turn, live, chain, attempt, repliedAt.Sub(dispatchedAt), result, genErr); err != nil {
			genErr = NewModelFailure(s.admissionFailureReason(reasonProviderReplyUnrecorded), err)
			break
		}
		// A model that returns no tool calls keeps the M1 text path exactly:
		// one model call, no tool round.
		if genErr != nil || len(result.ToolCalls) == 0 {
			break
		}
		if s.thinking.Enabled() && !usableProviderReasoning(result) {
			// C5/C6: enabled thinking with tool continuation cannot be replayed
			// without this round's non-empty provider-provenance reasoning.
			// Fail before any tool executes or another request is built.
			genErr = NewModelFailure(reasonReasoningHistoryUnavailable, nil)
			break
		}
		batches, stats, err := s.executeToolRound(live.ctx, turn, live, round, result)
		if err != nil {
			// A tool call whose durable record cannot be written must not be
			// reported to the model as executable. Fail closed; the call's
			// external side effect (if the tool has one) cannot be confirmed,
			// so the run must not claim a clean non-execution.
			reason := "tool_record_storage"
			if s.journalBacked() {
				switch {
				case errors.Is(err, errPolicyDecisionUnrecorded):
					reason = reasonPolicyDecisionUnrecorded
				case errors.Is(err, errToolIntentUnrecorded):
					reason = reasonToolIntentUnrecorded
				}
			}
			genErr = NewModelFailure(reason, err)
			break
		}
		toolBatches = append(toolBatches, batches...)
		newToolRounds += len(batches)
		if s.stopRequested(turn.RunID) {
			genErr = ErrStopRequested
			break
		}
		if budget.record(stats) {
			genErr = NewModelFailure(ToolReasonRoundLimit, nil)
			break
		}
	}

	// A single model round keeps the M1 rule: the adapter's final text wins,
	// with the streamed deltas as the fallback. Once a tool round happened, the
	// same assistant message spans several model calls, so its completed text
	// is everything streamed into it; the intermediate round text is not
	// dropped from the message the client already received as deltas.
	finalText := finalAssistantText(result, text.String(), newToolRounds)
	if !s.publishCompletedMessage(turn, live, msg, finalText) {
		return
	}
	// Auto-compaction is opt-in and only runs after a normally completed model
	// sequence. The derived segment is appended before the terminal event, so
	// the original events and the terminal event both stay intact.
	if genErr == nil {
		s.maybeCompact(live.ctx, turn, live, chain, input, toolBatches)
	}

	// Completed wins a Stop race: a stream that actually finished is never
	// rewritten as stopped, and a late Stop is reported as already-finished. An
	// unconfirmed outcome is never washed into success or a confirmed failure.
	switch {
	case genErr == nil:
		s.terminate(turn, live, chain, EventTurnCompleted, StateCompleted, OutcomeCompleted, "completed", finalText)
	case isFatalAdmissionFailure(genErr):
		// D6: an unrecorded admission/policy decision is fatal and must never be
		// washed into stopped by a concurrent Stop or into completed.
		s.terminate(turn, live, chain, EventTurnFailed, StateFailed, OutcomeFailed, ModelErrorReason(genErr), "")
	case errors.Is(genErr, ErrStopRequested):
		s.terminate(turn, live, chain, EventTurnStopped, StateStopped, OutcomeStopped, "stopped", finalText)
	case errors.Is(genErr, ErrModelUnknown):
		s.terminate(turn, live, chain, EventTurnUnknown, StateUnknown, OutcomeUnknown, ModelErrorReason(genErr), "")
	case s.stopRequested(turn.RunID):
		s.terminate(turn, live, chain, EventTurnStopped, StateStopped, OutcomeStopped, "stopped", finalText)
	default:
		s.terminate(turn, live, chain, EventTurnFailed, StateFailed, OutcomeFailed, ModelErrorReason(genErr), "")
	}
}

// isFatalAdmissionFailure reports whether genErr is one of the fail-closed
// admission failures of the journal-backed path (model dispatch / provider
// reply / tool intent / recorded policy decision not committed). Those must
// terminate failed even when a Stop was accepted concurrently (D6), never be
// overwritten as stopped or completed.
func isFatalAdmissionFailure(err error) bool {
	switch ModelErrorReason(err) {
	case reasonModelDispatchUnrecorded, reasonProviderReplyUnrecorded,
		reasonToolIntentUnrecorded, reasonPolicyDecisionUnrecorded:
		return true
	default:
		return false
	}
}

// startAssistantMessage publishes the message.started event of one run and
// reports false when its durable write failed (already logged). The message is
// the run's single assistant message; its start state is streaming.
func (s *Service) startAssistantMessage(turn Turn, live *liveRun, startedAt time.Time) (Message, bool) {
	msg := Message{
		MessageID: turn.MessageID,
		RunID:     turn.RunID,
		Role:      MessageRoleAssistant,
		State:     MessageStateStreaming,
		CreatedAt: startedAt,
	}
	event := EventDraft{
		Type:    EventMessageStarted,
		At:      startedAt,
		Payload: map[string]string{"message_id": string(msg.MessageID)},
	}
	if _, err := s.appendAndPublish(turn, live, event, &Transition{State: StateStreaming, Message: &msg}); err != nil {
		log.Printf("runflow: cannot publish message.started (class=storage)")
		return Message{}, false
	}
	return msg, true
}

// finalAssistantText is the completed text of one run: the final model call's
// text, or the streamed deltas when the call produced none or a tool round
// happened (the deltas the client already received are never dropped).
func finalAssistantText(result GenerateResult, streamed string, toolRounds int) string {
	finalText := result.Text
	if streamed != "" && (finalText == "" || toolRounds > 0) {
		finalText = streamed
	}
	return finalText
}

// publishCompletedMessage appends the message.completed event for finalText and
// reports false when the durable write failed (already logged). An empty text
// completes no message.
func (s *Service) publishCompletedMessage(turn Turn, live *liveRun, msg Message, finalText string) bool {
	if finalText == "" {
		return true
	}
	completed := Message{
		MessageID:   msg.MessageID,
		RunID:       turn.RunID,
		Role:        MessageRoleAssistant,
		State:       MessageStateCompleted,
		Text:        finalText,
		Digest:      DigestText(finalText),
		Length:      len(finalText),
		CreatedAt:   msg.CreatedAt,
		CompletedAt: s.now(),
	}
	event := EventDraft{
		Type: EventMessageCompleted,
		At:   completed.CompletedAt,
		Payload: map[string]any{
			"message_id": string(completed.MessageID),
			"digest":     completed.Digest,
			"length":     completed.Length,
		},
	}
	if _, err := s.appendAndPublish(turn, live, event, &Transition{Message: &completed}); err != nil {
		log.Printf("runflow: cannot publish message.completed (class=storage)")
		return false
	}
	return true
}

// terminate appends the single terminal event and applies the terminal state in
// one commit, so a consumer that reads the turn and the event never sees them
// disagree.
//
// The terminal audit signal is written first. A turn that completed but whose
// completion signal could not be appended is recorded as failed with the
// explicit audit reason instead of reporting an untraced success. A failed,
// interrupted or unknown terminal signal write cannot rewrite the already
// honest outcome, so it is reported as an explicit audit gap.
//
// A commit error from the writer is indeterminate (the row may have become
// durable even though the append reported failure); in that case the trace may
// carry a turn_completed signal and a turn_failed signal for the same turn. The
// turn fact stays the authority for the run state and the gap is logged.
func (s *Service) terminate(turn Turn, live *liveRun, chain *signalChain, eventType EventType, state State, outcome TurnOutcome, reason, summary string) {
	if s.journalBacked() {
		s.journalTerminate(turn, live, state, outcome, reason, summary)
		return
	}
	now := s.now()
	if err := chain.terminal(s.ctx, now, eventType, reason, summary); err != nil {
		if eventType == EventTurnCompleted {
			log.Printf("runflow: cannot append the turn_completed signal; the turn is recorded as failed (class=signal)")
			eventType, state, outcome = EventTurnFailed, StateFailed, OutcomeFailed
			reason, summary = signalReasonAuditWriteFailed, ""
			if retryErr := chain.terminal(s.ctx, s.now(), eventType, reason, ""); retryErr != nil {
				log.Printf("runflow: cannot append the turn_failed signal either; the audit chain has an explicit gap (class=signal)")
			}
		} else {
			log.Printf("runflow: cannot append the %s signal; the audit chain has an explicit gap (class=signal)", eventType)
		}
	}
	payload := map[string]string{"outcome": string(outcome)}
	if reason != "" {
		payload["reason"] = reason
	}
	draft := EventDraft{Type: eventType, At: now, Payload: payload}
	transition := &Transition{State: state, EndedAt: now, Summary: summary}
	if _, err := s.appendAndPublish(turn, live, draft, transition); err != nil {
		log.Printf("runflow: cannot publish terminal event (class=storage)")
		return
	}
}

// appendAndPublish persists an event and its transition, then fans the event out
// to live subscribers. The per-run publish lock spans both steps: the store
// commits events in seq order, and holding the lock across commit+publish makes
// the live delivery order equal the committed seq order. Stop takes the same lock
// around its own commit+publish, so a delta and a turn.stopping can never be
// published in the opposite order from the one they were committed in.
func (s *Service) appendAndPublish(turn Turn, live *liveRun, draft EventDraft, transition *Transition) (Event, error) {
	live.publishMu.Lock()
	defer live.publishMu.Unlock()
	if s.journalBacked() {
		return s.journalAppendAndPublish(turn, live, draft, transition)
	}
	ev, err := s.cfg.Store.AppendEvent(s.ctx, turn.Scope, turn.RunID, draft, transition)
	if err != nil {
		return Event{}, err
	}
	live.publish(ev)
	return ev, nil
}

// GetRun reads one run's durable facts. It never starts or resumes execution.
func (s *Service) GetRun(ctx context.Context, scope sessioninput.Scope, runID RunID) (TurnView, error) {
	if scope == "" || runID == "" {
		return TurnView{}, fmt.Errorf("%w: scope and run id are required", ErrInvalid)
	}
	view, found, err := s.reader().GetTurn(ctx, scope, runID)
	if err != nil {
		return TurnView{}, err
	}
	if !found {
		return TurnView{}, fmt.Errorf("%w: run %s", ErrNotFound, runID)
	}
	return view, nil
}

// ListTurns reads one bounded page of a session's durable turn history. It never
// generates or completes anything.
func (s *Service) ListTurns(ctx context.Context, scope sessioninput.Scope, session sessioninput.SessionRef, after *Cursor, limit int) ([]TurnView, bool, error) {
	if scope == "" || session == "" {
		return nil, false, fmt.Errorf("%w: scope and session are required", ErrInvalid)
	}
	if limit == 0 {
		limit = DefaultPageLimit
	}
	if limit < 1 || limit > MaxPageLimit {
		return nil, false, fmt.Errorf("%w: limit must be in [1,%d]", ErrInvalid, MaxPageLimit)
	}
	return s.reader().ListTurns(ctx, scope, session, after, limit)
}

// Stop requests that a run stop. The operation id is idempotent; a replay
// returns the recorded outcome and appends nothing. The returned outcome never
// claims more than is known.
func (s *Service) Stop(ctx context.Context, scope sessioninput.Scope, runID RunID, operationID string) (StopReceipt, error) {
	if scope == "" || runID == "" || operationID == "" {
		return StopReceipt{}, fmt.Errorf("%w: scope, run id and operation id are required", ErrInvalid)
	}
	if s.journalBacked() {
		return s.journalStop(ctx, scope, runID, operationID)
	}
	// Stop commits its own seq, so it must share the per-run "commit then
	// publish" lock with appendAndPublish. Without it, a concurrently committed
	// delta could be published after the turn.stopping event that followed it.
	live := s.liveRun(runID)
	if live != nil {
		live.publishMu.Lock()
	}
	receipt, event, _, err := s.cfg.Store.RecordStop(ctx, scope, runID, operationID, s.now())
	if err != nil {
		if live != nil {
			live.publishMu.Unlock()
		}
		return StopReceipt{}, err
	}
	if live != nil {
		if event != nil {
			live.publish(*event)
		}
		// Close the Stop signal while still holding the per-run publish lock: a
		// concurrently executing run cannot pass from "entry check saw no Stop"
		// to "record message.started" between the unlock and this signal. That
		// window would otherwise let message.started be refused from stopping
		// while stopRequested still reads false, leaving a run with no terminal
		// state. signalStop takes only s.mu/liveRun internal state (never
		// publishMu), so this ordering cannot deadlock.
		if receipt.Outcome == StopRequested {
			s.signalStop(runID)
		}
		live.publishMu.Unlock()
	} else if receipt.Outcome == StopRequested {
		s.signalStop(runID)
	}
	return receipt, nil
}

// NoteAdmittedInput records that an input operation was admitted for a session.
// Every live run of that session whose turn references a different input is
// fenced: proposals already prechecked against the old input epoch can no longer
// reach the action admission point and are closed as expired. The model must
// re-propose against the new input; an old approval/fingerprint no longer binds.
// It returns how many live runs were fenced. This is the service seam the host
// calls once its input-admission path is wired to a tool-enabled run (#131);
// reads never call it.
func (s *Service) NoteAdmittedInput(scope sessioninput.Scope, session sessioninput.SessionRef, operationID string) int {
	if scope == "" || session == "" || operationID == "" {
		return 0
	}
	s.mu.Lock()
	fenced := make([]*liveRun, 0)
	for _, live := range s.live {
		if live.scope == scope && live.session == session && live.inputOperationID != operationID {
			fenced = append(fenced, live)
		}
	}
	s.mu.Unlock()
	for _, live := range fenced {
		live.inputEpoch.Add(1)
	}
	return len(fenced)
}

// Recover marks non-terminal runs in scope as unknown, appending turn.unknown to
// each. Startup calls it once per trusted scope so a restart never leaves a run
// silently streaming.
func (s *Service) Recover(ctx context.Context, scope sessioninput.Scope) (int, error) {
	if scope == "" {
		return 0, fmt.Errorf("%w: scope is required", ErrInvalid)
	}
	if s.journalBacked() {
		return s.journalRecover(ctx, scope)
	}
	events, err := s.cfg.Store.RecoverOpenRuns(ctx, scope, s.now())
	if err != nil {
		return 0, err
	}
	return len(events), nil
}

// OpenStream returns the replay snapshot and, for a live run, the continuation
// channel. afterSeq is the last seq the caller already has. resume means the
// caller is reconnecting with an explicit resume point; it then triggers the
// bounded-replay rule. A stream over a finished run is a static replay of
// persisted events and ends immediately. No read path calls the model or a
// tool.
func (s *Service) OpenStream(ctx context.Context, scope sessioninput.Scope, runID RunID, afterSeq int64, resume bool) (Stream, error) {
	if scope == "" || runID == "" {
		return Stream{}, fmt.Errorf("%w: scope and run id are required", ErrInvalid)
	}
	if afterSeq < 0 {
		return Stream{}, fmt.Errorf("%w: after seq must not be negative", ErrInvalid)
	}
	view, found, err := s.reader().GetTurn(ctx, scope, runID)
	if err != nil {
		return Stream{}, err
	}
	if !found {
		return Stream{}, fmt.Errorf("%w: run %s", ErrNotFound, runID)
	}

	s.mu.Lock()
	live := s.live[runID]
	s.mu.Unlock()
	// A terminal turn is a static replay even if its live entry has not been
	// removed yet, so a consumer never waits on a stream that already ended.
	if live == nil || view.Turn.Terminal() {
		live = nil
	}
	if live == nil {
		events, err := s.reader().Events(ctx, scope, runID, afterSeq)
		if err != nil {
			return Stream{}, err
		}
		return Stream{Events: events, Cancel: func() {}}, nil
	}
	return s.openLiveStream(ctx, scope, runID, live, afterSeq, resume)
}

// openLiveStream subscribes to a live run, merging the bounded in-memory window
// with persisted events that predate it.
func (s *Service) openLiveStream(ctx context.Context, scope sessioninput.Scope, runID RunID, live *liveRun, afterSeq int64, resume bool) (Stream, error) {
	if resume && live.lag(afterSeq) > int64(s.replayLimit) {
		return Stream{}, ErrResumeUnavailable
	}
	window, oldest, ch := live.subscribe(afterSeq)
	replay := window
	if oldest > 0 && afterSeq+1 < oldest {
		persisted, err := s.reader().Events(ctx, scope, runID, afterSeq)
		if err != nil {
			live.unsubscribe(ch)
			return Stream{}, err
		}
		merged := make([]Event, 0, len(persisted))
		for _, ev := range persisted {
			if ev.Seq < oldest {
				merged = append(merged, ev)
			}
		}
		replay = append(merged, window...)
	}
	return Stream{Events: replay, C: ch, Cancel: func() { live.unsubscribe(ch) }}, nil
}

// liveRun returns the live entry of one run, or nil when the run has no live
// in-memory state (finished, removed, or created by another process).
func (s *Service) liveRun(runID RunID) *liveRun {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.live[runID]
}

func (s *Service) removeLive(runID RunID) {
	s.mu.Lock()
	delete(s.live, runID)
	s.mu.Unlock()
}

// finishLive closes every subscriber and removes the run from the live map.
func (s *Service) finishLive(runID RunID) {
	s.mu.Lock()
	live := s.live[runID]
	delete(s.live, runID)
	s.mu.Unlock()
	if live != nil {
		if live.cancelRun != nil {
			live.cancelRun()
		}
		live.closeAll()
	}
}

func (s *Service) signalStop(runID RunID) {
	s.mu.Lock()
	live := s.live[runID]
	s.mu.Unlock()
	if live != nil {
		live.signalStop()
	}
}

// newTurnIDs generates the three UUID identities of one turn.
func newTurnIDs() (TurnID, RunID, MessageID, error) {
	turnRaw, err := storeid.NewUUIDv4()
	if err != nil {
		return "", "", "", fmt.Errorf("runflow: generate turn id: %w", err)
	}
	runRaw, err := storeid.NewUUIDv4()
	if err != nil {
		return "", "", "", fmt.Errorf("runflow: generate run id: %w", err)
	}
	msgRaw, err := storeid.NewUUIDv4()
	if err != nil {
		return "", "", "", fmt.Errorf("runflow: generate message id: %w", err)
	}
	return TurnID(storeid.FormatUUID(turnRaw)), RunID(storeid.FormatUUID(runRaw)), MessageID(storeid.FormatUUID(msgRaw)), nil
}

// liveRun is the in-memory live state of one run: a bounded replay window, the
// subscriber set and the stop signal.
type liveRun struct {
	// publishMu serializes "commit then publish" for this run. Every producer
	// (the executor's appendAndPublish, Stop's RecordStop and the initial prime)
	// holds it across its store commit and its fan-out, so published seq order is
	// always committed seq order.
	publishMu sync.Mutex

	// mu guards the replay window, the subscriber set and the shutdown flag.
	mu          sync.Mutex
	closed      bool
	events      []Event
	lastSeq     int64
	subs        map[chan Event]struct{}
	stop        chan struct{}
	stopOnce    sync.Once
	replayLimit int

	// scope/session/inputOperationID identify the run for the
	// supplementary-input fence. They are set before the run goroutine starts
	// and never change afterwards.
	scope            sessioninput.Scope
	session          sessioninput.SessionRef
	inputOperationID string

	// ctx is the run-lifetime context of tool execution and cancelRun is its
	// cancellation. Both are set once, before the run goroutine starts. Stop
	// cancels ctx so a cancellation-aware executor can abort an in-flight call;
	// finishLive cancels it as a cleanup.
	ctx       context.Context
	cancelRun context.CancelFunc

	// journalStreamID is the journal stream id of a journal-backed run. It is
	// set once, before the execution goroutine starts.
	journalStreamID string

	// inputEpoch is bumped when a new input is admitted for the same session
	// while this run is live. A proposal prechecked against an older epoch is
	// expired before its action admission point.
	inputEpoch atomic.Int64

	// toolMu guards the per-run settled proposal fingerprints and the proposal
	// version counter.
	toolMu          sync.Mutex
	settled         map[string]struct{}
	proposalVersion int
}

func newLiveRun(replayLimit int) *liveRun {
	return &liveRun{
		subs:        make(map[chan Event]struct{}),
		stop:        make(chan struct{}),
		replayLimit: replayLimit,
		settled:     make(map[string]struct{}),
	}
}

// prime seeds the buffer with the thread's first persisted event.
func (l *liveRun) prime(ev Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.appendLocked(ev)
}

// publish appends one persisted event and fans it out. A slow subscriber that
// cannot keep up is disconnected instead of stalling the run; it can reconnect
// and will be told to snapshot if it lagged beyond the window.
func (l *liveRun) publish(ev Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if ev.Seq <= l.lastSeq {
		// Defensive seq gate: a stale or duplicate event must never move the
		// live window (or a resuming consumer's after_seq) backwards.
		return
	}
	l.appendLocked(ev)
	for ch := range l.subs {
		select {
		case ch <- ev:
		default:
			close(ch)
			delete(l.subs, ch)
		}
	}
	if ev.Type.Terminal() {
		for ch := range l.subs {
			close(ch)
			delete(l.subs, ch)
		}
	}
}

func (l *liveRun) appendLocked(ev Event) {
	l.events = append(l.events, ev)
	l.lastSeq = ev.Seq
	if len(l.events) > l.replayLimit {
		l.events = l.events[len(l.events)-l.replayLimit:]
	}
}

// lag reports how many events a resume point is behind the newest event.
func (l *liveRun) lag(afterSeq int64) int64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lastSeq <= afterSeq {
		return 0
	}
	return l.lastSeq - afterSeq
}

// subscribe atomically snapshots the replay window and registers a subscriber.
// A live run that has already shut down (everything was closed and the run was
// removed) hands back a closed continuation channel instead of registering a
// subscriber that nobody would ever signal; that keeps a subscription taken
// during shutdown from parking its consumer forever (#354).
func (l *liveRun) subscribe(afterSeq int64) ([]Event, int64, chan Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	var window []Event
	for _, ev := range l.events {
		if ev.Seq > afterSeq {
			window = append(window, ev)
		}
	}
	oldest := int64(0)
	if len(l.events) > 0 {
		oldest = l.events[0].Seq
	}
	ch := make(chan Event, 256)
	if l.closed || l.terminalLocked() {
		// The stream is already over: hand back the window and a closed
		// continuation instead of registering a subscriber that would never be
		// signalled.
		close(ch)
	} else {
		l.subs[ch] = struct{}{}
	}
	return window, oldest, ch
}

// terminalLocked reports whether a terminal event was already published. The
// seq gate in publish keeps the window in strictly increasing seq order, so the
// last element is also the highest seq.
func (l *liveRun) terminalLocked() bool {
	return len(l.events) > 0 && l.events[len(l.events)-1].Type.Terminal()
}

func (l *liveRun) unsubscribe(ch chan Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.subs[ch]; ok {
		delete(l.subs, ch)
		close(ch)
	}
}

// closeAll marks the run shut down and closes every subscriber channel. Once
// closed, a later subscribe returns an already-closed channel, so the shutdown
// and the subscription path can never race into one open channel that nobody
// owns. It is safe to call repeatedly.
func (l *liveRun) closeAll() {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.closed = true
	for ch := range l.subs {
		close(ch)
		delete(l.subs, ch)
	}
}

func (l *liveRun) signalStop() {
	l.stopOnce.Do(func() {
		close(l.stop)
		if l.cancelRun != nil {
			l.cancelRun()
		}
	})
}

// inputEpochValue returns the current supplementary-input epoch of the run.
func (l *liveRun) inputEpochValue() int64 { return l.inputEpoch.Load() }

// nextProposalVersion assigns the next run-scoped occurrence version of a
// proposal. The version is part of the approval binding; the fingerprint covers
// the content.
func (l *liveRun) nextProposalVersion() int {
	l.toolMu.Lock()
	defer l.toolMu.Unlock()
	l.proposalVersion++
	return l.proposalVersion
}

// markProposalSettled claims a proposal fingerprint for execution. It returns
// false when the same proposal content was already settled in this run, so a
// replayed/duplicated proposal is never re-executed.
func (l *liveRun) markProposalSettled(fingerprint string) bool {
	l.toolMu.Lock()
	defer l.toolMu.Unlock()
	if _, settled := l.settled[fingerprint]; settled {
		return false
	}
	l.settled[fingerprint] = struct{}{}
	return true
}

// stopSignal exposes the accepted-Stop signal to the model seam. Reading it
// never changes run state; the run still decides the terminal event.
func (l *liveRun) stopSignal() <-chan struct{} { return l.stop }

func (s *Service) stopRequested(runID RunID) bool {
	s.mu.Lock()
	live := s.live[runID]
	s.mu.Unlock()
	if live == nil {
		return false
	}
	select {
	case <-live.stop:
		return true
	default:
		return false
	}
}
