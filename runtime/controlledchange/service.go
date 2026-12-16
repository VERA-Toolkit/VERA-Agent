// SPDX-License-Identifier: Apache-2.0

package controlledchange

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sync"
	"time"
)

// taskClosedEvent is the durable payload of a task.closed event.
type taskClosedEvent struct {
	TaskID     string `json:"task_id"`
	Generation int64  `json:"generation"`
	ClosedAt   string `json:"closed_at"`
	Reason     string `json:"reason,omitempty"`
}

// gateChangedEvent is the durable payload of a gate.changed event.
type gateChangedEvent struct {
	TaskID      string `json:"task_id"`
	Generation  int64  `json:"generation"`
	RunID       string `json:"run_id"`
	OperationID string `json:"operation_id,omitempty"`
	Gate        Gate   `json:"gate"`
	At          string `json:"at"`
}

type evidenceKey struct {
	taskID     string
	generation int64
}

type taskState struct {
	task            Task
	handle          WorkspaceHandle
	workspaceClosed bool
}

// runCompletion is the per-task claim of one in-flight EndRun. The first caller
// owns the automatic gate pipeline; concurrent callers of the same run wait for
// its result instead of running precheck/verification a second time.
type runCompletion struct {
	done chan struct{}
	gate Gate
	err  error
}

// runKey identifies one run attempt inside one task generation. EndRun claims
// and cached gate results are scoped by it so a reopened generation can never
// observe an older generation's run completion state.
type runKey struct {
	taskID     string
	generation int64
	runID      string
}

// preparedGate caches the evaluated terminal gate together with the run end
// kind that produced it, so a commit retry must be for the same kind.
type preparedGate struct {
	gate Gate
	kind RunEndKind
}

// Service is the ControlledChange deep module. All mutable state is guarded by
// mu; adapter calls always happen outside the lock. The durable Store is the
// append-only journal the state is rebuilt from.
type Service struct {
	cfg Config

	mu             sync.Mutex
	tasks          map[string]*taskState
	opening        map[string]bool
	lastSequence   int64
	lastRecordSHA  string
	evidence       map[evidenceKey][]EvidenceRecord
	latest         map[evidenceKey]map[EvidenceRecordKind]EvidenceRecord
	bindings       []ReviewBinding
	boundDecisions map[string]bool
	bindingsByID   map[string]ReviewBinding
	reviewIntents  map[string]reviewIntent
	ending         map[runKey]*runCompletion
	pendingGates   map[runKey]preparedGate
	rollbacks      map[string]WorkspaceHandle
	// recoveryReasons is process-local only: the bounded reason a recovered
	// task could not be reattached to a live worktree/run handle. It is never a
	// durable fact and never changes the replayed task snapshot.
	recoveryReasons map[string]string
}

// reviewIntent is the durable module-side proof that a review decision record
// was created by this module for one task generation and one evidence snapshot.
// It is appended before the review store write; a later retry may only bind an
// existing review record that matches both this intent and the freshly rebuilt
// module evidence packet.
type reviewIntent struct {
	SchemaVersion  int          `json:"schema_version"`
	TaskID         string       `json:"task_id"`
	Generation     int64        `json:"generation"`
	OperationID    string       `json:"operation_id"`
	DecisionID     string       `json:"decision_id"`
	RecordSHA256   string       `json:"record_sha256"`
	Candidate      CandidateKey `json:"candidate"`
	EvidenceSHA256 string       `json:"evidence_sha256,omitempty"`
	At             string       `json:"at"`
}

// NewService validates the injected adapters and replays the durable store. A
// store that does not replay one valid hash chain fails construction closed.
func NewService(cfg Config) (*Service, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("%w: store is required", ErrInvalid)
	}
	if cfg.Workspace == nil {
		return nil, fmt.Errorf("%w: workspace is required", ErrInvalid)
	}
	if cfg.Verifier == nil {
		return nil, fmt.Errorf("%w: verifier is required", ErrInvalid)
	}
	if err := cfg.VerifyManifest.Validate(); err != nil {
		return nil, fmt.Errorf("controlledchange: verification manifest is invalid: %w", err)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	service := &Service{
		cfg:             cfg,
		tasks:           make(map[string]*taskState),
		opening:         make(map[string]bool),
		evidence:        make(map[evidenceKey][]EvidenceRecord),
		latest:          make(map[evidenceKey]map[EvidenceRecordKind]EvidenceRecord),
		boundDecisions:  make(map[string]bool),
		bindingsByID:    make(map[string]ReviewBinding),
		reviewIntents:   make(map[string]reviewIntent),
		ending:          make(map[runKey]*runCompletion),
		pendingGates:    make(map[runKey]preparedGate),
		rollbacks:       make(map[string]WorkspaceHandle),
		recoveryReasons: make(map[string]string),
	}
	records, err := cfg.Store.Replay(context.Background())
	if err != nil {
		closeConfigStore(cfg.Store)
		return nil, err
	}
	if err := service.replay(records); err != nil {
		closeConfigStore(cfg.Store)
		return nil, err
	}
	return service, nil
}

type storeCloser interface {
	Close() error
}

// closeConfigStore releases a store that failed service construction so a
// FileStore's exclusive writer lock cannot leak.
func closeConfigStore(store Store) {
	if closer, ok := store.(storeCloser); ok {
		_ = closer.Close()
	}
}

// CloseStore releases resources owned by the injected Store, such as the
// FileStore exclusive writer lock. It is idempotent for the built-in FileStore
// and is separate from Service.Close(ctx, taskID), which closes one task.
func (s *Service) CloseStore() error {
	if closer, ok := s.cfg.Store.(storeCloser); ok {
		return closer.Close()
	}
	return nil
}

// now returns the injected clock in the durable timestamp form.
func (s *Service) now() time.Time { return s.cfg.Now().UTC() }

// stamp formats one timestamp at the microsecond precision of the stored
// documents.
func (s *Service) stamp() string {
	return s.now().Truncate(time.Microsecond).Format(time.RFC3339Nano)
}

// replay rebuilds the in-memory state from a complete journal. Every record is
// re-checked against the chain before its payload is applied.
func (s *Service) replay(records []JournalRecord) error {
	for _, record := range records {
		if record.Sequence != s.lastSequence+1 || record.PrevSHA256 != s.lastRecordSHA ||
			record.RecordSHA256 != record.digest() {
			return fmt.Errorf("%w: journal chain is broken at sequence %d", ErrStoreCorrupt, record.Sequence)
		}
		if err := s.applyEvent(record); err != nil {
			return fmt.Errorf("%w: event %d (%s): %v", ErrStoreCorrupt, record.Sequence, record.Kind, err)
		}
		s.lastSequence = record.Sequence
		s.lastRecordSHA = record.RecordSHA256
	}
	return nil
}

// applyEvent dispatches one journaled event while replaying.
func (s *Service) applyEvent(record JournalRecord) error {
	switch record.Kind {
	case EventTaskOpened:
		return s.replayTaskOpened(record)
	case EventTaskClosed:
		return s.replayTaskClosed(record)
	case EventGateChanged:
		return s.replayGateChanged(record)
	case EventEvidenceAppended:
		return s.replayEvidenceAppended(record)
	case EventReviewPrepared:
		return s.replayReviewPrepared(record)
	case EventReviewBound:
		return s.replayReviewBound(record)
	default:
		return fmt.Errorf("unknown event kind %q", record.Kind)
	}
}

func (s *Service) replayTaskOpened(record JournalRecord) error {
	var task Task
	if err := json.Unmarshal(record.Payload, &task); err != nil {
		return err
	}
	if task.SchemaVersion != SchemaVersion || task.TaskID == "" || task.Generation <= 0 ||
		task.State != TaskStateOpen || task.OpenedAt == "" || task.WriteSetDigest != task.WriteSet.Digest() ||
		!task.Gate.valid() {
		return fmt.Errorf("invalid task.opened record")
	}
	if s.tasks[task.TaskID] != nil {
		return fmt.Errorf("task %q opened while already open", task.TaskID)
	}
	task.Recovered = true
	task.Gate = task.Gate.normalised()
	state := &taskState{task: task}
	if lookup, ok := s.cfg.Workspace.(TaskHandleLookup); ok {
		state.handle = lookup.LookupTaskHandle(task.TaskID)
	}
	s.tasks[task.TaskID] = state
	return nil
}

func (s *Service) replayTaskClosed(record JournalRecord) error {
	var event taskClosedEvent
	if err := json.Unmarshal(record.Payload, &event); err != nil {
		return err
	}
	state := s.tasks[event.TaskID]
	if state == nil || state.task.Generation != event.Generation {
		return fmt.Errorf("task.closed does not match an open task generation")
	}
	delete(s.tasks, event.TaskID)
	delete(s.recoveryReasons, event.TaskID)
	return nil
}

func (s *Service) replayGateChanged(record JournalRecord) error {
	var event gateChangedEvent
	if err := json.Unmarshal(record.Payload, &event); err != nil {
		return err
	}
	state := s.tasks[event.TaskID]
	if state == nil || state.task.Generation != event.Generation {
		return fmt.Errorf("gate.changed does not match an open task generation")
	}
	if err := validateGateTransition(state.task, event); err != nil {
		return err
	}
	state.task.Gate = event.Gate.normalised()
	state.task.LatestRunID = event.RunID
	if event.OperationID != "" {
		state.task.LatestOperationID = event.OperationID
	}
	return nil
}

func (s *Service) replayEvidenceAppended(record JournalRecord) error {
	var evidence EvidenceRecord
	if err := json.Unmarshal(record.Payload, &evidence); err != nil {
		return err
	}
	state := s.tasks[evidence.TaskID]
	if state == nil || state.task.Generation != evidence.Generation {
		return fmt.Errorf("evidence record does not match an open task generation")
	}
	return s.applyEvidenceRecordLocked(evidence)
}

func (s *Service) replayReviewBound(record JournalRecord) error {
	var binding ReviewBinding
	if err := json.Unmarshal(record.Payload, &binding); err != nil {
		return err
	}
	if binding.SchemaVersion != SchemaVersion || binding.DecisionID == "" || binding.Candidate.Zero() ||
		binding.RecordSHA256 == "" || !binding.Bound || binding.TaskID == "" {
		return fmt.Errorf("invalid review.bound record")
	}
	s.bindings = append(s.bindings, binding)
	s.boundDecisions[binding.DecisionID] = true
	s.bindingsByID[binding.DecisionID] = binding
	return nil
}

func (s *Service) replayReviewPrepared(record JournalRecord) error {
	var intent reviewIntent
	if err := json.Unmarshal(record.Payload, &intent); err != nil {
		return err
	}
	if intent.SchemaVersion != SchemaVersion || intent.TaskID == "" || intent.Generation <= 0 ||
		intent.OperationID == "" || intent.DecisionID == "" || intent.RecordSHA256 == "" ||
		intent.Candidate.Zero() || intent.At == "" {
		return fmt.Errorf("invalid review.prepared record")
	}
	s.reviewIntents[intent.DecisionID] = intent
	return nil
}

// appendEventLocked appends one durable event while the caller holds s.mu. The
// in-memory sequence only advances after the store accepted the record.
func (s *Service) appendEventLocked(ctx context.Context, kind EventKind, payload any) (JournalRecord, error) {
	record, err := newJournalRecord(s.lastSequence+1, s.lastRecordSHA, kind, payload)
	if err != nil {
		return JournalRecord{}, err
	}
	if err := s.cfg.Store.Append(ctx, record); err != nil {
		return JournalRecord{}, err
	}
	s.lastSequence = record.Sequence
	s.lastRecordSHA = record.RecordSHA256
	return record, nil
}

// cloneTask returns a deep copy of a Task record.
func cloneTask(task Task) Task {
	task.WriteSet = task.WriteSet.Clone()
	return task
}

// evidenceDigest is the canonical digest of one EvidenceRecord without its own
// digest field.
func (r EvidenceRecord) digest() string {
	doc := r
	doc.RecordSHA256 = ""
	body, err := json.Marshal(doc)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(body)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func cloneEvidenceRecord(record EvidenceRecord) EvidenceRecord {
	record.Document = append(json.RawMessage(nil), record.Document...)
	return record
}

// validateEvidenceRecord checks the stored evidence record's own shape before
// it joins the per-generation chain.
func validateEvidenceRecord(record EvidenceRecord) error {
	if record.SchemaVersion != EvidenceSchemaVersion || record.TaskID == "" || record.Generation <= 0 ||
		record.Sequence <= 0 || !record.Kind.Valid() || record.Digest == "" || record.RecordedAt == "" ||
		len(record.Document) == 0 || !json.Valid(record.Document) {
		return fmt.Errorf("%w: evidence record is incomplete", ErrStoreCorrupt)
	}
	if got := record.digest(); got == "" || record.RecordSHA256 != got {
		return fmt.Errorf("%w: evidence record digest does not match the record", ErrStoreCorrupt)
	}
	return nil
}

// validateNextEvidenceLocked validates the record and its chain position
// before anything is appended to the durable store. The caller holds s.mu.
func (s *Service) validateNextEvidenceLocked(record EvidenceRecord) error {
	if err := validateEvidenceRecord(record); err != nil {
		return err
	}
	key := evidenceKey{taskID: record.TaskID, generation: record.Generation}
	list := s.evidence[key]
	previous := ""
	next := int64(1)
	if n := len(list); n > 0 {
		previous = list[n-1].RecordSHA256
		next = list[n-1].Sequence + 1
	}
	if record.Sequence != next || record.PrevSHA256 != previous {
		return fmt.Errorf("%w: evidence chain is broken", ErrStoreCorrupt)
	}
	return nil
}

// appendEvidenceRecordMemoryLocked appends a record that already passed
// validateNextEvidenceLocked. It performs no validation that could fail after
// the event was durably appended.
func (s *Service) appendEvidenceRecordMemoryLocked(record EvidenceRecord) {
	key := evidenceKey{taskID: record.TaskID, generation: record.Generation}
	list := s.evidence[key]
	copied := cloneEvidenceRecord(record)
	s.evidence[key] = append(list, copied)
	if s.latest[key] == nil {
		s.latest[key] = make(map[EvidenceRecordKind]EvidenceRecord)
	}
	s.latest[key][record.Kind] = copied
}

// applyEvidenceRecordLocked validates the chain position and appends the
// immutable record while replaying. The caller holds s.mu.
func (s *Service) applyEvidenceRecordLocked(record EvidenceRecord) error {
	if err := s.validateNextEvidenceLocked(record); err != nil {
		return err
	}
	s.appendEvidenceRecordMemoryLocked(record)
	return nil
}
