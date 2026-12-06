// SPDX-License-Identifier: Apache-2.0

package m3verify

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
)

// Unresolved responsibility errors.
var (
	// ErrUnresolvedInvalid reports an incomplete unresolved responsibility
	// request.
	ErrUnresolvedInvalid = errors.New("m3verify: unresolved responsibility request is invalid")
	// ErrUnresolvedNotFound reports an unknown unresolved responsibility id.
	ErrUnresolvedNotFound = errors.New("m3verify: unresolved responsibility was not found")
	// ErrLateResultForeign reports a late result whose candidate or attempt does
	// not match the unresolved responsibility it would attach to.
	ErrLateResultForeign = errors.New("m3verify: late result does not belong to this unresolved responsibility")
	// ErrCleanupUnproven reports a resolution attempt without complete cleanup
	// evidence.
	ErrCleanupUnproven = errors.New("m3verify: cleanup is not proven")
)

// UnresolvedStatus is the lifecycle state of an unresolved responsibility
// object. An open object is never reported as complete or as "did not happen".
type UnresolvedStatus string

const (
	// UnresolvedOpen means the outcome is unconfirmed and cleanup is not proven.
	UnresolvedOpen UnresolvedStatus = "open"
	// UnresolvedCleanupPending means cleanup was attempted but not confirmed.
	UnresolvedCleanupPending UnresolvedStatus = "cleanup_pending"
	// UnresolvedResolved means cleanup evidence was complete and the object was
	// resolved.
	UnresolvedResolved UnresolvedStatus = "resolved"
)

// CleanupState is the cleanup progress of one unresolved responsibility object.
type CleanupState string

const (
	// CleanupNotStarted means no cleanup action was attempted.
	CleanupNotStarted CleanupState = "not_started"
	// CleanupPending means a cleanup action is in progress or unconfirmed.
	CleanupPending CleanupState = "pending"
	// CleanupReleased means the process ownership was released with evidence.
	CleanupReleased CleanupState = "released"
	// CleanupFailed means a cleanup action failed or cannot be confirmed.
	CleanupFailed CleanupState = "failed"
)

// LateResult is a verification fact that arrived after the unresolved
// responsibility was opened. It is attached to the original task, candidate and
// attempt; it never becomes a fact of a newer candidate.
type LateResult struct {
	Candidate    m3workspace.CandidateKey `json:"candidate"`
	AttemptID    string                   `json:"attempt_id"`
	Entry        string                   `json:"entry"`
	Status       string                   `json:"status"`
	ExitCode     *int                     `json:"exit_code,omitempty"`
	StdoutSHA256 string                   `json:"stdout_sha256,omitempty"`
	Note         string                   `json:"note,omitempty"`
	At           string                   `json:"at"`
}

// Unresolved is one open responsibility object (D7): an unknown verification
// outcome or an unfinished cleanup, bound to the original task, candidate and
// attempt, with an owner, a deadline and a cleanup state.
type Unresolved struct {
	ID        string                   `json:"id"`
	TaskID    string                   `json:"task_id"`
	Candidate m3workspace.CandidateKey `json:"candidate"`
	AttemptID string                   `json:"attempt_id"`
	Entry     string                   `json:"entry,omitempty"`
	Reason    string                   `json:"reason"`
	Owner     string                   `json:"owner"`
	Deadline  string                   `json:"deadline"`
	Status    UnresolvedStatus         `json:"status"`
	Cleanup   CleanupState             `json:"cleanup"`
	CreatedAt string                   `json:"created_at"`
	UpdatedAt string                   `json:"updated_at"`
	Evidence  []string                 `json:"evidence,omitempty"`
	Late      []LateResult             `json:"late_results,omitempty"`
}

// OpenRequest is one host request to record an unresolved responsibility.
type OpenRequest struct {
	TaskID    string
	Candidate m3workspace.CandidateKey
	AttemptID string
	Entry     string
	Reason    string
	Owner     string
	Deadline  time.Time
	Evidence  []string
}

// CleanupEvidence is the complete proof required to resolve an unresolved
// responsibility: the termination was recorded, no live process remains and the
// ownership release was confirmed.
type CleanupEvidence struct {
	TerminationRecorded bool
	NoLiveProcesses     bool
	ReleaseConfirmed    bool
	Note                string
}

// Filter selects unresolved responsibility objects.
type Filter struct {
	TaskID    string
	AttemptID string
	Candidate *m3workspace.CandidateKey
	Status    UnresolvedStatus
}

// Registry is the in-memory unresolved responsibility registry. It is a seam: a
// later storage slice can persist the same structured objects without changing
// their shape.
type Registry struct {
	mu    sync.Mutex
	next  int
	items map[string]*Unresolved
	now   func() time.Time
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry {
	return &Registry{items: make(map[string]*Unresolved), now: time.Now}
}

const (
	// maxUnresolvedEvidence bounds the evidence notes on one object.
	maxUnresolvedEvidence = 16
	// maxUnresolvedNoteBytes bounds one note.
	maxUnresolvedNoteBytes = 200
	// maxUnresolvedLate bounds the late results on one object.
	maxUnresolvedLate = 16
)

// Open records one unresolved responsibility object. Owner, deadline and the
// original task/attempt binding are mandatory so the object can be chased.
func (r *Registry) Open(req OpenRequest) (Unresolved, error) {
	if req.TaskID == "" || req.AttemptID == "" || req.Owner == "" || req.Reason == "" || req.Deadline.IsZero() {
		return Unresolved{}, ErrUnresolvedInvalid
	}
	// The TaskID is validated with the workspace host's one lexical rule, so a
	// task that can be opened can always be registered here (mixed-case included).
	if !validToken(req.AttemptID) || !m3workspace.ValidTaskID(req.TaskID) {
		return Unresolved{}, ErrUnresolvedInvalid
	}
	now := r.now().UTC()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.next++
	object := &Unresolved{
		ID:        fmt.Sprintf("unresolved-%04d", r.next),
		TaskID:    req.TaskID,
		Candidate: req.Candidate,
		AttemptID: req.AttemptID,
		Entry:     boundNote(req.Entry),
		Reason:    boundNote(req.Reason),
		Owner:     boundNote(req.Owner),
		Deadline:  req.Deadline.UTC().Format(time.RFC3339Nano),
		Status:    UnresolvedOpen,
		Cleanup:   CleanupPending,
		CreatedAt: now.Format(time.RFC3339Nano),
		UpdatedAt: now.Format(time.RFC3339Nano),
		Evidence:  boundEvidence(req.Evidence),
	}
	r.items[object.ID] = object
	return cloneUnresolved(object), nil
}

// Get returns one unresolved responsibility object by id.
func (r *Registry) Get(id string) (Unresolved, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	object, ok := r.items[id]
	if !ok {
		return Unresolved{}, false
	}
	return cloneUnresolved(object), true
}

// List returns the unresolved responsibility objects matching filter, ordered by
// id. It includes resolved objects; an unresolved query passes Status=open.
func (r *Registry) List(filter Filter) []Unresolved {
	r.mu.Lock()
	defer r.mu.Unlock()
	matches := make([]Unresolved, 0, len(r.items))
	for _, object := range r.items {
		if filter.TaskID != "" && object.TaskID != filter.TaskID {
			continue
		}
		if filter.AttemptID != "" && object.AttemptID != filter.AttemptID {
			continue
		}
		if filter.Candidate != nil && object.Candidate != *filter.Candidate {
			continue
		}
		if filter.Status != "" && object.Status != filter.Status {
			continue
		}
		matches = append(matches, cloneUnresolved(object))
	}
	sort.Slice(matches, func(a, b int) bool { return matches[a].ID < matches[b].ID })
	return matches
}

// AttachLateResult attaches a late verification fact to its original unresolved
// responsibility. The candidate key and attempt id must match the object; a late
// result for a newer candidate is refused instead of polluting this association.
func (r *Registry) AttachLateResult(id string, late LateResult) (Unresolved, error) {
	if !validToken(late.AttemptID) || late.Status == "" {
		return Unresolved{}, ErrUnresolvedInvalid
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	object, ok := r.items[id]
	if !ok {
		return Unresolved{}, ErrUnresolvedNotFound
	}
	if object.Candidate.Zero() && late.Candidate.Zero() {
		return Unresolved{}, ErrUnresolvedInvalid
	}
	if object.Candidate != late.Candidate || object.AttemptID != late.AttemptID {
		return Unresolved{}, ErrLateResultForeign
	}
	if len(object.Late) >= maxUnresolvedLate {
		return Unresolved{}, ErrUnresolvedInvalid
	}
	now := r.now().UTC()
	late.At = now.Format(time.RFC3339Nano)
	late.Entry = boundNote(late.Entry)
	late.Status = boundNote(late.Status)
	late.Note = boundNote(late.Note)
	late.StdoutSHA256 = boundNote(late.StdoutSHA256)
	object.Late = append(object.Late, late)
	object.UpdatedAt = late.At
	return cloneUnresolved(object), nil
}

// Resolve closes an unresolved responsibility only with complete cleanup
// evidence. A partial cleanup leaves the object open; unknown is never turned
// into resolved.
func (r *Registry) Resolve(id string, evidence CleanupEvidence) (Unresolved, error) {
	if !evidence.TerminationRecorded || !evidence.NoLiveProcesses || !evidence.ReleaseConfirmed {
		return Unresolved{}, ErrCleanupUnproven
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	object, ok := r.items[id]
	if !ok {
		return Unresolved{}, ErrUnresolvedNotFound
	}
	now := r.now().UTC()
	object.Status = UnresolvedResolved
	object.Cleanup = CleanupReleased
	object.UpdatedAt = now.Format(time.RFC3339Nano)
	if note := boundNote(evidence.Note); note != "" {
		object.Evidence = append(object.Evidence, "resolved: "+note)
	}
	return cloneUnresolved(object), nil
}

// MarkCleanup records a bounded cleanup progress fact without resolving the
// object.
func (r *Registry) MarkCleanup(id string, state CleanupState, note string) (Unresolved, error) {
	switch state {
	case CleanupNotStarted, CleanupPending, CleanupFailed:
	default:
		return Unresolved{}, ErrUnresolvedInvalid
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	object, ok := r.items[id]
	if !ok {
		return Unresolved{}, ErrUnresolvedNotFound
	}
	object.Cleanup = state
	object.Status = UnresolvedCleanupPending
	object.UpdatedAt = r.now().UTC().Format(time.RFC3339Nano)
	if bounded := boundNote(note); bounded != "" {
		object.Evidence = append(object.Evidence, "cleanup "+string(state)+": "+bounded)
	}
	return cloneUnresolved(object), nil
}

// cloneUnresolved returns a detached copy so a caller cannot mutate the registry.
func cloneUnresolved(object *Unresolved) Unresolved {
	clone := *object
	clone.Evidence = append([]string(nil), object.Evidence...)
	clone.Late = append([]LateResult(nil), object.Late...)
	return clone
}

// boundEvidence bounds a note list.
func boundEvidence(evidence []string) []string {
	if len(evidence) == 0 {
		return nil
	}
	limit := len(evidence)
	if limit > maxUnresolvedEvidence {
		limit = maxUnresolvedEvidence
	}
	bounded := make([]string, 0, limit)
	for _, note := range evidence[:limit] {
		if value := boundNote(note); value != "" {
			bounded = append(bounded, value)
		}
	}
	return bounded
}

// boundNote strips control characters and bounds one note.
func boundNote(note string) string {
	note = strings.Map(func(character rune) rune {
		if character == '\n' || character == '\r' || character == '\t' {
			return ' '
		}
		if character < 0x20 || character == 0x7f {
			return -1
		}
		return character
	}, note)
	note = strings.TrimSpace(note)
	if len(note) > maxUnresolvedNoteBytes {
		note = note[:maxUnresolvedNoteBytes]
	}
	return note
}
