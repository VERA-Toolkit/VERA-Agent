// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/VERA-Toolkit/VERA-Agent/internal/storeid"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

// JournalStore implements the ExecutionJournal seams on PostgreSQL:
// journal.Journal, journal.TxJournal, journal.OutboxAdmin and io.Closer.
//
// AcquireOwner holds a session advisory lock on a dedicated pgx.Conn that is
// never returned to the pool. A watcher goroutine verifies the connection and
// advisory lock periodically; losing either removes the local ownership so the
// old fence fails closed with ErrFenced (wrapping ErrOwnerLost) until a fresh
// AcquireOwner advances the epoch.
type JournalStore struct {
	pool           *Pool
	holder         string
	clock          func() time.Time
	healthInterval time.Duration
	backoffFn      func(attempt int) time.Duration
	projector      journal.Projector
	dispatcher     *journal.Dispatcher
	// legacyMirror enables the EJ-2 compatibility mirror: every run-stream
	// commit also derives the legacy agent.turns/messages/run_events/run_stops
	// read model in the same transaction. It is off by default so the EJ-1
	// journal contract tests (which use synthetic sessions without legacy rows)
	// keep exercising the pure journal path.
	legacyMirror bool

	mu     sync.Mutex
	owners map[string]*ownedScope
	closed bool
}

type ownedScope struct {
	fence  journal.OwnerFence
	conn   *pgx.Conn
	connMu sync.Mutex // pgx.Conn is not safe for concurrent query/close
	lost   bool
	stop   chan struct{}
	done   chan struct{}
	once   sync.Once
}

// JournalOption configures a JournalStore.
type JournalOption func(*JournalStore)

// WithJournalHolder overrides the holder identity reported in OwnerFence.
func WithJournalHolder(holder string) JournalOption {
	return func(s *JournalStore) {
		if holder != "" {
			s.holder = holder
		}
	}
}

// WithJournalClock overrides the journal clock (tests).
func WithJournalClock(now func() time.Time) JournalOption {
	return func(s *JournalStore) {
		if now != nil {
			s.clock = now
		}
	}
}

// WithOwnerHealthInterval overrides how often owned connections are monitored.
func WithOwnerHealthInterval(d time.Duration) JournalOption {
	return func(s *JournalStore) {
		if d > 0 {
			s.healthInterval = d
		}
	}
}

// WithOutboxBackoff overrides the outbox retry delay function.
func WithOutboxBackoff(backoff func(attempt int) time.Duration) JournalOption {
	return func(s *JournalStore) {
		if backoff != nil {
			s.backoffFn = backoff
		}
	}
}

// WithProjector configures the outbox projector used by Drain.
func WithProjector(p journal.Projector) JournalOption {
	return func(s *JournalStore) { s.projector = p }
}

// WithLegacyMirror enables the same-transaction legacy read-model mirror
// (agent.turns/messages/run_events/run_stops) required by the M1/M2 cutover.
// The mirror is a derived read model, never a second writer or commit point.
func WithLegacyMirror() JournalOption {
	return func(s *JournalStore) { s.legacyMirror = true }
}

// NewJournal builds a JournalStore over pool. Construction performs no I/O;
// the pool must be connected before any journal method is used.
func NewJournal(pool *Pool, opts ...JournalOption) *JournalStore {
	holder := "journal-process"
	if raw, err := storeid.NewUUIDv4(); err == nil {
		holder = "journal-" + storeid.FormatUUID(raw)
	}
	s := &JournalStore{
		pool: pool, holder: holder, clock: time.Now,
		healthInterval: time.Second, backoffFn: journal.DefaultBackoff,
		owners: make(map[string]*ownedScope),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	if s.clock == nil {
		s.clock = time.Now
	}
	if s.healthInterval <= 0 {
		s.healthInterval = time.Second
	}
	if s.backoffFn == nil {
		s.backoffFn = journal.DefaultBackoff
	}
	if s.projector != nil {
		s.dispatcher = journal.NewDispatcher(
			s, s.projector,
			journal.WithDispatcherClock(func() time.Time { return s.clock().UTC() }),
			journal.WithBackoff(func(attempt int) time.Duration { return s.backoffFn(attempt) }),
		)
	}
	return s
}

var (
	_ journal.Journal     = (*JournalStore)(nil)
	_ journal.TxJournal   = (*JournalStore)(nil)
	_ journal.OutboxAdmin = (*JournalStore)(nil)
	_ io.Closer           = (*JournalStore)(nil)
)

const (
	journalOwnerLockNS  int32 = 0x56455241 // "VERA"
	journalOutboxLockNS int32 = 0x56454F42 // "VEOB"
)

const (
	upsertOwnerSQL = `INSERT INTO agent.journal_owners (scope, epoch, holder, updated_at)
		VALUES ($1, 1, $2, $3)
		ON CONFLICT (scope) DO UPDATE
		SET epoch = agent.journal_owners.epoch + 1,
			holder = EXCLUDED.holder,
			updated_at = EXCLUDED.updated_at
		RETURNING epoch`
	ownerLockSQL      = `SELECT pg_try_advisory_lock($1, hashtext($2))`
	ownerUnlockSQL    = `SELECT pg_advisory_unlock($1, hashtext($2))`
	ownerLockAliveSQL = `SELECT EXISTS (
		SELECT 1 FROM pg_locks
		WHERE pid = pg_backend_pid() AND locktype = 'advisory' AND granted
			AND objsubid = 2
			AND classid::bigint = $1::bigint
			AND objid::bigint = (hashtext($2)::bigint & 4294967295)
	)`
)

func ownerLockKey(scope string) string  { return "vera.journal.owner:" + scope }
func outboxLockKey(trace string) string { return "vera.journal.outbox:" + trace }

// AcquireOwner takes the scope's non-blocking session advisory lock on a
// dedicated connection and advances the fencing epoch. If another session
// holds the lock, AcquireOwner fails (ErrOwnerBusy) without advancing epoch.
func (s *JournalStore) AcquireOwner(ctx context.Context, scope string) (journal.OwnerFence, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil || s.pool.config == nil {
		return journal.OwnerFence{}, journal.ErrNotConnected
	}
	if scope == "" {
		return journal.OwnerFence{}, fmt.Errorf("%w: scope is required", journal.ErrInvalid)
	}
	if err := ctx.Err(); err != nil {
		return journal.OwnerFence{}, err
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return journal.OwnerFence{}, journal.ErrNotConnected
	}
	existing := s.owners[scope]
	entryLost := existing == nil || existing.lost
	s.mu.Unlock()
	if !entryLost && existing.fence.Holder == s.holder {
		// Synchronously confirm the dedicated connection still holds this
		// scope's advisory lock before returning the existing fence. A stale
		// local entry after lock/connection loss must advance the epoch.
		alive, lost, err := s.checkOwnerAlive(ctx, existing)
		if err != nil {
			return journal.OwnerFence{}, err
		}
		if alive {
			if err := ctx.Err(); err != nil {
				return journal.OwnerFence{}, err
			}
			return existing.fence, nil
		}
		if lost {
			s.markOwnerLost(existing)
		}
	}
	if err := ctx.Err(); err != nil {
		return journal.OwnerFence{}, err
	}

	conn, err := pgx.Connect(ctx, s.pool.config.ConnString())
	if err != nil {
		return journal.OwnerFence{}, fmt.Errorf("%w: connect owner session: %w", journal.ErrStore, err)
	}
	var locked bool
	if err := conn.QueryRow(ctx, ownerLockSQL, journalOwnerLockNS, ownerLockKey(scope)).Scan(&locked); err != nil {
		_ = conn.Close(ctx)
		return journal.OwnerFence{}, fmt.Errorf("%w: acquire owner lock: %w", journal.ErrStore, err)
	}
	if !locked {
		_ = conn.Close(ctx)
		return journal.OwnerFence{}, journal.ErrOwnerBusy
	}
	fence, err := s.advanceOwnerEpoch(ctx, conn, scope)
	if err != nil {
		releaseOwnerLock(conn, scope)
		_ = conn.Close(ctx)
		return journal.OwnerFence{}, err
	}
	entry := &ownedScope{fence: fence, conn: conn, stop: make(chan struct{}), done: make(chan struct{})}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		releaseOwnerLock(conn, scope)
		_ = conn.Close(ctx)
		return journal.OwnerFence{}, journal.ErrNotConnected
	}
	s.owners[scope] = entry
	s.mu.Unlock()
	go s.watchOwner(entry)
	return fence, nil
}

// advanceOwnerEpoch advances journal_owners.epoch inside one transaction on
// the dedicated connection and returns the new fence.
func (s *JournalStore) advanceOwnerEpoch(ctx context.Context, conn *pgx.Conn, scope string) (journal.OwnerFence, error) {
	tx, err := conn.Begin(ctx)
	if err != nil {
		return journal.OwnerFence{}, fmt.Errorf("%w: begin owner epoch: %w", journal.ErrStore, err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var epoch int64
	if err := tx.QueryRow(ctx, upsertOwnerSQL, scope, s.holder, s.clock().UTC()).Scan(&epoch); err != nil {
		return journal.OwnerFence{}, fmt.Errorf("%w: advance owner epoch: %w", journal.ErrStore, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return journal.OwnerFence{}, fmt.Errorf("%w: commit owner epoch: %w", journal.ErrStore, err)
	}
	return journal.OwnerFence{Scope: scope, Epoch: epoch, Holder: s.holder}, nil
}

func releaseOwnerLock(conn *pgx.Conn, scope string) {
	if conn == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, _ = conn.Exec(ctx, ownerUnlockSQL, journalOwnerLockNS, ownerLockKey(scope))
}

func (s *JournalStore) watchOwner(entry *ownedScope) {
	defer close(entry.done)
	ticker := time.NewTicker(s.healthInterval)
	defer ticker.Stop()
	for {
		select {
		case <-entry.stop:
			return
		case <-ticker.C:
			_, lost, _ := s.checkOwnerAlive(context.Background(), entry)
			if lost {
				s.markOwnerLost(entry)
				return
			}
		}
	}
}

// checkOwnerAlive synchronously checks on the dedicated connection that this
// session still holds the scope's session advisory lock. alive=true means the
// lock is confirmed held; lost=true means the connection is confirmed closed
// or the lock query succeeded with ok=false. A query error on a connection
// that is not confirmed closed returns err without declaring the owner lost.
//
// The liveness query uses a short timeout independent of the caller's context
// cancellation: a cancelled or short-deadline caller must never revoke a
// healthy owner. Callers check ctx.Err() themselves before/after this check.
func (s *JournalStore) checkOwnerAlive(ctx context.Context, entry *ownedScope) (alive, lost bool, err error) {
	if entry == nil || entry.conn == nil {
		return false, true, nil
	}
	checkCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	entry.connMu.Lock()
	defer entry.connMu.Unlock()
	if entry.conn.PgConn().IsClosed() {
		return false, true, nil
	}
	var ok bool
	if qerr := entry.conn.QueryRow(checkCtx, ownerLockAliveSQL, journalOwnerLockNS,
		ownerLockKey(entry.fence.Scope)).Scan(&ok); qerr != nil {
		if entry.conn.PgConn().IsClosed() {
			return false, true, nil
		}
		return false, false, fmt.Errorf("%w: verify owner lock: %w", journal.ErrStore, qerr)
	}
	if entry.conn.PgConn().IsClosed() {
		return false, true, nil
	}
	if !ok {
		return false, true, nil
	}
	return true, false, nil
}

func (e *ownedScope) isClosed() bool {
	e.connMu.Lock()
	defer e.connMu.Unlock()
	return e.conn == nil || e.conn.PgConn().IsClosed()
}

func (s *JournalStore) markOwnerLost(entry *ownedScope) {
	s.mu.Lock()
	if s.owners[entry.fence.Scope] == entry {
		entry.lost = true
		delete(s.owners, entry.fence.Scope)
	}
	s.mu.Unlock()
	s.shutdownOwner(entry)
}

func (s *JournalStore) shutdownOwner(entry *ownedScope) {
	entry.once.Do(func() {
		close(entry.stop)
		if entry.conn != nil {
			entry.connMu.Lock()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			_ = entry.conn.Close(ctx)
			cancel()
			entry.connMu.Unlock()
		}
	})
}

// requireOwned enforces the local half of the fail-closed ownership rule: the
// fence must name an ownership this adapter currently holds on a live
// dedicated connection and advisory lock.
func (s *JournalStore) requireOwned(ctx context.Context, fence journal.OwnerFence) (*ownedScope, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s == nil || fence.Scope == "" || fence.Holder == "" || fence.Epoch <= 0 {
		return nil, journal.ErrFenced
	}
	s.mu.Lock()
	entry := s.owners[fence.Scope]
	if entry == nil {
		s.mu.Unlock()
		return nil, journal.ErrOwnerLost
	}
	if entry.fence.Holder != fence.Holder || entry.fence.Epoch != fence.Epoch {
		s.mu.Unlock()
		return nil, journal.ErrFenced
	}
	if entry.lost || entry.isClosed() {
		entry.lost = true
		delete(s.owners, fence.Scope)
		s.mu.Unlock()
		s.shutdownOwner(entry)
		return nil, journal.ErrOwnerLost
	}
	s.mu.Unlock()
	// Local state is only a cache: confirm the dedicated connection still
	// holds the session advisory lock before any write starts. The first call
	// after server-side lock loss must fail closed without waiting for the
	// background watcher's next tick.
	alive, lost, err := s.checkOwnerAlive(ctx, entry)
	if err != nil {
		return nil, err
	}
	if alive {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		return entry, nil
	}
	if lost {
		s.markOwnerLost(entry)
		return nil, journal.ErrOwnerLost
	}
	return nil, fmt.Errorf("%w: owner liveness is unconfirmed", journal.ErrStore)
}

// Close releases every dedicated owner connection (and its session advisory
// lock) and waits for the health watchers to stop. It does not close the
// caller-owned pool.
func (s *JournalStore) Close() error {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	entries := make([]*ownedScope, 0, len(s.owners))
	for scope, entry := range s.owners {
		entry.lost = true
		delete(s.owners, scope)
		entries = append(entries, entry)
	}
	s.mu.Unlock()
	for _, entry := range entries {
		s.shutdownOwner(entry)
		<-entry.done
	}
	return nil
}

// lockOwnerFence locks the journal_owners row FOR SHARE and verifies
// fence.Epoch equals the stored epoch. It is always the first journal row lock
// in a transaction (owners -> streams -> traces).
func lockOwnerFence(ctx context.Context, tx pgx.Tx, fence journal.OwnerFence) error {
	if fence.Scope == "" || fence.Holder == "" || fence.Epoch <= 0 {
		return journal.ErrFenced
	}
	var epoch int64
	err := tx.QueryRow(ctx,
		`SELECT epoch FROM agent.journal_owners WHERE scope = $1 FOR SHARE`, fence.Scope,
	).Scan(&epoch)
	if errors.Is(err, pgx.ErrNoRows) {
		return journal.ErrFenced
	}
	if err != nil {
		return fmt.Errorf("%w: read owner fence: %w", journal.ErrStore, err)
	}
	if epoch != fence.Epoch {
		return journal.ErrFenced
	}
	return nil
}

const streamColumns = `stream_id::text, kind, scope,
	COALESCE(session_id::text, ''), COALESCE(turn_id::text, ''), COALESCE(run_id::text, ''),
	COALESCE(message_id::text, ''), COALESCE(external_key, ''),
	COALESCE(request_operation_id, ''), COALESCE(input_operation_id, ''),
	trace_id::text, state, last_seq, COALESCE(terminal_seq, 0), owner_epoch, summary,
	created_at, started_at, ended_at`

func scanStreamRow(row pgx.Row) (journal.StreamView, bool, error) {
	var (
		view        journal.StreamView
		kind, state string
		endedAt     pgtype.Timestamptz
	)
	err := row.Scan(&view.ID, &kind, &view.Scope, &view.SessionID, &view.TurnID, &view.RunID,
		&view.MessageID, &view.ExternalKey, &view.RequestOperationID, &view.InputOperationID,
		&view.TraceID, &state, &view.LastSeq, &view.TerminalSeq, &view.OwnerEpoch, &view.Summary,
		&view.CreatedAt, &view.StartedAt, &endedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return journal.StreamView{}, false, nil
	}
	if err != nil {
		return journal.StreamView{}, false, fmt.Errorf("%w: scan stream: %w", journal.ErrStore, err)
	}
	view.Kind = journal.StreamKind(kind)
	view.State = journal.State(state)
	if endedAt.Valid {
		view.EndedAt = endedAt.Time
	}
	return view, true, nil
}

// Get reads one committed stream aggregate by id. A kind mismatch is reported
// as ErrNotFound.
func (s *JournalStore) Get(ctx context.Context, stream journal.StreamRef) (journal.StreamView, error) {
	if err := s.requireConnected(); err != nil {
		return journal.StreamView{}, err
	}
	if stream.ID == "" || (stream.Kind != "" && !stream.Kind.Valid()) {
		return journal.StreamView{}, fmt.Errorf("%w: stream id/kind is invalid", journal.ErrInvalid)
	}
	if err := validateUUID(stream.ID); err != nil {
		return journal.StreamView{}, fmt.Errorf("%w: stream id: %w", journal.ErrInvalid, err)
	}
	row := s.pool.pool.QueryRow(ctx,
		`SELECT `+streamColumns+` FROM agent.journal_streams WHERE stream_id = $1::uuid`, stream.ID)
	view, found, err := scanStreamRow(row)
	if err != nil {
		return journal.StreamView{}, err
	}
	if !found || (stream.Kind != "" && view.Kind != stream.Kind) {
		return journal.StreamView{}, journal.ErrNotFound
	}
	return view, nil
}

// List returns one bounded page of streams in scope ordered by
// (created_at ASC, stream_id ASC). A non-empty session filters to that session;
// an empty session includes all streams in scope. after is exclusive.
func (s *JournalStore) List(ctx context.Context, scope, session string, after journal.Cursor, limit int) ([]journal.StreamView, error) {
	if err := s.requireConnected(); err != nil {
		return nil, err
	}
	if scope == "" || limit <= 0 {
		return nil, fmt.Errorf("%w: scope and a positive limit are required", journal.ErrInvalid)
	}
	if limit > 500 {
		limit = 500
	}
	args := []any{scope}
	filter := ` WHERE scope = $1`
	if session != "" {
		if err := validateUUID(session); err != nil {
			return nil, fmt.Errorf("%w: session id: %w", journal.ErrInvalid, err)
		}
		args = append(args, session)
		filter += ` AND session_id = $2::uuid`
	}
	if after.CreatedAt.IsZero() != (after.StreamID == "") {
		return nil, fmt.Errorf("%w: cursor requires both created_at and stream_id", journal.ErrInvalid)
	}
	if after.StreamID != "" {
		if err := validateUUID(after.StreamID); err != nil {
			return nil, fmt.Errorf("%w: cursor stream id: %w", journal.ErrInvalid, err)
		}
		args = append(args, after.CreatedAt, after.StreamID)
		filter += fmt.Sprintf(` AND (created_at, stream_id) > ($%d, $%d::uuid)`, len(args)-1, len(args))
	}
	args = append(args, limit)
	query := `SELECT ` + streamColumns + ` FROM agent.journal_streams` + filter +
		fmt.Sprintf(` ORDER BY created_at ASC, stream_id ASC LIMIT $%d`, len(args))
	rows, err := s.pool.pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("%w: list streams: %w", journal.ErrStore, err)
	}
	defer rows.Close()
	out := make([]journal.StreamView, 0)
	for rows.Next() {
		view, _, err := scanStreamRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, view)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: list streams: %w", journal.ErrStore, err)
	}
	return out, nil
}

// CaseStreamByExternalKey returns the case stream of one (scope, external_key)
// identity. It is an adapter lookup used by the M3 host to resolve the task case
// stream of a generation for policy-decision facts; the journal.Journal seam
// itself stays unchanged.
func (s *JournalStore) CaseStreamByExternalKey(ctx context.Context, scope, externalKey string) (journal.StreamView, error) {
	if err := s.requireConnected(); err != nil {
		return journal.StreamView{}, err
	}
	if scope == "" || externalKey == "" {
		return journal.StreamView{}, fmt.Errorf("%w: scope and external key are required", journal.ErrInvalid)
	}
	row := s.pool.pool.QueryRow(ctx,
		`SELECT `+streamColumns+` FROM agent.journal_streams WHERE kind = 'case' AND scope = $1 AND external_key = $2`,
		scope, externalKey)
	view, found, err := scanStreamRow(row)
	if err != nil {
		return journal.StreamView{}, err
	}
	if !found {
		return journal.StreamView{}, journal.ErrNotFound
	}
	return view, nil
}

// LatestTaskCaseStream returns the newest task case stream of one task
// generation: the initial task:<id>:gen:<gen> stream or the newest new-epoch
// continuation stream task:<id>:gen:<gen>:epoch:<epoch>. The M3 policy face uses
// it to resolve the case stream the current owner epoch may write after a
// restart (D8 fences the old-epoch stream). It is an adapter lookup; the
// journal.Journal seam is unchanged.
func (s *JournalStore) LatestTaskCaseStream(ctx context.Context, scope, taskID string, generation int64) (journal.StreamView, error) {
	if err := s.requireConnected(); err != nil {
		return journal.StreamView{}, err
	}
	if scope == "" || taskID == "" || generation <= 0 {
		return journal.StreamView{}, fmt.Errorf("%w: scope, task id and generation are required", journal.ErrInvalid)
	}
	prefix := journal.TaskCaseExternalKey(taskID, generation)
	row := s.pool.pool.QueryRow(ctx,
		`SELECT `+streamColumns+` FROM agent.journal_streams
		WHERE kind = 'case' AND scope = $1 AND left(external_key, length($2)) = $2
		ORDER BY COALESCE((regexp_match(external_key, ':epoch:([0-9]+)$'))[1]::bigint, 0) DESC,
		  created_at DESC,
		  stream_id DESC LIMIT 1`, scope, prefix)
	view, found, err := scanStreamRow(row)
	if err != nil {
		return journal.StreamView{}, err
	}
	if !found {
		return journal.StreamView{}, journal.ErrNotFound
	}
	return view, nil
}

// requireStream verifies that stream exists with the requested kind.
func (s *JournalStore) requireStream(ctx context.Context, stream journal.StreamRef) error {
	if stream.ID == "" || !stream.Kind.Valid() {
		return fmt.Errorf("%w: stream id/kind is invalid", journal.ErrInvalid)
	}
	if err := validateUUID(stream.ID); err != nil {
		return fmt.Errorf("%w: stream id: %w", journal.ErrInvalid, err)
	}
	var kind string
	err := s.pool.pool.QueryRow(ctx,
		`SELECT kind FROM agent.journal_streams WHERE stream_id = $1::uuid`, stream.ID).Scan(&kind)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && journal.StreamKind(kind) != stream.Kind) {
		return journal.ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("%w: read stream: %w", journal.ErrStore, err)
	}
	return nil
}

// Facts returns the committed facts of stream with seq > after in seq order.
func (s *JournalStore) Facts(ctx context.Context, stream journal.StreamRef, after int64) ([]journal.Fact, error) {
	if err := s.requireConnected(); err != nil {
		return nil, err
	}
	if after < 0 {
		return nil, fmt.Errorf("%w: after must not be negative", journal.ErrInvalid)
	}
	if err := s.requireStream(ctx, stream); err != nil {
		return nil, err
	}
	rows, err := s.pool.pool.Query(ctx,
		`SELECT seq, fact_id, kind, at, payload::text, evidence::text
		 FROM agent.journal_facts WHERE stream_id = $1::uuid AND seq > $2 ORDER BY seq ASC`,
		stream.ID, after)
	if err != nil {
		return nil, fmt.Errorf("%w: read facts: %w", journal.ErrStore, err)
	}
	defer rows.Close()
	out := make([]journal.Fact, 0)
	for rows.Next() {
		var (
			fact              journal.Fact
			kind, payloadText string
			evidenceText      string
		)
		if err := rows.Scan(&fact.Seq, &fact.FactID, &kind, &fact.At, &payloadText, &evidenceText); err != nil {
			return nil, fmt.Errorf("%w: scan fact: %w", journal.ErrStore, err)
		}
		fact.Kind = journal.FactKind(kind)
		fact.Payload = json.RawMessage(payloadText)
		if evidenceText != "" {
			if err := json.Unmarshal([]byte(evidenceText), &fact.Evidence); err != nil {
				return nil, fmt.Errorf("%w: decode evidence: %w", journal.ErrStore, err)
			}
		}
		out = append(out, fact)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: read facts: %w", journal.ErrStore, err)
	}
	return out, nil
}

// Evidence returns every evidence reference of stream in fact seq order.
func (s *JournalStore) Evidence(ctx context.Context, stream journal.StreamRef) ([]journal.EvidenceRef, error) {
	if err := s.requireConnected(); err != nil {
		return nil, err
	}
	if err := s.requireStream(ctx, stream); err != nil {
		return nil, err
	}
	rows, err := s.pool.pool.Query(ctx,
		`SELECT evidence::text FROM agent.journal_facts
		 WHERE stream_id = $1::uuid ORDER BY seq ASC`, stream.ID)
	if err != nil {
		return nil, fmt.Errorf("%w: read evidence: %w", journal.ErrStore, err)
	}
	defer rows.Close()
	out := make([]journal.EvidenceRef, 0)
	for rows.Next() {
		var text string
		if err := rows.Scan(&text); err != nil {
			return nil, fmt.Errorf("%w: scan evidence: %w", journal.ErrStore, err)
		}
		var refs []journal.EvidenceRef
		if err := json.Unmarshal([]byte(text), &refs); err != nil {
			return nil, fmt.Errorf("%w: decode evidence: %w", journal.ErrStore, err)
		}
		out = append(out, refs...)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: read evidence: %w", journal.ErrStore, err)
	}
	return out, nil
}

func (s *JournalStore) requireConnected() error {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return journal.ErrNotConnected
	}
	return nil
}

func validateUUID(id string) error {
	_, err := storeid.ParseUUID(id)
	return err
}

func newJournalUUID() (string, error) {
	raw, err := newUUIDv4()
	if err != nil {
		return "", fmt.Errorf("%w: generate uuid: %w", journal.ErrStore, err)
	}
	return formatUUID(raw), nil
}

func factIDFor(streamID string, seq int64) string {
	return streamID + ":" + strconv.FormatInt(seq, 10)
}
