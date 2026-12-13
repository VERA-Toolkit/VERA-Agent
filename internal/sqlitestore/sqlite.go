// SPDX-License-Identifier: Apache-2.0

// Package sqlitestore is the single-user bootstrap backend for session input.
//
// It exists so that one device can run the Agent with no external service: no
// PostgreSQL, no migrations, no extra process. Open creates (bootstraps) the
// schema of a single SQLite file on first use.
//
// This backend is NOT production and it is NOT an acceptance anchor. The
// authoritative persistence contract for the Agent and Router is PostgreSQL
// (the persistence contract requires Agent and Router facts in PostgreSQL); SQLite only carries
// bootstrap-period, single-user facts. Any acceptance claim must be reproduced
// on the PostgreSQL backend. The schema here is intentionally independent of
// the PostgreSQL migration chain.
package sqlitestore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	// The pure-Go SQLite driver: no CGO, matching the client's existing choice.
	_ "modernc.org/sqlite"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/store"
	"github.com/VERA-Toolkit/VERA-Agent/internal/storeid"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// SchemaVersion is the internal bootstrap schema version this backend creates.
// It drives the bootstrap DDL and diagnostics only: it is never a wire value.
// Version 2 adds review_decisions for the M3 human review decision. Version 3
// adds the mutable session title metadata (title_source, title_version,
// title_updated_at) and the 1-80 character title bound.
//
// The P00-01 contract pins the schema_version reported by the SQLite bootstrap
// backend to WireSchemaVersion (1), independent of this internal version. A
// bootstrap migration must bump SchemaVersion without changing the wire value.
const SchemaVersion = 3

// WireSchemaVersion is the schema_version the P00-01 HTTP contract reserves for
// the SQLite bootstrap backend (contract §5.1: agent-sqlite-bootstrap -> 1).
// WireSchemaVersionFor maps any internal bootstrap version to it, so a
// bootstrap migration can never leak into /health, receipts or lookup
// findings.
const WireSchemaVersion = 1

// WireSchemaVersionFor maps an internal bootstrap schema version to the value
// the P00-01 wire reports. The mapping is deliberately constant: internal
// versions only sequence the bootstrap DDL.
func WireSchemaVersionFor(_ int) int { return WireSchemaVersion }

// DefaultFileName is the SQLite file used by the bootstrap path when no path is
// configured. It lives in the process working directory.
const DefaultFileName = "vera-agent.db"

// DefaultBootstrapTimeout bounds how long Open waits for the bootstrap DDL. The
// bound exists so a broken open fails explicitly instead of hanging startup
// forever; it is a load-tolerance budget, not a tight deadline. 30s is the
// development acceptance harness's own startup discovery budget (it waits 30s
// for the host's "listening on" line), so it is the largest window the observer
// can ever see: the host still has to finish the bootstrap and its remaining
// startup inside that budget, which means the usable margin is smaller than 30s,
// and a bootstrap that overruns the observer's budget is a runner-observed setup
// error regardless of this value. The previous hard-coded 10s expired under
// ordinary parallel load (CPU 66-85%, #417/#423), which is why it widened.
const DefaultBootstrapTimeout = 30 * time.Second

// MaxBootstrapTimeout is the largest bootstrap deadline a caller may configure.
// The deadline must never be effectively unlimited: past this bound a stuck open
// looks like a hung process instead of an explicit startup failure.
const MaxBootstrapTimeout = 10 * time.Minute

// ErrBootstrapTimeout marks an open whose bootstrap DDL did not finish within
// its deadline. Open wraps it together with context.DeadlineExceeded, so a
// slow/hung bootstrap stays distinguishable from an unusable path or a real SQL
// error without hiding the driver's own message.
var ErrBootstrapTimeout = errors.New("sqlitestore: bootstrap schema did not finish before its deadline")

// StatusLine is printed by startup so the bootstrap status of this backend is
// never mistaken for the PostgreSQL authority.
const StatusLine = "bootstrap store: sqlite, single user, non-production; PostgreSQL remains the acceptance anchor"

// SourceLabel is the persistence origin reported in receipts and lookup
// evidence produced by this backend. It is deliberately not "agent-postgres".
const SourceLabel = "agent-sqlite-bootstrap"

// ErrNotConnected is returned when the backend has no open database handle.
var ErrNotConnected = errors.New("sqlitestore: not connected")

// Store implements store.Backend on a single SQLite file. It is safe for
// concurrent use: the file is opened with one connection and a busy timeout so
// writers serialize instead of failing with SQLITE_BUSY.
type Store struct {
	db   *sql.DB
	path string

	// MemoryStore carries the process-local turn/run facts of the bootstrap path;
	// embedding it makes the unified store.Backend implement runflow.Store.
	*runflow.MemoryStore

	closeOnce sync.Once
	closeErr  error
}

var _ store.Backend = (*Store)(nil)

// Open opens (and, on first use, bootstraps) the SQLite file at path. An empty
// path is replaced by DefaultFileName. Open performs the bootstrap DDL itself;
// it does not depend on any external migration chain. The bootstrap is bounded
// by DefaultBootstrapTimeout; a host that earns a different bounded window (for
// example a loaded or slow development disk) uses OpenWithBootstrapTimeout, and
// a host that must abort the open when it shuts down uses OpenContext.
func Open(path string) (*Store, error) {
	return OpenWithBootstrapTimeout(path, DefaultBootstrapTimeout)
}

// OpenWithBootstrapTimeout is Open with an explicit bootstrap deadline. timeout
// must be positive and at most MaxBootstrapTimeout: a non-positive value would
// mean "no deadline", and an unbounded wait is exactly what this bound exists to
// prevent, so both ends are configuration errors instead of silently clamped
// behavior. It has no parent context; use OpenContext to tie the bootstrap to
// the caller's lifetime as well.
func OpenWithBootstrapTimeout(path string, timeout time.Duration) (*Store, error) {
	return OpenContext(context.Background(), path, timeout)
}

// OpenContext is OpenWithBootstrapTimeout bound to a parent context. Cancelling
// the parent (for example the dev host's SIGINT context) aborts the bootstrap
// instead of waiting out the deadline, so a bounded startup is also a
// cancellable one. A parent cancellation is reported as the parent's own error
// wrapped in the bootstrap schema stage, and is NOT promoted to
// ErrBootstrapTimeout; only the bootstrap's own expired deadline is classified
// as a bootstrap timeout. A parent deadline that fires is reported like an
// expired bootstrap deadline, because both mean the bootstrap ran out of time.
func OpenContext(ctx context.Context, path string, timeout time.Duration) (*Store, error) {
	if timeout <= 0 || timeout > MaxBootstrapTimeout {
		return nil, fmt.Errorf("sqlitestore: bootstrap timeout %s is outside (0, %s]", timeout, MaxBootstrapTimeout)
	}
	if strings.TrimSpace(path) == "" {
		path = DefaultFileName
	}
	dsn := path
	if !strings.Contains(dsn, "?") {
		dsn += "?_pragma=busy_timeout(5000)&_pragma=foreign_keys(ON)"
	}
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("sqlitestore: open %q: %w", path, err)
	}
	// One connection serializes writers and keeps pragmas attached to the only
	// connection. This is appropriate for the single-user bootstrap path; it is
	// not a production pool.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := bootstrap(ctx, db); err != nil {
		_ = db.Close()
		// Classify from the bounded context, not only from the driver error: a
		// parent cancellation and the bootstrap's own deadline are different
		// outcomes even when the driver reports both through the context.
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			return nil, fmt.Errorf("%w (deadline %s): %w", ErrBootstrapTimeout, timeout, err)
		case errors.Is(ctx.Err(), context.Canceled):
			return nil, fmt.Errorf("sqlitestore: bootstrap schema cancelled by its caller: %w (bootstrap: %w)",
				context.Canceled, err)
		}
		return nil, err
	}
	return &Store{db: db, path: path, MemoryStore: runflow.NewMemoryStore()}, nil
}

// Path returns the SQLite file this backend owns.
func (s *Store) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// bootstrapSchema is the complete bootstrap schema. It is created with
// IF NOT EXISTS on every open and is deliberately independent of the
// PostgreSQL migration chain (no schema_migrations table, no migration files).
//
// Timestamps are stored as UTC microseconds since the Unix epoch. That keeps
// time values comparable in SQL, avoids driver-dependent time text formats, and
// matches the microsecond precision of PostgreSQL timestamptz, which the shared
// contract tests assert.
var bootstrapSchema = []string{
	`CREATE TABLE IF NOT EXISTS sessions (
		session_id TEXT PRIMARY KEY,
		original_operation_id TEXT NOT NULL UNIQUE,
		scope TEXT,
		title TEXT NOT NULL CHECK (length(title) BETWEEN 1 AND 80),
		title_source TEXT NOT NULL DEFAULT 'server'
			CHECK (title_source IN ('server', 'auto', 'llm', 'user')),
		title_version INTEGER NOT NULL DEFAULT 0 CHECK (title_version >= 0),
		title_updated_at INTEGER NOT NULL DEFAULT 0,
		created_at INTEGER NOT NULL
	)`,
	`CREATE INDEX IF NOT EXISTS sessions_scope_created_idx
		ON sessions (scope, created_at DESC, session_id DESC)`,
	`CREATE TABLE IF NOT EXISTS inputs (
		original_operation_id TEXT PRIMARY KEY,
		intent TEXT NOT NULL,
		session_id TEXT NOT NULL REFERENCES sessions(session_id),
		premise_shape INTEGER NOT NULL,
		premise_basis TEXT NOT NULL,
		content_kind INTEGER NOT NULL,
		content_text TEXT,
		content_ref TEXT,
		accepted_at INTEGER NOT NULL,
		expired_at INTEGER,
		CHECK (intent IN ('new_session', 'existing')),
		CHECK (premise_shape = 1 AND premise_basis <> ''),
		CHECK (
			content_kind IN (1, 2)
			AND (
				(content_kind = 1 AND content_text IS NOT NULL AND content_ref IS NULL)
				OR (content_kind = 2 AND content_ref IS NOT NULL AND content_text IS NULL)
			)
		)
	)`,
	`CREATE INDEX IF NOT EXISTS inputs_unexpired_accepted_idx
		ON inputs (accepted_at) WHERE expired_at IS NULL`,
	// review_decisions is the M3 human review fact (schema version 2). It is
	// an independent durable record bound to the candidate key and canonical
	// candidate manifest; it is never updated when a candidate changes.
	`CREATE TABLE IF NOT EXISTS review_decisions (
		decision_id TEXT PRIMARY KEY,
		operation_id TEXT NOT NULL,
		scope TEXT NOT NULL,
		request_sha256 TEXT NOT NULL,
		task_id TEXT NOT NULL,
		baseline_commit TEXT NOT NULL,
		repo_ref TEXT NOT NULL,
		write_set_digest TEXT NOT NULL,
		diff_sha256 TEXT NOT NULL,
		manifest_sha256 TEXT NOT NULL,
		candidate_manifest TEXT NOT NULL,
		evidence TEXT NOT NULL,
		decision TEXT NOT NULL CHECK (decision IN ('accept', 'reject')),
		reason TEXT NOT NULL DEFAULT '',
		actor TEXT NOT NULL CHECK (actor <> ''),
		decided_at INTEGER NOT NULL,
		record_sha256 TEXT NOT NULL,
		UNIQUE (scope, operation_id)
	)`,
	`CREATE INDEX IF NOT EXISTS review_decisions_task_idx
		ON review_decisions (scope, task_id, decided_at DESC, decision_id DESC)`,
	`CREATE INDEX IF NOT EXISTS review_decisions_candidate_idx
		ON review_decisions (scope, task_id, manifest_sha256, decided_at DESC, decision_id DESC)`,
}

func bootstrap(ctx context.Context, db *sql.DB) error {
	for _, stmt := range bootstrapSchema {
		if _, err := db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("sqlitestore: bootstrap schema: %w", err)
		}
	}
	// CREATE TABLE IF NOT EXISTS leaves an older bootstrap file's sessions table
	// untouched, so a version-1/2 file needs the title metadata added in place.
	// The columns are added with defaults, then backfilled from created_at.
	if err := ensureSessionTitleColumns(ctx, db); err != nil {
		return err
	}
	return nil
}

// ensureSessionTitleColumns adds the version-3 title metadata to a sessions
// table created by an older bootstrap. It is idempotent: an already-migrated
// table is left alone.
func ensureSessionTitleColumns(ctx context.Context, db *sql.DB) error {
	rows, err := db.QueryContext(ctx, `PRAGMA table_info(sessions)`)
	if err != nil {
		return fmt.Errorf("sqlitestore: inspect sessions columns: %w", err)
	}
	columns := map[string]bool{}
	for rows.Next() {
		var (
			cid          int
			name         string
			columnType   string
			notNull      int
			defaultValue sql.NullString
			primaryKey   int
		)
		if err := rows.Scan(&cid, &name, &columnType, &notNull, &defaultValue, &primaryKey); err != nil {
			_ = rows.Close()
			return fmt.Errorf("sqlitestore: inspect sessions columns: %w", err)
		}
		columns[name] = true
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return fmt.Errorf("sqlitestore: inspect sessions columns: %w", err)
	}
	if err := rows.Close(); err != nil {
		return fmt.Errorf("sqlitestore: inspect sessions columns: %w", err)
	}

	additions := []struct {
		column string
		ddl    string
	}{
		{"title_source", `ALTER TABLE sessions ADD COLUMN title_source TEXT NOT NULL DEFAULT 'server'`},
		{"title_version", `ALTER TABLE sessions ADD COLUMN title_version INTEGER NOT NULL DEFAULT 0`},
		{"title_updated_at", `ALTER TABLE sessions ADD COLUMN title_updated_at INTEGER NOT NULL DEFAULT 0`},
	}
	for _, addition := range additions {
		if columns[addition.column] {
			continue
		}
		if _, err := db.ExecContext(ctx, addition.ddl); err != nil {
			return fmt.Errorf("sqlitestore: add sessions.%s: %w", addition.column, err)
		}
	}
	if _, err := db.ExecContext(ctx,
		`UPDATE sessions SET title_updated_at = created_at WHERE title_updated_at = 0`); err != nil {
		return fmt.Errorf("sqlitestore: backfill sessions.title_updated_at: %w", err)
	}
	return nil
}

// Check verifies that the database is reachable and that the bootstrap schema
// exists. It creates nothing: Open performs the bootstrap.
func (s *Store) Check(ctx context.Context) error {
	if s == nil || s.db == nil {
		return ErrNotConnected
	}
	if err := s.db.PingContext(ctx); err != nil {
		return fmt.Errorf("sqlitestore: ping: %w", err)
	}
	var count int
	if err := s.db.QueryRowContext(ctx,
		`SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name IN ('sessions', 'inputs', 'review_decisions')`).Scan(&count); err != nil {
		return fmt.Errorf("sqlitestore: check schema: %w", err)
	}
	if count != 3 {
		return fmt.Errorf("sqlitestore: bootstrap schema is incomplete (found %d of 3 tables)", count)
	}
	return nil
}

// SchemaVersion implements store.Backend.
func (s *Store) SchemaVersion() int { return SchemaVersion }

// Close closes the database handle. It is safe to call more than once and
// concurrently: the handle is closed exactly once and every caller observes the
// same result. The database field itself is never reassigned, so a Close racing
// with a request cannot turn a live handle into a nil one.
func (s *Store) Close() error {
	if s == nil {
		return nil
	}
	s.closeOnce.Do(func() {
		if s.db != nil {
			s.closeErr = s.db.Close()
		}
	})
	return s.closeErr
}

// Tx implements sessioninput.Store.Tx. It commits exactly when fn returns nil
// and rolls back otherwise.
func (s *Store) Tx(ctx context.Context, fn func(sessioninput.Tx) error) error {
	if s == nil || s.db == nil {
		return ErrNotConnected
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("sqlitestore: begin: %w", err)
	}
	if err := fn(&storeTx{tx: tx}); err != nil {
		// The caller's error is the deterministic "not admitted" outcome; a
		// rollback failure cannot change it.
		_ = tx.Rollback()
		return err
	}
	if err := tx.Commit(); err != nil {
		// A failed commit may or may not have become durable. Report the
		// uncertain class rather than claiming "not admitted", and keep the
		// driver error in the chain so busy/IO failures stay inspectable.
		return fmt.Errorf("%w: commit: %w", sessioninput.ErrIndeterminate, err)
	}
	return nil
}

// Lookup implements sessioninput.Store.Lookup as a read-only snapshot.
func (s *Store) Lookup(ctx context.Context, id sessioninput.Identity) (bool, sessioninput.Receipt, error) {
	if s == nil || s.db == nil {
		return false, sessioninput.Receipt{}, ErrNotConnected
	}
	row, found, err := findOne(ctx, s.db, store.EncodeIdentity(id))
	if err != nil || !found {
		return false, sessioninput.Receipt{}, err
	}
	receipt, err := row.receipt()
	if err != nil {
		return false, sessioninput.Receipt{}, err
	}
	return true, receipt, nil
}

// CreateEmptySession implements sessioninput.Store.CreateEmptySession.
//
// Retained only for the shared store contract tests and pre-withdrawal
// fixtures: no production entry point calls it and the HTTP host cannot reach
// it. The host creates sessions only through a first input (Tx.CreateSession),
// which writes the session and its input in one transaction.
func (s *Store) CreateEmptySession(ctx context.Context, id sessioninput.Identity) (sessioninput.SessionEntry, bool, error) {
	if s == nil || s.db == nil {
		return sessioninput.SessionEntry{}, false, ErrNotConnected
	}
	raw, err := storeid.NewUUIDv4()
	if err != nil {
		return sessioninput.SessionEntry{}, false, fmt.Errorf("sqlitestore: generate session id: %w", err)
	}
	sessionID := storeid.FormatUUID(raw)
	title := storeid.SessionTitle(raw)
	createdAt := nowMicro()

	res, err := s.db.ExecContext(ctx,
		`INSERT INTO sessions (session_id, original_operation_id, scope, title, title_source, title_version, title_updated_at, created_at)
		 VALUES (?, ?, ?, ?, ?, 0, ?, ?) ON CONFLICT(original_operation_id) DO NOTHING`,
		sessionID, store.EncodeIdentity(id), string(id.Scope), title, string(sessioninput.TitleSourceServer), createdAt, createdAt)
	if err != nil {
		return sessioninput.SessionEntry{}, false, fmt.Errorf("sqlitestore: create session: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 1 {
		return sessioninput.SessionEntry{
			Session:        sessioninput.SessionRef(sessionID),
			Title:          title,
			TitleSource:    sessioninput.TitleSourceServer,
			TitleUpdatedAt: fromMicro(createdAt),
			CreatedAt:      fromMicro(createdAt),
		}, false, nil
	}

	found, entry, err := scanSession(s.db.QueryRowContext(ctx, findSessionByOperationSQL,
		store.EncodeIdentity(id), string(id.Scope)))
	if err != nil {
		return sessioninput.SessionEntry{}, false, err
	}
	if !found {
		return sessioninput.SessionEntry{}, false, fmt.Errorf("sqlitestore: create session for %s: identity exists but its row is not visible", id)
	}
	return entry, true, nil
}

// FindSessionByOperation implements sessioninput.Store.FindSessionByOperation.
func (s *Store) FindSessionByOperation(ctx context.Context, id sessioninput.Identity) (bool, sessioninput.SessionEntry, error) {
	if s == nil || s.db == nil {
		return false, sessioninput.SessionEntry{}, ErrNotConnected
	}
	return scanSession(s.db.QueryRowContext(ctx, findSessionByOperationSQL,
		store.EncodeIdentity(id), string(id.Scope)))
}

// ListSessions implements sessioninput.Store.ListSessions.
func (s *Store) ListSessions(ctx context.Context, scope sessioninput.Scope, after *sessioninput.SessionCursor, limit int) ([]sessioninput.SessionEntry, bool, error) {
	if s == nil || s.db == nil {
		return nil, false, ErrNotConnected
	}
	if limit < 1 || limit > sessioninput.MaxSessionListLimit {
		return nil, false, fmt.Errorf("sqlitestore: invalid session list limit %d", limit)
	}
	fetch := limit + 1

	var (
		rows *sql.Rows
		err  error
	)
	if after == nil {
		rows, err = s.db.QueryContext(ctx, listSessionsFirstSQL, string(scope), fetch)
	} else {
		cutoff := toMicro(after.CreatedAt)
		rows, err = s.db.QueryContext(ctx, listSessionsAfterSQL,
			string(scope), cutoff, cutoff, string(after.Session), fetch)
	}
	if err != nil {
		return nil, false, fmt.Errorf("sqlitestore: list sessions: %w", err)
	}
	defer rows.Close()

	entries := make([]sessioninput.SessionEntry, 0, fetch)
	for rows.Next() {
		var (
			sessionID  string
			createdAt  int64
			title      string
			titleSrc   string
			titleVer   int
			titleUpdAt int64
		)
		if err := rows.Scan(&sessionID, &createdAt, &title, &titleSrc, &titleVer, &titleUpdAt); err != nil {
			return nil, false, fmt.Errorf("sqlitestore: scan session: %w", err)
		}
		entries = append(entries, newSessionEntry(sessionID, createdAt, title, titleSrc, titleVer, titleUpdAt))
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("sqlitestore: list sessions: %w", err)
	}

	hasMore := len(entries) > limit
	if hasMore {
		entries = entries[:limit]
	}
	return entries, hasMore, nil
}

// GetSession implements sessioninput.Store.GetSession. A malformed reference is
// reported as not found, exactly like an unknown one.
func (s *Store) GetSession(ctx context.Context, ref sessioninput.SessionRef, scope sessioninput.Scope) (bool, sessioninput.SessionEntry, error) {
	if s == nil || s.db == nil {
		return false, sessioninput.SessionEntry{}, ErrNotConnected
	}
	if _, err := storeid.ParseSessionID(ref); err != nil {
		return false, sessioninput.SessionEntry{}, nil
	}
	return scanSession(s.db.QueryRowContext(ctx, getSessionSQL, string(ref), string(scope)))
}

// SetSessionTitle implements sessioninput.Store.SetSessionTitle. The UPDATE
// increments title_version in the same statement. It runs inside a transaction
// so the no-row read used to tell an unknown session from a stale expected
// version observes a consistent state.
func (s *Store) SetSessionTitle(ctx context.Context, ref sessioninput.SessionRef, scope sessioninput.Scope, title string, source sessioninput.TitleSource, expectedVersion *int) (sessioninput.TitleUpdateResult, error) {
	if s == nil || s.db == nil {
		return sessioninput.TitleUpdateResult{}, ErrNotConnected
	}
	if expectedVersion != nil && (*expectedVersion < 0 || *expectedVersion > sessioninput.MaxTitleVersion) {
		// Same explicit guard as the PostgreSQL adapter: this value cannot be a
		// stored version of the 32-bit column, so report a scope-bound stale
		// precondition and never run the UPDATE. SQLite's 64-bit comparison
		// would not match either; the shared guard keeps both adapters identical.
		found, _, err := s.GetSession(ctx, ref, scope)
		if err != nil {
			return sessioninput.TitleUpdateResult{}, err
		}
		if !found {
			return sessioninput.TitleUpdateResult{}, nil
		}
		return sessioninput.TitleUpdateResult{Found: true, VersionMismatch: true}, nil
	}
	if _, err := storeid.ParseSessionID(ref); err != nil {
		return sessioninput.TitleUpdateResult{}, nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return sessioninput.TitleUpdateResult{}, fmt.Errorf("sqlitestore: rename session: begin: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var expected any
	if expectedVersion != nil {
		expected = *expectedVersion
	}
	res, err := tx.ExecContext(ctx, renameSessionSQL,
		title, string(source), nowMicro(), string(ref), string(scope), expected, expected)
	if err != nil {
		return sessioninput.TitleUpdateResult{}, fmt.Errorf("sqlitestore: rename session: %w", err)
	}
	affected, err := res.RowsAffected()
	if err != nil {
		return sessioninput.TitleUpdateResult{}, fmt.Errorf("sqlitestore: rename session: %w", err)
	}
	if affected == 0 {
		found, _, err := scanSession(tx.QueryRowContext(ctx, getSessionSQL, string(ref), string(scope)))
		if err != nil {
			return sessioninput.TitleUpdateResult{}, err
		}
		if !found {
			return sessioninput.TitleUpdateResult{}, nil
		}
		return sessioninput.TitleUpdateResult{Found: true, VersionMismatch: true}, nil
	}

	found, entry, err := scanSession(tx.QueryRowContext(ctx, getSessionSQL, string(ref), string(scope)))
	if err != nil {
		return sessioninput.TitleUpdateResult{}, err
	}
	if !found {
		return sessioninput.TitleUpdateResult{}, errors.New("sqlitestore: renamed session row is not visible")
	}
	if err := tx.Commit(); err != nil {
		return sessioninput.TitleUpdateResult{}, fmt.Errorf("%w: rename commit: %w", sessioninput.ErrIndeterminate, err)
	}
	return sessioninput.TitleUpdateResult{Found: true, Entry: entry}, nil
}

// ListSessionInputs implements sessioninput.Store.ListSessionInputs as a
// strictly read-only page of one session's live admitted inputs. The session
// join both binds the input and enforces the scope on the session row; expired
// tombstones are not listed because their content is no longer disclosed.
func (s *Store) ListSessionInputs(ctx context.Context, session sessioninput.SessionRef, scope sessioninput.Scope, limit int) ([]sessioninput.InputEntry, bool, error) {
	if s == nil || s.db == nil {
		return nil, false, ErrNotConnected
	}
	if limit < 1 || limit > sessioninput.MaxSessionInputListLimit {
		return nil, false, fmt.Errorf("sqlitestore: invalid input list limit %d", limit)
	}
	if _, err := storeid.ParseSessionID(session); err != nil {
		return nil, false, fmt.Errorf("sqlitestore: invalid session reference: %w", err)
	}

	rows, err := s.db.QueryContext(ctx, listSessionInputsSQL, string(session), string(scope), limit+1)
	if err != nil {
		return nil, false, fmt.Errorf("sqlitestore: list inputs: %w", err)
	}
	defer rows.Close()

	entries := make([]sessioninput.InputEntry, 0, limit+1)
	for rows.Next() {
		var (
			encoded     string
			contentKind int16
			contentText sql.NullString
			contentRef  sql.NullString
			acceptedAt  int64
		)
		if err := rows.Scan(&encoded, &contentKind, &contentText, &contentRef, &acceptedAt); err != nil {
			return nil, false, fmt.Errorf("sqlitestore: scan input: %w", err)
		}
		id, err := store.DecodeIdentity(encoded)
		if err != nil {
			return nil, false, fmt.Errorf("sqlitestore: list inputs: %w", err)
		}
		// Defense in depth: the join already constrained the session's scope,
		// but an inconsistent stored identity must fail the read closed rather
		// than disclose a row attributed to another scope.
		if id.Scope != scope {
			return nil, false, errors.New("sqlitestore: list inputs: stored input scope does not match its session scope")
		}
		content, ok := contentFromRow(contentKind, contentText, contentRef)
		if !ok {
			return nil, false, errors.New("sqlitestore: invalid content in stored input row")
		}
		entries = append(entries, sessioninput.NewInputEntry(id, content, fromMicro(acceptedAt)))
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("sqlitestore: list inputs: %w", err)
	}

	hasMore := len(entries) > limit
	if hasMore {
		entries = entries[:limit]
	}
	return entries, hasMore, nil
}

// ExpireInputs implements store.Backend. It tombstones old facts; it never
// deletes one. An empty scope is the store-wide sweep; a non-empty scope only
// touches inputs whose session belongs to that scope.
func (s *Store) ExpireInputs(ctx context.Context, olderThan time.Duration, scope sessioninput.Scope) (int64, error) {
	if s == nil || s.db == nil {
		return 0, ErrNotConnected
	}
	if olderThan < 0 {
		return 0, fmt.Errorf("sqlitestore: expire duration must not be negative")
	}
	cutoff := toMicro(time.Now().UTC().Add(-olderThan))
	var (
		res sql.Result
		err error
	)
	if scope == "" {
		res, err = s.db.ExecContext(ctx,
			`UPDATE inputs SET expired_at = ? WHERE accepted_at < ? AND expired_at IS NULL`,
			nowMicro(), cutoff)
	} else {
		res, err = s.db.ExecContext(ctx,
			`UPDATE inputs SET expired_at = ? WHERE accepted_at < ? AND expired_at IS NULL
			 AND session_id IN (SELECT session_id FROM sessions WHERE scope = ?)`,
			nowMicro(), cutoff, string(scope))
	}
	if err != nil {
		return 0, fmt.Errorf("sqlitestore: expire inputs: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("sqlitestore: expire inputs: %w", err)
	}
	return n, nil
}

// storeTx implements sessioninput.Tx inside Store.Tx.
type storeTx struct {
	tx *sql.Tx
}

// FindBinding implements sessioninput.Tx.FindBinding.
func (tx *storeTx) FindBinding(ctx context.Context, id sessioninput.Identity) (bool, sessioninput.Receipt, error) {
	row, found, err := findOne(ctx, tx.tx, store.EncodeIdentity(id))
	if err != nil || !found {
		return false, sessioninput.Receipt{}, err
	}
	receipt, err := row.receipt()
	if err != nil {
		return false, sessioninput.Receipt{}, err
	}
	return true, receipt, nil
}

// CreateSession implements sessioninput.Tx.CreateSession.
func (tx *storeTx) CreateSession(ctx context.Context, id sessioninput.Identity, binding sessioninput.ContentBinding, acceptedAt time.Time) (sessioninput.Receipt, error) {
	raw, err := storeid.NewUUIDv4()
	if err != nil {
		return sessioninput.Receipt{}, fmt.Errorf("sqlitestore: generate session id: %w", err)
	}
	sessionID := storeid.FormatUUID(raw)
	// The first input deterministically names its new session (see the
	// PostgreSQL store): the title is derived from the admitted body with no
	// model call, falling back to the server-generated form, and the source is
	// auto because the automatic first-input path set it.
	title := sessioninput.AutoTitleFromInput(binding.Content.Text)
	if title == "" {
		title = storeid.SessionTitle(raw)
	}
	acceptedAt = acceptedAt.UTC().Truncate(time.Microsecond)
	createdAt := nowMicro()

	res, err := tx.tx.ExecContext(ctx,
		`INSERT INTO sessions (session_id, original_operation_id, scope, title, title_source, title_version, title_updated_at, created_at)
		 VALUES (?, ?, ?, ?, ?, 0, ?, ?) ON CONFLICT(original_operation_id) DO NOTHING`,
		sessionID, store.EncodeIdentity(id), string(id.Scope), title, string(sessioninput.TitleSourceAuto), createdAt, createdAt)
	if err != nil {
		return sessioninput.Receipt{}, fmt.Errorf("sqlitestore: create session: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return sessioninput.Receipt{}, fmt.Errorf("%w: %s", sessioninput.ErrIdentityExists, id)
	}

	if err := insertInput(ctx, tx.tx, id, "new_session", sessionID, binding, acceptedAt); err != nil {
		return sessioninput.Receipt{}, err
	}
	return sessioninput.Receipt{
		Identity:         id,
		Binding:          binding,
		Session:          sessioninput.SessionRef(sessionID),
		SessionTitle:     title,
		SessionCreatedAt: fromMicro(createdAt),
		AcceptedAt:       acceptedAt,
	}, nil
}

// BindSession implements sessioninput.Tx.BindSession.
func (tx *storeTx) BindSession(ctx context.Context, id sessioninput.Identity, session sessioninput.SessionRef, binding sessioninput.ContentBinding, acceptedAt time.Time) (sessioninput.Receipt, error) {
	if _, err := storeid.ParseSessionID(session); err != nil {
		return sessioninput.Receipt{}, fmt.Errorf("sqlitestore: invalid session reference: %w", err)
	}
	acceptedAt = acceptedAt.UTC().Truncate(time.Microsecond)

	var (
		title     string
		createdAt int64
	)
	err := tx.tx.QueryRowContext(ctx, sessionFactsSQL, string(session)).Scan(&title, &createdAt)
	if errors.Is(err, sql.ErrNoRows) {
		return sessioninput.Receipt{}, fmt.Errorf("sqlitestore: bind to missing session %s", session)
	}
	if err != nil {
		return sessioninput.Receipt{}, fmt.Errorf("sqlitestore: read session facts: %w", err)
	}

	if err := insertInput(ctx, tx.tx, id, "existing", string(session), binding, acceptedAt); err != nil {
		return sessioninput.Receipt{}, err
	}
	return sessioninput.Receipt{
		Identity:         id,
		Binding:          binding,
		Session:          session,
		SessionTitle:     title,
		SessionCreatedAt: fromMicro(createdAt),
		AcceptedAt:       acceptedAt,
	}, nil
}

// SessionExists implements sessioninput.Tx.SessionExists.
func (tx *storeTx) SessionExists(ctx context.Context, session sessioninput.SessionRef, scope sessioninput.Scope) (bool, error) {
	if _, err := storeid.ParseSessionID(session); err != nil {
		return false, nil
	}
	var encoded string
	err := tx.tx.QueryRowContext(ctx, sessionExistsSQL, string(session)).Scan(&encoded)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("sqlitestore: read session owner: %w", err)
	}
	owner, err := store.DecodeIdentity(encoded)
	if err != nil {
		return false, nil
	}
	return owner.Scope == scope, nil
}

// inputRow is the scanned durable form of one inputs row.
type inputRow struct {
	originalOperationID string
	intent              string
	sessionID           string
	premiseShape        int16
	premiseBasis        string
	contentKind         int16
	contentText         sql.NullString
	contentRef          sql.NullString
	acceptedAt          int64
	expiredAt           sql.NullInt64
	sessionTitle        string
	sessionCreatedAt    int64
}

type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func findOne(ctx context.Context, q rowQuerier, encoded string) (inputRow, bool, error) {
	var row inputRow
	err := q.QueryRowContext(ctx, findInputSQL, encoded).Scan(
		&row.originalOperationID,
		&row.intent,
		&row.sessionID,
		&row.premiseShape,
		&row.premiseBasis,
		&row.contentKind,
		&row.contentText,
		&row.contentRef,
		&row.acceptedAt,
		&row.expiredAt,
		&row.sessionTitle,
		&row.sessionCreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return inputRow{}, false, nil
	}
	if err != nil {
		return inputRow{}, false, fmt.Errorf("sqlitestore: read input: %w", err)
	}
	return row, true, nil
}

func (r inputRow) receipt() (sessioninput.Receipt, error) {
	id, err := store.DecodeIdentity(r.originalOperationID)
	if err != nil {
		return sessioninput.Receipt{}, err
	}
	target, err := targetFromIntent(r.intent, r.sessionID)
	if err != nil {
		return sessioninput.Receipt{}, err
	}
	if sessioninput.PremiseShape(r.premiseShape) != sessioninput.PremiseShapeFrozenBasis || r.premiseBasis == "" {
		return sessioninput.Receipt{}, fmt.Errorf("sqlitestore: invalid premise in stored input row")
	}
	content, ok := contentFromRow(r.contentKind, r.contentText, r.contentRef)
	if !ok {
		return sessioninput.Receipt{}, fmt.Errorf("sqlitestore: invalid content in stored input row")
	}

	var expiredAt time.Time
	if r.expiredAt.Valid {
		expiredAt = fromMicro(r.expiredAt.Int64)
	}
	return sessioninput.Receipt{
		Identity: id,
		Binding: sessioninput.ContentBinding{
			Target: target,
			Premise: sessioninput.Premise{
				Shape: sessioninput.PremiseShapeFrozenBasis,
				Basis: sessioninput.BasisRef(r.premiseBasis),
			},
			Content: content,
		},
		Session:          sessioninput.SessionRef(r.sessionID),
		SessionTitle:     r.sessionTitle,
		SessionCreatedAt: fromMicro(r.sessionCreatedAt),
		AcceptedAt:       fromMicro(r.acceptedAt),
		ExpiredAt:        expiredAt,
	}, nil
}

func targetFromIntent(intent, sessionID string) (sessioninput.Target, error) {
	switch intent {
	case "new_session":
		return sessioninput.NewSessionTarget(), nil
	case "existing":
		if sessionID == "" {
			return sessioninput.Target{}, errors.New("sqlitestore: existing intent with empty session id")
		}
		return sessioninput.Target{Session: sessioninput.SessionRef(sessionID)}, nil
	default:
		return sessioninput.Target{}, fmt.Errorf("sqlitestore: unknown intent %q", intent)
	}
}

func contentFromRow(kind int16, text, ref sql.NullString) (sessioninput.Content, bool) {
	c := sessioninput.Content{Kind: sessioninput.ContentKind(kind)}
	switch sessioninput.ContentKind(kind) {
	case sessioninput.ContentKindBody:
		if !text.Valid || text.String == "" {
			return c, false
		}
		c.Text = text.String
		return c, true
	case sessioninput.ContentKindReference:
		if !ref.Valid || ref.String == "" {
			return c, false
		}
		c.Ref = sessioninput.ContentRef(ref.String)
		return c, true
	default:
		return c, false
	}
}

func insertInput(ctx context.Context, tx *sql.Tx, id sessioninput.Identity, intent, sessionID string, binding sessioninput.ContentBinding, acceptedAt time.Time) error {
	var contentText, contentRef any
	switch binding.Content.Kind {
	case sessioninput.ContentKindBody:
		contentText = binding.Content.Text
	case sessioninput.ContentKindReference:
		contentRef = string(binding.Content.Ref)
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO inputs (original_operation_id, intent, session_id, premise_shape, premise_basis, content_kind, content_text, content_ref, accepted_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(original_operation_id) DO NOTHING`,
		store.EncodeIdentity(id),
		intent,
		sessionID,
		int16(binding.Premise.Shape),
		string(binding.Premise.Basis),
		int16(binding.Content.Kind),
		contentText,
		contentRef,
		toMicro(acceptedAt),
	)
	if err != nil {
		return fmt.Errorf("sqlitestore: create input: %w", err)
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return fmt.Errorf("%w: %s", sessioninput.ErrIdentityExists, id)
	}
	return nil
}

// newSessionEntry renders one scanned session row.
func newSessionEntry(sessionID string, createdAt int64, title, source string, version int, updatedAt int64) sessioninput.SessionEntry {
	return sessioninput.SessionEntry{
		Session:        sessioninput.SessionRef(sessionID),
		Title:          title,
		TitleSource:    sessioninput.TitleSource(source),
		TitleVersion:   version,
		TitleUpdatedAt: fromMicro(updatedAt),
		CreatedAt:      fromMicro(createdAt),
	}
}

// scanSession scans one sessionColumns row. A missing row is (found=false, nil).
func scanSession(row *sql.Row) (bool, sessioninput.SessionEntry, error) {
	var (
		sessionID  string
		createdAt  int64
		title      string
		source     string
		version    int
		titleUpdAt int64
	)
	if err := row.Scan(&sessionID, &createdAt, &title, &source, &version, &titleUpdAt); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return false, sessioninput.SessionEntry{}, nil
		}
		return false, sessioninput.SessionEntry{}, fmt.Errorf("sqlitestore: scan session: %w", err)
	}
	return true, newSessionEntry(sessionID, createdAt, title, source, version, titleUpdAt), nil
}

func nowMicro() int64 { return time.Now().UTC().UnixMicro() }

func toMicro(t time.Time) int64 { return t.UTC().UnixMicro() }

func fromMicro(v int64) time.Time { return time.UnixMicro(v).UTC() }

const (
	findInputSQL = `SELECT i.original_operation_id, i.intent, i.session_id, i.premise_shape, i.premise_basis,
		i.content_kind, i.content_text, i.content_ref, i.accepted_at, i.expired_at, s.title, s.created_at
		FROM inputs i JOIN sessions s ON s.session_id = i.session_id
		WHERE i.original_operation_id = ?`

	sessionFactsSQL = `SELECT title, created_at FROM sessions WHERE session_id = ?`

	sessionExistsSQL = `SELECT original_operation_id FROM sessions WHERE session_id = ?`

	sessionColumns = `session_id, created_at, title, title_source, title_version, title_updated_at`

	findSessionByOperationSQL = `SELECT ` + sessionColumns + ` FROM sessions WHERE original_operation_id = ? AND scope = ?`

	getSessionSQL = `SELECT ` + sessionColumns + ` FROM sessions WHERE session_id = ? AND scope = ?`

	listSessionsFirstSQL = `SELECT ` + sessionColumns + ` FROM sessions
		WHERE scope = ? ORDER BY created_at DESC, session_id DESC LIMIT ?`

	listSessionsAfterSQL = `SELECT ` + sessionColumns + ` FROM sessions
		WHERE scope = ? AND (created_at < ? OR (created_at = ? AND session_id < ?))
		ORDER BY created_at DESC, session_id DESC LIMIT ?`

	// renameSessionSQL replaces one session's title in its scope and increments
	// title_version in the same statement. The two optional-version placeholders
	// receive the same value: NULL means unconditional, otherwise the stored
	// version must match.
	renameSessionSQL = `UPDATE sessions
		SET title = ?, title_source = ?, title_version = title_version + 1, title_updated_at = ?
		WHERE session_id = ? AND scope = ? AND (? IS NULL OR title_version = ?)`

	listSessionInputsSQL = `SELECT i.original_operation_id, i.content_kind, i.content_text, i.content_ref, i.accepted_at
		FROM inputs i JOIN sessions s ON s.session_id = i.session_id
		WHERE i.session_id = ? AND s.scope = ? AND i.expired_at IS NULL
		ORDER BY i.accepted_at ASC, i.original_operation_id ASC
		LIMIT ?`
)
