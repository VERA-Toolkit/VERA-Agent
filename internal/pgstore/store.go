// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// Statement text used by the Store. These are deliberately package constants so
// the permission table and the read-only/DDL distinction are auditable in one
// place.
const (
	// findInputSQL reads one admission fact together with its session facts.
	// The session join is authoritative: the receipt carries the session title
	// and creation time from the same row the input is bound to.
	findInputSQL = `SELECT i.original_operation_id, i.intent, i.session_id, i.premise_shape, i.premise_basis, i.content_kind, i.content_text, i.content_ref, i.accepted_at, i.expired_at, s.title, s.created_at
		FROM agent.inputs i JOIN agent.sessions s ON s.session_id = i.session_id
		WHERE i.original_operation_id = $1`

	insertSessionSQL = `INSERT INTO agent.sessions (session_id, original_operation_id, scope, title, title_source, title_version, title_updated_at) VALUES ($1, $2, $3, $4, $5, 0, now()) ON CONFLICT (original_operation_id) DO NOTHING RETURNING session_id, created_at`

	insertInputSQL = `INSERT INTO agent.inputs (original_operation_id, intent, session_id, premise_shape, premise_basis, content_kind, content_text, content_ref, accepted_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (original_operation_id) DO NOTHING`

	sessionExistsSQL = `SELECT original_operation_id FROM agent.sessions WHERE session_id = $1`

	sessionFactsSQL = `SELECT title, created_at FROM agent.sessions WHERE session_id = $1`

	// insertEmptySessionSQL creates an independent empty session. A conflicting
	// identity returns no row; the caller must read the winner with a separate
	// statement (never a same-statement CTE snapshot) before reporting a replay.
	insertEmptySessionSQL = `INSERT INTO agent.sessions (session_id, original_operation_id, scope, title, title_source, title_version, title_updated_at) VALUES ($1, $2, $3, $4, $5, 0, now()) ON CONFLICT (original_operation_id) DO NOTHING RETURNING session_id, created_at, title, title_source, title_version, title_updated_at`

	sessionColumns = `session_id, created_at, title, title_source, title_version, title_updated_at`

	findSessionByOperationSQL = `SELECT ` + sessionColumns + ` FROM agent.sessions WHERE original_operation_id = $1 AND scope = $2`

	getSessionSQL = `SELECT ` + sessionColumns + ` FROM agent.sessions WHERE session_id = $1 AND scope = $2`

	listSessionsFirstSQL = `SELECT ` + sessionColumns + ` FROM agent.sessions WHERE scope = $1 ORDER BY created_at DESC, session_id DESC LIMIT $2`

	listSessionsAfterSQL = `SELECT ` + sessionColumns + ` FROM agent.sessions WHERE scope = $1 AND (created_at, session_id) < ($2, $3) ORDER BY created_at DESC, session_id DESC LIMIT $4`

	// renameSessionSQL replaces one session's title in its scope. title_version
	// increments in the same statement, so two concurrent renames cannot lose an
	// increment. $5 is an optional expected version: NULL means unconditional,
	// otherwise the update only matches the stored version. A no-row result is
	// resolved by the caller with a scope-bound read, so an unknown session and a
	// stale version stay distinguishable without leaking another scope's row.
	renameSessionSQL = `UPDATE agent.sessions
		SET title = $3, title_source = $4, title_version = title_version + 1, title_updated_at = now()
		WHERE session_id = $1 AND scope = $2 AND ($5::integer IS NULL OR title_version = $5)
		RETURNING ` + sessionColumns

	// listSessionInputsSQL reads one bounded page of a session's live admitted
	// inputs. The session join both binds the input to its session and enforces
	// the scope on the session row, so a caller-supplied session id can never
	// reach another scope's inputs. Expired facts are tombstones whose content
	// a read surface no longer discloses. accepted_at is the primary order;
	// original_operation_id makes equal-timestamp rows deterministic.
	listSessionInputsSQL = `SELECT i.original_operation_id, i.content_kind, i.content_text, i.content_ref, i.accepted_at
		FROM agent.inputs i JOIN agent.sessions s ON s.session_id = i.session_id
		WHERE i.session_id = $1 AND s.scope = $2 AND i.expired_at IS NULL
		ORDER BY i.accepted_at ASC, i.original_operation_id ASC
		LIMIT $3`

	// expireInputsSQL marks old admission facts expired; it never deletes a
	// fact. $1 is a number of seconds fed to make_interval so Go duration text
	// (for example "3m0s") is never parsed by PostgreSQL.
	//
	// expireInputsInScopeSQL is the same mark restricted to one session scope.
	// Scoping is what makes the statement safe to run on a database shared with
	// other tenants, test cases or processes: only rows whose session carries
	// the given scope can be touched, and expired_at IS NULL keeps the
	// operation idempotent.
	expireInputsSQL = `UPDATE agent.inputs SET expired_at = now() WHERE accepted_at < now() - make_interval(secs => $1) AND expired_at IS NULL`

	expireInputsInScopeSQL = `UPDATE agent.inputs i SET expired_at = now()
		FROM agent.sessions s
		WHERE s.session_id = i.session_id AND s.scope = $2
		  AND i.accepted_at < now() - make_interval(secs => $1) AND i.expired_at IS NULL`
)

var _ sessioninput.Store = (*Store)(nil)

// Store implements sessioninput.Store on top of a connected Pool.
//
// It owns no resources beyond the caller's Pool. Tx implements the transaction
// contract: begin, run fn, commit exactly when fn returns nil, roll back when
// fn returns a non-nil error. Only a commit whose outcome cannot be determined
// is reported as sessioninput.ErrIndeterminate; every earlier failure is a
// deterministic "not admitted" error.
type Store struct {
	pool *Pool
}

// NewStore returns a Store backed by p. Construction performs no I/O; the pool
// must be connected with Pool.Connect before any Store method is used.
func (p *Pool) NewStore() *Store {
	if p == nil {
		return &Store{}
	}
	return &Store{pool: p}
}

// dbtx is the smallest query/exec surface the Store needs, satisfied by both
// pgx.Tx (inside a transaction) and *pgxpool.Pool (for Lookup's read-only
// snapshot).
type dbtx interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// Tx implements sessioninput.Store.Tx.
func (s *Store) Tx(ctx context.Context, fn func(sessioninput.Tx) error) error {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return ErrNotConnected
	}

	tx, err := s.pool.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("%w: begin: %v", ErrConnect, err)
	}
	committed := false
	defer func() {
		if !committed {
			// fn returned a non-nil error before the commit point, so the
			// transaction was never committed. A rollback error here does not
			// change that deterministic "not admitted" outcome.
			_ = tx.Rollback(context.Background())
		}
	}()

	if err := fn(&storeTx{tx: tx}); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return classifyCommitError(err)
	}
	committed = true
	return nil
}

// Lookup implements sessioninput.Store.Lookup as a read-only snapshot. It never
// opens a write transaction, creates a session, or resends input.
func (s *Store) Lookup(ctx context.Context, id sessioninput.Identity) (bool, sessioninput.Receipt, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return false, sessioninput.Receipt{}, ErrNotConnected
	}
	row, found, err := findOne(ctx, s.pool.pool, encodeIdentity(id))
	if err != nil || !found {
		return false, sessioninput.Receipt{}, err
	}
	receipt, err := row.receipt()
	if err != nil {
		return false, sessioninput.Receipt{}, err
	}
	return true, receipt, nil
}

// CreateEmptySession implements sessioninput.Store.CreateEmptySession. It writes
// no agent.inputs row.
//
// Retained only for the shared store contract tests and pre-withdrawal
// fixtures: no production entry point calls it and the HTTP host cannot reach
// it. The host creates sessions only through a first input (Tx.CreateSession),
// which writes the session and its input in one transaction.
//
// Concurrency/idempotency: the INSERT and the conflict read-back are separate
// statements. A same-statement CTE would keep the snapshot taken before the
// INSERT and could miss a concurrent winner that the INSERT waited for. After a
// conflict, a new statement reads the committed winner; if the row is still not
// visible, this returns a technical error instead of treating the empty result
// as "not found" or as a successful replay.
func (s *Store) CreateEmptySession(ctx context.Context, id sessioninput.Identity) (sessioninput.SessionEntry, bool, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return sessioninput.SessionEntry{}, false, ErrNotConnected
	}
	raw, err := newUUIDv4()
	if err != nil {
		return sessioninput.SessionEntry{}, false, fmt.Errorf("pgstore: generate session id: %w", err)
	}
	title := sessionTitle(raw)

	var sessionID pgtype.UUID
	var createdAt time.Time
	var storedTitle string
	var storedSource string
	var storedVersion int
	var updatedAt time.Time
	err = s.pool.pool.QueryRow(ctx, insertEmptySessionSQL,
		pgtype.UUID{Bytes: raw, Valid: true},
		encodeIdentity(id),
		string(id.Scope),
		title,
		string(sessioninput.TitleSourceServer),
	).Scan(&sessionID, &createdAt, &storedTitle, &storedSource, &storedVersion, &updatedAt)
	if err == nil {
		return newSessionEntry(sessionID, createdAt, storedTitle, storedSource, storedVersion, updatedAt), false, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return sessioninput.SessionEntry{}, false, classifyCreateError(err)
	}

	// Conflict: the INSERT waited for the conflicting transaction. Read the
	// winner in a new statement, i.e. with a new snapshot.
	entry, found, err := scanSession(s.pool.pool.QueryRow(ctx, findSessionByOperationSQL, encodeIdentity(id), string(id.Scope)))
	if err != nil {
		return sessioninput.SessionEntry{}, false, err
	}
	if !found {
		return sessioninput.SessionEntry{}, false, fmt.Errorf("pgstore: create session for %s: identity exists but its row is not visible; retry with the same identity", id)
	}
	return entry, true, nil
}

// FindSessionByOperation implements sessioninput.Store.FindSessionByOperation.
func (s *Store) FindSessionByOperation(ctx context.Context, id sessioninput.Identity) (bool, sessioninput.SessionEntry, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return false, sessioninput.SessionEntry{}, ErrNotConnected
	}
	entry, found, err := scanSession(s.pool.pool.QueryRow(ctx, findSessionByOperationSQL, encodeIdentity(id), string(id.Scope)))
	return found, entry, err
}

// ListSessions implements sessioninput.Store.ListSessions. Rows whose scope is
// NULL (pre-v3) are intentionally excluded by the WHERE clause.
func (s *Store) ListSessions(ctx context.Context, scope sessioninput.Scope, after *sessioninput.SessionCursor, limit int) ([]sessioninput.SessionEntry, bool, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return nil, false, ErrNotConnected
	}
	if limit < 1 || limit > sessioninput.MaxSessionListLimit {
		return nil, false, fmt.Errorf("pgstore: invalid session list limit %d", limit)
	}

	fetch := limit + 1
	var (
		rows pgx.Rows
		err  error
	)
	if after == nil {
		rows, err = s.pool.pool.Query(ctx, listSessionsFirstSQL, string(scope), fetch)
	} else {
		raw, parseErr := parseSessionID(after.Session)
		if parseErr != nil {
			return nil, false, fmt.Errorf("pgstore: invalid session cursor: %w", parseErr)
		}
		rows, err = s.pool.pool.Query(ctx, listSessionsAfterSQL, string(scope), after.CreatedAt, pgtype.UUID{Bytes: raw, Valid: true}, fetch)
	}
	if err != nil {
		return nil, false, classifyStoreErr(err)
	}
	defer rows.Close()

	entries := make([]sessioninput.SessionEntry, 0, fetch)
	for rows.Next() {
		var sessionID pgtype.UUID
		var createdAt time.Time
		var title string
		var source string
		var version int
		var updatedAt time.Time
		if err := rows.Scan(&sessionID, &createdAt, &title, &source, &version, &updatedAt); err != nil {
			return nil, false, classifyStoreErr(err)
		}
		entries = append(entries, newSessionEntry(sessionID, createdAt, title, source, version, updatedAt))
	}
	if err := rows.Err(); err != nil {
		return nil, false, classifyStoreErr(err)
	}

	hasMore := len(entries) > limit
	if hasMore {
		entries = entries[:limit]
	}
	return entries, hasMore, nil
}

// GetSession implements sessioninput.Store.GetSession. A malformed session
// reference is reported as not found, exactly like an unknown one, so callers
// cannot distinguish it from a session owned by another scope.
func (s *Store) GetSession(ctx context.Context, ref sessioninput.SessionRef, scope sessioninput.Scope) (bool, sessioninput.SessionEntry, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return false, sessioninput.SessionEntry{}, ErrNotConnected
	}
	raw, err := parseSessionID(ref)
	if err != nil {
		return false, sessioninput.SessionEntry{}, nil
	}
	entry, found, err := scanSession(s.pool.pool.QueryRow(ctx, getSessionSQL, pgtype.UUID{Bytes: raw, Valid: true}, string(scope)))
	return found, entry, err
}

// ListSessionInputs implements sessioninput.Store.ListSessionInputs as a
// strictly read-only page of one session's live admitted inputs. It never
// resolves a content reference and never writes a row.
func (s *Store) ListSessionInputs(ctx context.Context, session sessioninput.SessionRef, scope sessioninput.Scope, limit int) ([]sessioninput.InputEntry, bool, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return nil, false, ErrNotConnected
	}
	if limit < 1 || limit > sessioninput.MaxSessionInputListLimit {
		return nil, false, fmt.Errorf("pgstore: invalid input list limit %d", limit)
	}
	raw, err := parseSessionID(session)
	if err != nil {
		return nil, false, fmt.Errorf("pgstore: invalid session reference: %w", err)
	}

	rows, err := s.pool.pool.Query(ctx, listSessionInputsSQL,
		pgtype.UUID{Bytes: raw, Valid: true}, string(scope), limit+1)
	if err != nil {
		return nil, false, classifyStoreErr(err)
	}
	defer rows.Close()

	entries := make([]sessioninput.InputEntry, 0, limit+1)
	for rows.Next() {
		var (
			encoded     string
			contentKind int16
			contentText pgtype.Text
			contentRef  pgtype.Text
			acceptedAt  time.Time
		)
		if err := rows.Scan(&encoded, &contentKind, &contentText, &contentRef, &acceptedAt); err != nil {
			return nil, false, classifyStoreErr(err)
		}
		id, err := decodeIdentity(encoded)
		if err != nil {
			return nil, false, fmt.Errorf("pgstore: list inputs: %w", err)
		}
		// Defense in depth: the join already constrained the session's scope,
		// but an inconsistent stored identity must fail the read closed rather
		// than disclose a row attributed to another scope.
		if id.Scope != scope {
			return nil, false, errors.New("pgstore: list inputs: stored input scope does not match its session scope")
		}
		content, ok := contentFromRow(contentKind, contentText, contentRef)
		if !ok {
			return nil, false, errors.New("pgstore: invalid content in stored input row")
		}
		entries = append(entries, sessioninput.NewInputEntry(id, content, acceptedAt))
	}
	if err := rows.Err(); err != nil {
		return nil, false, classifyStoreErr(err)
	}

	hasMore := len(entries) > limit
	if hasMore {
		entries = entries[:limit]
	}
	return entries, hasMore, nil
}

// SetSessionTitle implements sessioninput.Store.SetSessionTitle. The UPDATE
// increments title_version in the same statement; a no-row result is resolved
// with one scope-bound read so an unknown session and a stale expected version
// stay distinguishable without disclosing another scope's row.
func (s *Store) SetSessionTitle(ctx context.Context, ref sessioninput.SessionRef, scope sessioninput.Scope, title string, source sessioninput.TitleSource, expectedVersion *int) (sessioninput.TitleUpdateResult, error) {
	if s == nil || s.pool == nil || s.pool.pool == nil {
		return sessioninput.TitleUpdateResult{}, ErrNotConnected
	}
	if expectedVersion != nil && (*expectedVersion < 0 || *expectedVersion > sessioninput.MaxTitleVersion) {
		// The persisted column is a 32-bit integer, so this value can never be a
		// stored version. Reporting it as a stale precondition without running
		// the UPDATE is also what keeps it honest: binding it as an int32 would
		// wrap (1<<32 becomes 0) and could accidentally match a real version.
		found, _, err := s.GetSession(ctx, ref, scope)
		if err != nil {
			return sessioninput.TitleUpdateResult{}, err
		}
		if !found {
			return sessioninput.TitleUpdateResult{}, nil
		}
		return sessioninput.TitleUpdateResult{Found: true, VersionMismatch: true}, nil
	}
	raw, err := parseSessionID(ref)
	if err != nil {
		return sessioninput.TitleUpdateResult{}, nil
	}
	var expected any
	if expectedVersion != nil {
		// In range by the guard above, and int32 is the column's exact type, so
		// the value cannot be a PostgreSQL range error.
		expected = int32(*expectedVersion)
	}

	var sessionID pgtype.UUID
	var createdAt time.Time
	var storedTitle, storedSource string
	var version int
	var updatedAt time.Time
	err = s.pool.pool.QueryRow(ctx, renameSessionSQL,
		pgtype.UUID{Bytes: raw, Valid: true},
		string(scope),
		title,
		string(source),
		expected,
	).Scan(&sessionID, &createdAt, &storedTitle, &storedSource, &version, &updatedAt)
	if err == nil {
		return sessioninput.TitleUpdateResult{
			Found: true,
			Entry: newSessionEntry(sessionID, createdAt, storedTitle, storedSource, version, updatedAt),
		}, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return sessioninput.TitleUpdateResult{}, classifyStoreErr(err)
	}

	// No row matched: either the session does not exist in this scope, or the
	// optional expected version was stale. One scope-bound read distinguishes
	// them without revealing another scope's row.
	_, found, err := scanSession(s.pool.pool.QueryRow(ctx, getSessionSQL, pgtype.UUID{Bytes: raw, Valid: true}, string(scope)))
	if err != nil {
		return sessioninput.TitleUpdateResult{}, err
	}
	if !found {
		return sessioninput.TitleUpdateResult{}, nil
	}
	return sessioninput.TitleUpdateResult{Found: true, VersionMismatch: true}, nil
}

// newSessionEntry renders one scanned session row.
func newSessionEntry(sessionID pgtype.UUID, createdAt time.Time, title, source string, version int, updatedAt time.Time) sessioninput.SessionEntry {
	return sessioninput.SessionEntry{
		Session:        sessionRefFromUUID(sessionID),
		Title:          title,
		TitleSource:    sessioninput.TitleSource(source),
		TitleVersion:   version,
		TitleUpdatedAt: updatedAt,
		CreatedAt:      createdAt,
	}
}

// scanSession scans one sessionColumns row. A missing row is (found=false, nil),
// never an error.
func scanSession(row pgx.Row) (sessioninput.SessionEntry, bool, error) {
	var sessionID pgtype.UUID
	var createdAt time.Time
	var title string
	var source string
	var version int
	var updatedAt time.Time
	err := row.Scan(&sessionID, &createdAt, &title, &source, &version, &updatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return sessioninput.SessionEntry{}, false, nil
	}
	if err != nil {
		return sessioninput.SessionEntry{}, false, classifyStoreErr(err)
	}
	return newSessionEntry(sessionID, createdAt, title, source, version, updatedAt), true, nil
}

// storeTx implements sessioninput.Tx inside Store.Tx.
type storeTx struct {
	tx pgx.Tx
}

// FindBinding implements sessioninput.Tx.FindBinding.
func (tx *storeTx) FindBinding(ctx context.Context, id sessioninput.Identity) (bool, sessioninput.Receipt, error) {
	row, found, err := findOne(ctx, tx.tx, encodeIdentity(id))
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
//
// Concurrency: the first INSERT claims the full four-tuple identity through the
// existing v1 unique index on agent.sessions(original_operation_id). A loser
// (duplicate identity) gets zero rows from ON CONFLICT DO NOTHING and returns
// sessioninput.ErrIdentityExists; the surrounding transaction rolls back, so
// neither an orphan session nor an orphan input can remain.
func (tx *storeTx) CreateSession(ctx context.Context, id sessioninput.Identity, binding sessioninput.ContentBinding, acceptedAt time.Time) (sessioninput.Receipt, error) {
	raw, err := newUUIDv4()
	if err != nil {
		return sessioninput.Receipt{}, fmt.Errorf("pgstore: generate session id: %w", err)
	}
	// The first input deterministically names its new session: the title is
	// derived from the admitted body with no model call, falling back to the
	// server-generated form when the body carries no usable line. Either way the
	// source is auto, because this path (not a user rename) set the title.
	title := sessioninput.AutoTitleFromInput(binding.Content.Text)
	if title == "" {
		title = sessionTitle(raw)
	}
	// Normalize to UTC microsecond precision so the stored value and the
	// returned receipt are byte-for-byte reproducible: timestamptz has
	// microsecond precision, and a concurrent loser re-reads the stored value.
	acceptedAt = acceptedAt.UTC().Truncate(time.Microsecond)

	var sessionID pgtype.UUID
	var createdAt time.Time
	err = tx.tx.QueryRow(ctx, insertSessionSQL,
		pgtype.UUID{Bytes: raw, Valid: true},
		encodeIdentity(id),
		string(id.Scope),
		title,
		string(sessioninput.TitleSourceAuto),
	).Scan(&sessionID, &createdAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return sessioninput.Receipt{}, fmt.Errorf("%w: %s", sessioninput.ErrIdentityExists, id)
	}
	if err != nil {
		return sessioninput.Receipt{}, classifyStoreErr(err)
	}

	if err := tx.insertInput(ctx, id, "new_session", sessionID, binding, acceptedAt); err != nil {
		return sessioninput.Receipt{}, err
	}

	return sessioninput.Receipt{
		Identity:         id,
		Binding:          binding,
		Session:          sessionRefFromUUID(sessionID),
		SessionTitle:     title,
		SessionCreatedAt: createdAt,
		AcceptedAt:       acceptedAt,
	}, nil
}

// BindSession implements sessioninput.Tx.BindSession. The referenced session
// must already exist (the caller verifies it with SessionExists first); it is
// not created here. The session facts carried by the receipt are read inside the
// same transaction.
func (tx *storeTx) BindSession(ctx context.Context, id sessioninput.Identity, session sessioninput.SessionRef, binding sessioninput.ContentBinding, acceptedAt time.Time) (sessioninput.Receipt, error) {
	raw, err := parseSessionID(session)
	if err != nil {
		return sessioninput.Receipt{}, fmt.Errorf("pgstore: invalid session reference: %w", err)
	}
	// Normalize to UTC microsecond precision (see CreateSession).
	acceptedAt = acceptedAt.UTC().Truncate(time.Microsecond)

	var title string
	var sessionCreatedAt time.Time
	if err := tx.tx.QueryRow(ctx, sessionFactsSQL, pgtype.UUID{Bytes: raw, Valid: true}).Scan(&title, &sessionCreatedAt); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return sessioninput.Receipt{}, fmt.Errorf("pgstore: bind to missing session %s", session)
		}
		return sessioninput.Receipt{}, classifyStoreErr(err)
	}

	if err := tx.insertInput(ctx, id, "existing", pgtype.UUID{Bytes: raw, Valid: true}, binding, acceptedAt); err != nil {
		return sessioninput.Receipt{}, err
	}

	return sessioninput.Receipt{
		Identity:         id,
		Binding:          binding,
		Session:          session,
		SessionTitle:     title,
		SessionCreatedAt: sessionCreatedAt,
		AcceptedAt:       acceptedAt,
	}, nil
}

// SessionExists implements sessioninput.Tx.SessionExists as a single boolean:
// true only when the session exists and its recorded owner scope equals scope.
// "does not exist" and "exists but belongs to another scope" are both false, so
// an unauthorized caller cannot distinguish them.
//
// The owner scope is recovered by decoding the four-tuple stored in the
// session's original_operation_id. A session row whose original_operation_id
// is not a decodable four-tuple (for example a pre-v2 row) is reported as false
// because its scope cannot be attributed to this module.
func (tx *storeTx) SessionExists(ctx context.Context, session sessioninput.SessionRef, scope sessioninput.Scope) (bool, error) {
	raw, err := parseSessionID(session)
	if err != nil {
		return false, nil
	}

	var originalOperationID string
	err = tx.tx.QueryRow(ctx, sessionExistsSQL, pgtype.UUID{Bytes: raw, Valid: true}).Scan(&originalOperationID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, classifyStoreErr(err)
	}

	owner, err := decodeIdentity(originalOperationID)
	if err != nil {
		return false, nil
	}
	return owner.Scope == scope, nil
}

// insertInput writes the agent.inputs row for id. It is shared by the new and
// existing branches; intent names the branch. The input row is the durable form
// of the original receipt and is always written in the same transaction as the
// session association.
func (tx *storeTx) insertInput(ctx context.Context, id sessioninput.Identity, intent string, sessionID pgtype.UUID, binding sessioninput.ContentBinding, acceptedAt time.Time) error {
	var contentText, contentRef pgtype.Text
	switch binding.Content.Kind {
	case sessioninput.ContentKindBody:
		contentText = pgtype.Text{String: binding.Content.Text, Valid: true}
	case sessioninput.ContentKindReference:
		contentRef = pgtype.Text{String: string(binding.Content.Ref), Valid: true}
	}

	tag, err := tx.tx.Exec(ctx, insertInputSQL,
		encodeIdentity(id),
		intent,
		sessionID,
		int16(binding.Premise.Shape),
		string(binding.Premise.Basis),
		int16(binding.Content.Kind),
		contentText,
		contentRef,
		acceptedAt,
	)
	if err != nil {
		return classifyStoreErr(err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: %s", sessioninput.ErrIdentityExists, id)
	}
	return nil
}

// inputRow is the scanned form of one agent.inputs row. It is the durable
// encoding of a Receipt; inputRow.receipt is the read-back reconstruction.
type inputRow struct {
	originalOperationID string
	intent              string
	sessionID           pgtype.UUID
	premiseShape        int16
	premiseBasis        string
	contentKind         int16
	contentText         pgtype.Text
	contentRef          pgtype.Text
	acceptedAt          time.Time
	expiredAt           pgtype.Timestamptz
	sessionTitle        string
	sessionCreatedAt    time.Time
}

// findOne reads one agent.inputs row together with its session facts by its
// encoded identity.
func findOne(ctx context.Context, q dbtx, enc string) (inputRow, bool, error) {
	var row inputRow
	err := q.QueryRow(ctx, findInputSQL, enc).Scan(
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
	if errors.Is(err, pgx.ErrNoRows) {
		return inputRow{}, false, nil
	}
	if err != nil {
		return inputRow{}, false, classifyStoreErr(err)
	}
	return row, true, nil
}

// receipt reconstructs the original Receipt from a stored row. The target is
// recovered from intent plus the result association: new_session means
// Target{New:true}; existing means Target{Session: <session_id>} (the target S1
// and the result association are the same value by the Store contract).
func (r inputRow) receipt() (sessioninput.Receipt, error) {
	id, err := decodeIdentity(r.originalOperationID)
	if err != nil {
		return sessioninput.Receipt{}, err
	}
	target, err := targetFromIntent(r.intent, r.sessionID)
	if err != nil {
		return sessioninput.Receipt{}, err
	}
	if sessioninput.PremiseShape(r.premiseShape) != sessioninput.PremiseShapeFrozenBasis || r.premiseBasis == "" {
		return sessioninput.Receipt{}, fmt.Errorf("pgstore: invalid premise in stored input row")
	}
	content, ok := contentFromRow(r.contentKind, r.contentText, r.contentRef)
	if !ok {
		return sessioninput.Receipt{}, fmt.Errorf("pgstore: invalid content in stored input row")
	}

	var expiredAt time.Time
	if r.expiredAt.Valid {
		expiredAt = r.expiredAt.Time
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
		Session:          sessionRefFromUUID(r.sessionID),
		SessionTitle:     r.sessionTitle,
		SessionCreatedAt: r.sessionCreatedAt,
		AcceptedAt:       r.acceptedAt,
		ExpiredAt:        expiredAt,
	}, nil
}

func targetFromIntent(intent string, sessionID pgtype.UUID) (sessioninput.Target, error) {
	switch intent {
	case "new_session":
		return sessioninput.NewSessionTarget(), nil
	case "existing":
		if !sessionID.Valid {
			return sessioninput.Target{}, errors.New("pgstore: existing intent with null session id")
		}
		return sessioninput.Target{Session: sessionRefFromUUID(sessionID)}, nil
	default:
		return sessioninput.Target{}, fmt.Errorf("pgstore: unknown intent %q", intent)
	}
}

func contentFromRow(kind int16, text, ref pgtype.Text) (sessioninput.Content, bool) {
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

// classifyCreateError maps a single-statement create error to exactly one
// outcome class. A server answer or a connection failure that is safe to retry
// is a deterministic "not created"; any other transport failure may have
// reached the server and is reported as indeterminate so the caller never
// treats "unknown" as "not created".
func classifyCreateError(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return classifyStoreErr(err)
	}
	if pgconn.SafeToRetry(err) {
		return fmt.Errorf("%w: %v", ErrConnect, err)
	}
	return fmt.Errorf("%w: create session outcome unknown: %v", sessioninput.ErrIndeterminate, err)
}

// classifyCommitError maps a Commit error to exactly one outcome class.
//
// The only indeterminate class is "the commit was sent and its acknowledgement
// was lost": a transport/context error with no server answer and no proof that
// the commit never reached the server. Every other class is a deterministic
// "not committed", including server-reported errors and local transaction
// state errors.
func classifyCommitError(err error) error {
	// Local transaction state is already definite: the transaction was closed
	// before commit, or the server answered the commit with a rollback.
	if errors.Is(err, pgx.ErrTxClosed) || errors.Is(err, pgx.ErrTxCommitRollback) {
		return fmt.Errorf("pgstore: commit not attempted or rolled back (deterministic): %w", err)
	}

	// Defensive classification: under the current schema these PgError codes are
	// normally unreachable at the commit point — constraints are not deferrable
	// and permission is checked at statement time. They are kept (not assumed to
	// "never happen") so that schema evolution or future deferrable constraints
	// still classify a server-reported failure as a deterministic "not committed"
	// rather than an indeterminate outcome.
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "40001": // serialization_failure: definite rollback, retryable
			return fmt.Errorf("pgstore: commit serialization failure (not committed): %w", err)
		case "23505": // unique_violation: identity admitted by a concurrent transaction
			return fmt.Errorf("%w: %v", sessioninput.ErrIdentityExists, err)
		case "23514": // check_violation
			return fmt.Errorf("pgstore: commit constraint violation (not committed): %w", err)
		case "42501": // insufficient_privilege
			return fmt.Errorf("%w: %v", ErrPermissionDenied, err)
		default:
			return fmt.Errorf("pgstore: commit rejected by server (not committed): %w", err)
		}
	}

	// No PgError and no local state error. If pgconn guarantees the commit was
	// never sent, the outcome is a deterministic connection failure; otherwise
	// the commit may or may not have become durable and is indeterminate.
	if pgconn.SafeToRetry(err) {
		return fmt.Errorf("%w: commit did not reach server: %v", ErrConnect, err)
	}
	return fmt.Errorf("%w: commit outcome unknown: %v", sessioninput.ErrIndeterminate, err)
}

// classifyStoreErr maps database errors surfaced during Store statements to the
// package's error identities. It never produces sessioninput.ErrIndeterminate:
// only Store.Tx's commit point can be indeterminate. Every error classified
// here is a deterministic failure (the transaction is not committed).
func classifyStoreErr(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch {
		case pgErr.Code == "23505": // unique_violation (defensive; ON CONFLICT usually handles it)
			return fmt.Errorf("%w: %v", sessioninput.ErrIdentityExists, err)
		case pgErr.Code == "42501": // insufficient_privilege
			return fmt.Errorf("%w: %v", ErrPermissionDenied, err)
		case pgErr.Code == "42P01", pgErr.Code == "3F000": // undefined_table, invalid_schema_name
			return fmt.Errorf("%w: %v", ErrNotMigrated, err)
		case strings.HasPrefix(pgErr.Code, "08"), // connection exception class
			pgErr.Code == "57P01", pgErr.Code == "57P02", pgErr.Code == "57P03": // admin/crash shutdown, cannot_connect_now
			return fmt.Errorf("%w: %v", ErrConnect, err)
		}
	}
	return fmt.Errorf("pgstore: %w", err)
}
