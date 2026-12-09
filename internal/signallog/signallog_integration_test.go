// SPDX-License-Identifier: Apache-2.0

package signallog

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
)

const testDSNEnv = "VERA_TEST_PG_DSN"

// testDSN skips with an explicit reason when the PostgreSQL test DSN is absent.
// A green run without it proves nothing about real database behavior.
func testDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv(testDSNEnv)
	if dsn == "" {
		t.Skipf("SKIP (PostgreSQL signallog integration): %s is not set; real signal_log behavior is NOT verified by this run", testDSNEnv)
	}
	return dsn
}

// migrateSchema applies the real Agent migration chain twice (idempotence is
// part of AC1) and verifies the readiness check accepts the current version.
func migrateSchema(t *testing.T, dsn string) {
	t.Helper()
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		p, err := pgstore.NewPool(dsn)
		if err != nil {
			t.Fatalf("NewPool: %v", err)
		}
		if err := p.Connect(ctx); err != nil {
			p.Close()
			t.Fatalf("Connect: %v", err)
		}
		if err := p.Migrate(ctx); err != nil {
			p.Close()
			t.Fatalf("Migrate (pass %d): %v", i+1, err)
		}
		if err := p.Check(ctx); err != nil {
			p.Close()
			t.Fatalf("Check after migrate: %v", err)
		}
		p.Close()
	}
}

// setup migrates and ensures the current/next month partitions, then returns a
// pool the writer and the assertions share.
func setup(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := testDSN(t)
	migrateSchema(t, dsn)

	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("pgxpool.New: %v", err)
	}
	t.Cleanup(pool.Close)

	months, err := EnsurePartitions(ctx, pool, time.Now())
	if err != nil {
		t.Fatalf("EnsurePartitions: %v", err)
	}
	if len(months) != 2 {
		t.Fatalf("EnsurePartitions returned %d months; want 2", len(months))
	}
	// A second run is the idempotence assertion of the maintenance entry point.
	if _, err := EnsurePartitions(ctx, pool, time.Now()); err != nil {
		t.Fatalf("EnsurePartitions (second run): %v", err)
	}
	return pool
}

func newSignal(t *testing.T, trace UUID, at time.Time) Signal {
	t.Helper()
	id, err := NewUUID()
	if err != nil {
		t.Fatalf("NewUUID: %v", err)
	}
	return Signal{
		SignalID:    id,
		TraceID:     trace,
		ChannelType: "agent",
		Source:      "vera-agent",
		Destination: "vera-router",
		Topic:       "turn",
		Priority:    PriorityP1,
		Timestamp:   at,
		Payload:     []byte(`{"status":"ok","length":4}`),
	}
}

func appendSignal(t *testing.T, w *Writer, trace UUID, at time.Time) Stored {
	t.Helper()
	stored, err := w.Append(context.Background(), newSignal(t, trace, at))
	if err != nil {
		t.Fatalf("Append: %v", err)
	}
	return stored
}

func freshTrace(t *testing.T) UUID {
	t.Helper()
	trace, err := NewUUID()
	if err != nil {
		t.Fatalf("NewUUID: %v", err)
	}
	return trace
}

// TestSignalLogMigrationShape asserts the real migrated schema: the parent is a
// partitioned table with exactly the doc19 §二 columns in order and the four
// doc19 indexes.
func TestSignalLogMigrationShape(t *testing.T) {
	pool := setup(t)
	ctx := context.Background()

	var relkind string
	if err := pool.QueryRow(ctx, `SELECT c.relkind FROM pg_class c
		JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = 'signal' AND c.relname = 'signal_log'`).Scan(&relkind); err != nil {
		t.Fatalf("read signal.signal_log relkind: %v", err)
	}
	if relkind != "p" {
		t.Fatalf("signal.signal_log relkind = %q; want \"p\" (partitioned table)", relkind)
	}

	rows, err := pool.Query(ctx, `SELECT column_name FROM information_schema.columns
		WHERE table_schema = 'signal' AND table_name = 'signal_log'
		ORDER BY ordinal_position`)
	if err != nil {
		t.Fatalf("read columns: %v", err)
	}
	defer rows.Close()
	var columns []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatalf("scan column: %v", err)
		}
		columns = append(columns, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate columns: %v", err)
	}
	want := []string{
		"signal_id", "trace_id", "parent_signal_id", "trace_seq",
		"channel_type", "source", "destination", "topic", "priority", "timestamp",
		"payload", "prev_hash", "curr_hash", "created_at",
	}
	if len(columns) != len(want) {
		t.Fatalf("signal.signal_log columns = %v; want %v", columns, want)
	}
	for i := range want {
		if columns[i] != want[i] {
			t.Fatalf("signal.signal_log columns = %v; want %v", columns, want)
		}
	}

	indexRows, err := pool.Query(ctx, `SELECT indexname FROM pg_indexes
		WHERE schemaname = 'signal' AND tablename = 'signal_log'`)
	if err != nil {
		t.Fatalf("read indexes: %v", err)
	}
	defer indexRows.Close()
	indexes := map[string]bool{}
	for indexRows.Next() {
		var name string
		if err := indexRows.Scan(&name); err != nil {
			t.Fatalf("scan index: %v", err)
		}
		indexes[name] = true
	}
	for _, want := range []string{"idx_signal_log_source", "idx_signal_log_ts", "idx_signal_log_channel", "idx_signal_log_trace"} {
		if !indexes[want] {
			t.Fatalf("missing doc19 index %q; got %v", want, indexes)
		}
	}
}

func TestAppendWritesTheAuditRow(t *testing.T) {
	pool := setup(t)
	w := NewWriter(pool)
	ctx := context.Background()

	trace := freshTrace(t)
	at := time.Now().UTC().Truncate(time.Microsecond)
	stored := appendSignal(t, w, trace, at)
	if stored.TraceSeq != 1 {
		t.Fatalf("first trace_seq = %d; want 1", stored.TraceSeq)
	}
	if len(stored.CurrHash) != 32 {
		t.Fatalf("curr_hash length = %d; want 32", len(stored.CurrHash))
	}
	if stored.PrevHash != nil && len(stored.PrevHash) != 32 {
		t.Fatalf("prev_hash length = %d; want 0 or 32", len(stored.PrevHash))
	}

	var (
		traceSeq    int32
		channelType string
		source      string
		destination string
		topic       string
		priority    string
		payload     []byte
		prevHash    []byte
		currHash    []byte
		createdAt   time.Time
		rowAt       time.Time
	)
	err := pool.QueryRow(ctx, `SELECT trace_seq, channel_type, source, destination, topic,
			priority, payload, prev_hash, curr_hash, created_at, timestamp
		FROM signal.signal_log WHERE signal_id = $1`,
		pgtype.UUID{Bytes: [16]byte(stored.SignalID), Valid: true},
	).Scan(&traceSeq, &channelType, &source, &destination, &topic, &priority, &payload, &prevHash, &currHash, &createdAt, &rowAt)
	if err != nil {
		t.Fatalf("read appended row: %v", err)
	}
	if traceSeq != 1 || channelType != "agent" || source != "vera-agent" ||
		destination != "vera-router" || topic != "turn" || priority != PriorityP1 {
		t.Fatalf("row fields = seq %d, channel %q, source %q, destination %q, topic %q, priority %q",
			traceSeq, channelType, source, destination, topic, priority)
	}
	if string(payload) != `{"status":"ok","length":4}` {
		t.Fatalf("payload = %q", payload)
	}
	if !bytes.Equal(currHash, stored.CurrHash) {
		t.Fatalf("stored curr_hash = %x; returned %x", currHash, stored.CurrHash)
	}
	if !bytes.Equal(prevHash, stored.PrevHash) {
		t.Fatalf("stored prev_hash = %x; returned %x", prevHash, stored.PrevHash)
	}
	if !rowAt.Equal(at) {
		t.Fatalf("stored timestamp = %s; want %s", rowAt, at)
	}
	if !createdAt.Equal(stored.CreatedAt) {
		t.Fatalf("stored created_at = %s; returned %s", createdAt, stored.CreatedAt)
	}
}

func TestTraceSeqStartsAtOneAndIncreasesPerTrace(t *testing.T) {
	pool := setup(t)
	w := NewWriter(pool)
	at := time.Now().UTC()

	trace := freshTrace(t)
	for want := int32(1); want <= 4; want++ {
		stored := appendSignal(t, w, trace, at.Add(time.Duration(want)*time.Second))
		if stored.TraceSeq != want {
			t.Fatalf("trace_seq = %d; want %d", stored.TraceSeq, want)
		}
	}
	// A different trace starts again at 1.
	other := appendSignal(t, w, freshTrace(t), at)
	if other.TraceSeq != 1 {
		t.Fatalf("other trace first trace_seq = %d; want 1", other.TraceSeq)
	}

	rows, err := pool.Query(context.Background(), `SELECT trace_seq FROM signal.signal_log
		WHERE trace_id = $1 ORDER BY trace_seq`, pgtype.UUID{Bytes: [16]byte(trace), Valid: true})
	if err != nil {
		t.Fatalf("read trace seqs: %v", err)
	}
	defer rows.Close()
	var got []int32
	for rows.Next() {
		var seq int32
		if err := rows.Scan(&seq); err != nil {
			t.Fatalf("scan trace_seq: %v", err)
		}
		got = append(got, seq)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate trace seqs: %v", err)
	}
	if fmt.Sprint(got) != "[1 2 3 4]" {
		t.Fatalf("trace sequences = %v; want [1 2 3 4]", got)
	}
}

// TestConcurrentAppendsDoNotReuseTraceSeq is the AC2 concurrency assertion: the
// writer must assign 1..N with no duplicates when N appends of the same trace
// race.
func TestConcurrentAppendsDoNotReuseTraceSeq(t *testing.T) {
	pool := setup(t)
	w := NewWriter(pool)
	ctx := context.Background()
	at := time.Now().UTC()

	const appends = 16
	trace := freshTrace(t)
	// Build every envelope before spawning goroutines: test helpers must not
	// call t.Fatalf off the test goroutine.
	signals := make([]Signal, appends)
	for i := range signals {
		signals[i] = newSignal(t, trace, at.Add(time.Duration(i)*time.Second))
	}
	seqs := make(chan int32, appends)
	errs := make(chan error, appends)
	var wg sync.WaitGroup
	for i := 0; i < appends; i++ {
		wg.Add(1)
		go func(sig Signal) {
			defer wg.Done()
			stored, err := w.Append(ctx, sig)
			if err != nil {
				errs <- err
				return
			}
			seqs <- stored.TraceSeq
		}(signals[i])
	}
	wg.Wait()
	close(seqs)
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent Append: %v", err)
	}

	got := map[int32]bool{}
	for seq := range seqs {
		if seq < 1 || seq > appends {
			t.Fatalf("trace_seq %d outside 1..%d", seq, appends)
		}
		if got[seq] {
			t.Fatalf("trace_seq %d assigned twice", seq)
		}
		got[seq] = true
	}
	if len(got) != appends {
		t.Fatalf("assigned %d distinct trace_seq values; want %d", len(got), appends)
	}
	for want := int32(1); want <= appends; want++ {
		if !got[want] {
			t.Fatalf("trace_seq %d was never assigned; got %v", want, got)
		}
	}
	verifyChain(t, pool)
}

// chainRow is one persisted link read back for verification.
type chainRow struct {
	signalID  UUID
	traceSeq  int32
	timestamp time.Time
	payload   []byte
	prevHash  []byte
	currHash  []byte
}

func readChain(t *testing.T, pool *pgxpool.Pool) []chainRow {
	t.Helper()
	rows, err := pool.Query(context.Background(), `SELECT signal_id, trace_seq, timestamp, payload, prev_hash, curr_hash
		FROM signal.signal_log ORDER BY created_at ASC, signal_id ASC`)
	if err != nil {
		t.Fatalf("read chain: %v", err)
	}
	defer rows.Close()
	var chain []chainRow
	for rows.Next() {
		var (
			id      pgtype.UUID
			row     chainRow
			payload []byte
			prev    []byte
			curr    []byte
		)
		if err := rows.Scan(&id, &row.traceSeq, &row.timestamp, &payload, &prev, &curr); err != nil {
			t.Fatalf("scan chain row: %v", err)
		}
		row.signalID = UUID(id.Bytes)
		row.payload = payload
		row.prevHash = prev
		row.currHash = curr
		chain = append(chain, row)
	}
	if err := rows.Err(); err != nil {
		t.Fatalf("iterate chain: %v", err)
	}
	return chain
}

// verifyChain recomputes every stored link with ChainHash and then checks that
// an in-memory mutation of one payload no longer matches the stored hash. It
// never mutates the table: the chain is append-only and shared by the package's
// tests.
func verifyChain(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	chain := readChain(t, pool)
	if len(chain) == 0 {
		t.Fatal("chain is empty")
	}
	var prev []byte
	for i, row := range chain {
		if !bytes.Equal(row.prevHash, prev) {
			t.Fatalf("row %d prev_hash = %x; want %x", i, row.prevHash, prev)
		}
		want := ChainHash(row.signalID, row.timestamp, row.payload, prev)
		if !bytes.Equal(row.currHash, want[:]) {
			t.Fatalf("row %d curr_hash = %x; recomputed %x", i, row.currHash, want)
		}
		prev = row.currHash
	}

	last := chain[len(chain)-1]
	tampered := append([]byte(nil), last.payload...)
	tampered[0] ^= 0xff
	recomputed := ChainHash(last.signalID, last.timestamp, tampered, last.prevHash)
	if bytes.Equal(recomputed[:], last.currHash) {
		t.Fatal("tampered payload recomputed to the stored curr_hash; tampering would go undetected")
	}
}

func TestChainIsRecomputableAndTamperEvident(t *testing.T) {
	pool := setup(t)
	w := NewWriter(pool)
	at := time.Now().UTC()

	before := len(readChain(t, pool))
	trace := freshTrace(t)
	for i := 0; i < 3; i++ {
		appendSignal(t, w, trace, at.Add(time.Duration(i)*time.Second))
	}
	after := len(readChain(t, pool))
	if after < before+3 {
		t.Fatalf("chain grew by %d rows; want at least 3", after-before)
	}
	verifyChain(t, pool)
}

func TestPartitionRoutingBySignalTimestamp(t *testing.T) {
	pool := setup(t)
	w := NewWriter(pool)
	now := time.Now().UTC()
	trace := freshTrace(t)

	current := appendSignal(t, w, trace, now)
	nextMonth := appendSignal(t, w, trace, MonthOf(now).Next().Start().Add(2*time.Hour))

	for _, tc := range []struct {
		name   string
		stored Stored
		want   Month
	}{
		{"current", current, MonthOf(now)},
		{"next", nextMonth, MonthOf(now).Next()},
	} {
		var qualified string
		err := pool.QueryRow(context.Background(),
			`SELECT tableoid::regclass::text FROM signal.signal_log WHERE signal_id = $1`,
			pgtype.UUID{Bytes: [16]byte(tc.stored.SignalID), Valid: true}).Scan(&qualified)
		if err != nil {
			t.Fatalf("%s: read tableoid: %v", tc.name, err)
		}
		want := "signal." + tc.want.Name()
		if qualified != want {
			t.Fatalf("%s: row landed in %q; want %q", tc.name, qualified, want)
		}
	}
}

// TestMissingPartitionIsAnExplicitError asserts the failure mode required by the
// bootstrap carry: a timestamp outside every partition fails loudly and the
// chain is not advanced.
func TestMissingPartitionIsAnExplicitError(t *testing.T) {
	pool := setup(t)
	w := NewWriter(pool)
	ctx := context.Background()

	before := tailOf(t, pool)
	// Two years out is beyond the created current/next month window and is not
	// recreated implicitly.
	sig := newSignal(t, freshTrace(t), time.Now().UTC().AddDate(2, 0, 0))
	if _, err := w.Append(ctx, sig); !errors.Is(err, ErrNoPartition) {
		t.Fatalf("Append outside partitions = %v; want ErrNoPartition", err)
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM signal.signal_log WHERE signal_id = $1`,
		pgtype.UUID{Bytes: [16]byte(sig.SignalID), Valid: true}).Scan(&count); err != nil {
		t.Fatalf("count rejected signal: %v", err)
	}
	if count != 0 {
		t.Fatalf("rejected signal has %d rows; want 0", count)
	}
	if after := tailOf(t, pool); after != before {
		t.Fatalf("chain tail moved from %x to %x after a rejected append", before, after)
	}
}

// TestDuplicateSignalIsRefused keeps the signal_id idempotence meaning: the same
// envelope is never appended twice and the chain does not grow.
func TestDuplicateSignalIsRefused(t *testing.T) {
	pool := setup(t)
	w := NewWriter(pool)
	ctx := context.Background()
	sig := newSignal(t, freshTrace(t), time.Now().UTC())

	first, err := w.Append(ctx, sig)
	if err != nil {
		t.Fatalf("first Append: %v", err)
	}
	before := tailOf(t, pool)
	if _, err := w.Append(ctx, sig); !errors.Is(err, ErrDuplicateSignal) {
		t.Fatalf("duplicate Append = %v; want ErrDuplicateSignal", err)
	}
	if after := tailOf(t, pool); after != before {
		t.Fatalf("chain tail moved after duplicate: %x -> %x", before, after)
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM signal.signal_log WHERE signal_id = $1`,
		pgtype.UUID{Bytes: [16]byte(first.SignalID), Valid: true}).Scan(&count); err != nil {
		t.Fatalf("count signal: %v", err)
	}
	if count != 1 {
		t.Fatalf("signal rows = %d; want 1", count)
	}
}

// tailOf reads the current chain tail so a rejected append can be proven not to
// have advanced it.
func tailOf(t *testing.T, pool *pgxpool.Pool) string {
	t.Helper()
	var tail []byte
	err := pool.QueryRow(context.Background(),
		`SELECT curr_hash FROM signal.signal_log ORDER BY created_at DESC, signal_id DESC LIMIT 1`).Scan(&tail)
	if errors.Is(err, pgx.ErrNoRows) {
		return ""
	}
	if err != nil {
		t.Fatalf("read chain tail: %v", err)
	}
	return fmt.Sprintf("%x", tail)
}
