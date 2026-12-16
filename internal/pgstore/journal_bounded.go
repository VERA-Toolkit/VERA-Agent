// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

// FactsPage returns one bounded page of at most limit committed facts after
// seq after in seq order. It first reads only fact metadata (including
// octet_length of the payload/evidence computed by PostgreSQL, without
// transferring the payload): a page whose payload/evidence bytes exceed
// maxBytes fails with journal.ErrTooLarge before any oversized payload text is
// fetched. The extra limit+1 metadata row only detects that more facts exist.
func (s *JournalStore) FactsPage(ctx context.Context, stream journal.StreamRef, after int64, limit int, maxBytes int64) ([]journal.Fact, bool, error) {
	if err := s.requireConnected(); err != nil {
		return nil, false, err
	}
	if after < 0 || limit <= 0 || maxBytes <= 0 {
		return nil, false, fmt.Errorf("%w: after must be >= 0, limit and max bytes must be positive", journal.ErrInvalid)
	}
	if limit > 512 {
		limit = 512
	}
	if err := s.requireStream(ctx, stream); err != nil {
		return nil, false, err
	}
	metas, more, err := s.factPageMeta(ctx, stream.ID, after, limit, maxBytes)
	if err != nil {
		return nil, false, err
	}
	if len(metas) == 0 {
		return nil, more, nil
	}
	seqs := make([]int64, len(metas))
	for i, meta := range metas {
		seqs[i] = meta.seq
	}
	facts, err := s.factPagePayloads(ctx, stream.ID, seqs)
	if err != nil {
		return nil, false, err
	}
	if len(facts) != len(metas) {
		return nil, false, fmt.Errorf("%w: bounded fact page changed while reading", journal.ErrStore)
	}
	return facts, more, nil
}

type factPageMeta struct {
	seq         int64
	factID      string
	kind        string
	at          time.Time
	payloadSize int64
	evidenceLen int64
}

func (s *JournalStore) factPageMeta(ctx context.Context, streamID string, after int64, limit int, maxBytes int64) ([]factPageMeta, bool, error) {
	rows, err := s.pool.pool.Query(ctx, `SELECT seq, fact_id, kind, at,
			octet_length(payload::text), octet_length(evidence::text)
		FROM agent.journal_facts WHERE stream_id = $1::uuid AND seq > $2
		ORDER BY seq ASC LIMIT $3`, streamID, after, limit+1)
	if err != nil {
		return nil, false, fmt.Errorf("%w: read bounded fact metadata: %w", journal.ErrStore, err)
	}
	defer rows.Close()
	var metas []factPageMeta
	for rows.Next() {
		var meta factPageMeta
		if err := rows.Scan(&meta.seq, &meta.factID, &meta.kind, &meta.at, &meta.payloadSize, &meta.evidenceLen); err != nil {
			return nil, false, fmt.Errorf("%w: scan bounded fact metadata: %w", journal.ErrStore, err)
		}
		metas = append(metas, meta)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("%w: read bounded fact metadata: %w", journal.ErrStore, err)
	}
	more := len(metas) > limit
	if more {
		metas = metas[:limit]
	}
	var total int64
	for _, meta := range metas {
		total += meta.payloadSize + meta.evidenceLen
		if total > maxBytes {
			return nil, false, journal.ErrTooLarge
		}
	}
	return metas, more, nil
}

func (s *JournalStore) factPagePayloads(ctx context.Context, streamID string, seqs []int64) ([]journal.Fact, error) {
	rows, err := s.pool.pool.Query(ctx, `SELECT seq, fact_id, kind, at, payload::text, evidence::text
		FROM agent.journal_facts WHERE stream_id = $1::uuid AND seq = ANY($2::bigint[])
		ORDER BY seq ASC`, streamID, seqs)
	if err != nil {
		return nil, fmt.Errorf("%w: read bounded facts: %w", journal.ErrStore, err)
	}
	defer rows.Close()
	out := make([]journal.Fact, 0, len(seqs))
	for rows.Next() {
		var (
			fact              journal.Fact
			kind, payloadText string
			evidenceText      string
		)
		if err := rows.Scan(&fact.Seq, &fact.FactID, &kind, &fact.At, &payloadText, &evidenceText); err != nil {
			return nil, fmt.Errorf("%w: scan bounded fact: %w", journal.ErrStore, err)
		}
		fact.Kind = journal.FactKind(kind)
		fact.Payload = json.RawMessage(payloadText)
		if evidenceText != "" {
			if err := json.Unmarshal([]byte(evidenceText), &fact.Evidence); err != nil {
				return nil, fmt.Errorf("%w: decode bounded evidence: %w", journal.ErrStore, err)
			}
		}
		out = append(out, fact)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("%w: read bounded facts: %w", journal.ErrStore, err)
	}
	return out, nil
}
