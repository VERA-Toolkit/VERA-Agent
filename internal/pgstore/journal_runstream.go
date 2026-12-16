// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"fmt"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// RunStream resolves the journal run stream of one legacy run id within scope.
// It is the runflow-adapter lookup used by Stop/RequestStop and by the
// journal-backed execution loop when a live entry does not carry the stream id.
func (s *JournalStore) RunStream(ctx context.Context, scope sessioninput.Scope,
	runID runflow.RunID,
) (journal.StreamRef, error) {
	if err := s.requireConnected(); err != nil {
		return journal.StreamRef{}, err
	}
	if err := validateUUID(string(runID)); err != nil {
		return journal.StreamRef{}, fmt.Errorf("%w: run id: %w", journal.ErrInvalid, err)
	}
	rows, err := s.pool.pool.Query(ctx, `SELECT stream_id::text FROM agent.journal_streams
		WHERE kind = 'run' AND scope = $1 AND run_id = $2::uuid ORDER BY created_at ASC, stream_id ASC LIMIT 2`,
		string(scope), string(runID))
	if err != nil {
		return journal.StreamRef{}, fmt.Errorf("%w: read run stream: %w", journal.ErrStore, err)
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return journal.StreamRef{}, fmt.Errorf("%w: scan run stream: %w", journal.ErrStore, err)
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return journal.StreamRef{}, fmt.Errorf("%w: read run stream: %w", journal.ErrStore, err)
	}
	if len(ids) == 0 {
		return journal.StreamRef{}, journal.ErrNotFound
	}
	if len(ids) > 1 {
		return journal.StreamRef{}, fmt.Errorf("%w: more than one journal stream for run %s", journal.ErrConflict, runID)
	}
	return journal.StreamRef{Kind: journal.KindRun, ID: ids[0]}, nil
}
