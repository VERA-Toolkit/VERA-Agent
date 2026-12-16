// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/journal"
)

// TestJournalPGFactsPageBoundedRead proves the PostgreSQL bounded read seam:
// FactsPage returns at most limit facts with a correct more flag, pages
// reproduce the complete stream, and a page whose payload bytes exceed the
// bound is refused with journal.ErrTooLarge without returning any fact.
func TestJournalPGFactsPageBoundedRead(t *testing.T) {
	p, js, _, fence, scope := ej2Setup(t)
	session := ej2SeedSession(t, p, scope)
	ctx := context.Background()
	at := time.Now().UTC()
	res, err := js.Start(ctx, journal.StartSpec{
		Fence: fence, Scope: scope, SessionID: string(session),
		TurnID: ej1UUID(t), RunID: ej1UUID(t), MessageID: ej1UUID(t),
		RequestOperationID: "bounded-req-" + ej1UUID(t), InputOperationID: "bounded-in-" + ej1UUID(t),
		First: []journal.FactDraft{
			{Kind: journal.FactInputAccepted, At: at, Payload: map[string]any{"kind": "body", "content_length": 4}},
			{Kind: journal.FactRunStarted, At: at},
		},
	})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	ref := journal.StreamRef{Kind: journal.KindRun, ID: res.Stream.ID}
	if _, err := js.Record(ctx, fence, ref, "", journal.FactDraft{
		Kind: journal.FactMessageStarted, At: at, Payload: map[string]any{"message_id": res.Stream.MessageID},
	}); err != nil {
		t.Fatalf("Record(message.started): %v", err)
	}
	const deltaCount = 200
	for batch := 0; batch < 20; batch++ {
		drafts := make([]journal.FactDraft, 0, 10)
		for j := 0; j < 10; j++ {
			drafts = append(drafts, journal.FactDraft{
				Kind: journal.FactMessageDelta, At: at,
				Payload: map[string]any{
					"message_id": res.Stream.MessageID,
					"text":       fmt.Sprintf("%d-%d-%s", batch, j, strings.Repeat("x", 120)),
				},
			})
		}
		if _, err := js.Record(ctx, fence, ref, "", drafts...); err != nil {
			t.Fatalf("Record(delta batch %d): %v", batch, err)
		}
	}
	const totalFacts = 2 + 1 + deltaCount
	full, err := js.Facts(ctx, ref, 0)
	if err != nil || len(full) != totalFacts {
		t.Fatalf("Facts full = %d, %v; want %d", len(full), err, totalFacts)
	}
	// One page respects the limit and reports more.
	page, more, err := js.FactsPage(ctx, ref, 0, 50, 10<<20)
	if err != nil || len(page) != 50 || !more {
		t.Fatalf("FactsPage(limit 50) = len %d more %v err %v; want 50/true/nil", len(page), more, err)
	}
	// Paging through the stream reproduces exactly the full read.
	var paged []journal.Fact
	var after int64
	for {
		chunk, hasMore, err := js.FactsPage(ctx, ref, after, 50, 10<<20)
		if err != nil {
			t.Fatalf("FactsPage(after %d): %v", after, err)
		}
		paged = append(paged, chunk...)
		if !hasMore {
			break
		}
		if len(chunk) == 0 {
			t.Fatalf("FactsPage returned no progress at after=%d", after)
		}
		after = chunk[len(chunk)-1].Seq
	}
	if len(paged) != len(full) {
		t.Fatalf("paged facts = %d; want %d", len(paged), len(full))
	}
	for i := range full {
		if paged[i].Seq != full[i].Seq || paged[i].Kind != full[i].Kind || string(paged[i].Payload) != string(full[i].Payload) {
			t.Fatalf("paged fact %d differs from full read", i)
		}
	}
	// Exact-size page has no more flag.
	lastPage, more, err := js.FactsPage(ctx, ref, 0, totalFacts, 10<<20)
	if err != nil || len(lastPage) != totalFacts || more {
		t.Fatalf("FactsPage(exact total) = len %d more %v err %v; want %d/false/nil", len(lastPage), more, err, totalFacts)
	}
	// Byte bound: the deltas are larger than the bound; the page is refused
	// with ErrTooLarge and no facts are returned.
	small, more, err := js.FactsPage(ctx, ref, 0, 5, 100)
	if !errors.Is(err, journal.ErrTooLarge) || len(small) != 0 || more {
		t.Fatalf("FactsPage(byte bound 100) = len %d more %v err %v; want ErrTooLarge with no facts", len(small), more, err)
	}
}
