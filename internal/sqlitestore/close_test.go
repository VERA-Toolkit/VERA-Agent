// SPDX-License-Identifier: Apache-2.0

package sqlitestore_test

import (
	"context"
	"path/filepath"
	"sync"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sqlitestore"
)

// Close must be safe when several goroutines call it at once, and it must
// report the same result to every caller. The store never clears its database
// handle, so a Close racing with an in-flight request cannot turn a live handle
// into a nil one.
func TestCloseIsConcurrencySafe(t *testing.T) {
	store, err := sqlitestore.Open(filepath.Join(t.TempDir(), "agent.db"))
	if err != nil {
		t.Fatalf("sqlitestore.Open: %v", err)
	}

	const callers = 8
	var wg sync.WaitGroup
	start := make(chan struct{})
	errs := make([]error, callers)
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			errs[i] = store.Close()
		}(i)
	}
	close(start)
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("concurrent Close %d: %v", i, err)
		}
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close after concurrent Close: %v", err)
	}
	if err := store.Check(context.Background()); err == nil {
		t.Fatal("Check on a closed store = nil; want an error")
	}
	if _, _, err := store.Lookup(context.Background(), sessioninput.Identity{}); err == nil {
		t.Fatal("Lookup on a closed store = nil; want an error")
	}
}
