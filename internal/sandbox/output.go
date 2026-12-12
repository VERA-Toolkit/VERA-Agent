// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"sync"
)

// collector captures one output stream up to a byte cap. It always drains what
// it is given: the podman client blocks when its stream stops being read, so a
// cap must never stop the reader (spike §0 pitfall 2). Bytes beyond the cap are
// counted and discarded, the stream is marked truncated, and capped is closed
// once so the backend can stop the container that produced them.
type collector struct {
	mu      sync.Mutex
	cap     int64
	text    []byte
	seen    int64
	capped  chan struct{}
	capOnce sync.Once
}

func newCollector(capBytes int64) *collector {
	return &collector{cap: capBytes, capped: make(chan struct{})}
}

// Write implements io.Writer. It never returns an error: output overflow is a
// reported fact, not a write failure.
func (c *collector) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seen += int64(len(p))
	room := c.cap - int64(len(c.text))
	if room > 0 {
		if int64(len(p)) <= room {
			c.text = append(c.text, p...)
		} else {
			c.text = append(c.text, p[:room]...)
		}
	}
	if int64(len(c.text)) >= c.cap && int64(len(c.text)) < c.seen {
		c.capOnce.Do(func() { close(c.capped) })
	}
	return len(p), nil
}

// Capped is closed once the stream produced more bytes than the cap.
func (c *collector) Capped() <-chan struct{} { return c.capped }

// Stream returns the captured stream fact. It is called after the client has
// exited, so no write can race it.
func (c *collector) Stream() Stream {
	c.mu.Lock()
	defer c.mu.Unlock()
	return Stream{
		Text:      append([]byte(nil), c.text...),
		Bytes:     int64(len(c.text)),
		BytesSeen: c.seen,
		Truncated: c.seen > int64(len(c.text)),
	}
}
