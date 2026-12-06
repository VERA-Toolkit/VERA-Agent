// SPDX-License-Identifier: Apache-2.0

package m3verify

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"sync"
	"time"
)

const (
	// maxCapturedOutputBytes bounds the retained prefix of one output stream.
	// The full stream length and digest are always recorded.
	maxCapturedOutputBytes = 64 << 10
	// activeProcessPoll bounds one poll interval while waiting for a terminated
	// tree to report zero live processes.
	activeProcessPoll = 10 * time.Millisecond
)

// processSpec is one fully pinned verification invocation. It is host data, not
// model data: the program is absolute, the directory has already been resolved
// inside the candidate worktree and the environment has already been pinned.
type processSpec struct {
	Program string
	Args    []string
	Dir     string
	Env     []string
}

// outputSnapshot is the bounded, hashed output of one stream.
type outputSnapshot struct {
	Text      string
	Bytes     int64
	SHA256    string
	Truncated bool
}

// outputCapture is the one goroutine-safe sink for one output stream. It keeps a
// bounded prefix for the result document while hashing and counting the complete
// stream. Write always reports success so a bounded buffer never breaks the
// child's pipe.
type outputCapture struct {
	mu        sync.Mutex
	limit     int
	total     int64
	buffer    bytes.Buffer
	digest    hash.Hash
	truncated bool
}

// newOutputCapture returns one bounded output sink.
func newOutputCapture() *outputCapture {
	return &outputCapture{limit: maxCapturedOutputBytes, digest: sha256.New()}
}

// Write implements io.Writer.
func (c *outputCapture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.total += int64(len(p))
	c.digest.Write(p)
	remaining := c.limit - c.buffer.Len()
	if remaining > 0 {
		if len(p) <= remaining {
			c.buffer.Write(p)
		} else {
			c.buffer.Write(p[:remaining])
			c.truncated = true
		}
	} else if len(p) > 0 {
		c.truncated = true
	}
	return len(p), nil
}

// snapshot returns the current immutable output fact.
func (c *outputCapture) snapshot() outputSnapshot {
	c.mu.Lock()
	defer c.mu.Unlock()
	return outputSnapshot{
		Text:      c.buffer.String(),
		Bytes:     c.total,
		SHA256:    "sha256:" + hex.EncodeToString(c.digest.Sum(nil)),
		Truncated: c.truncated,
	}
}

// ownershipFacts describes the ownership container that contains the verification
// process tree (D6). It is recorded in the termination evidence.
type ownershipFacts struct {
	Kind        string
	Created     bool
	KillOnClose bool
}

// terminationEvidence is the auditable fact that the owned process tree is gone
// before the ownership container is released. A result must never claim cleanup
// on the strength of the root process exiting alone (D6).
type terminationEvidence struct {
	Kind                string
	Created             bool
	KillOnClose         bool
	Terminated          bool
	OrphanedChildren    bool
	ActiveBefore        int
	ActiveAfter         int
	ZeroObserved        bool
	ObservedAfterMillis int64
	ReleaseAttempted    bool
	Released            bool
}

// ownedProcess is one verification process tree owned by exactly one ownership
// container. Every implementation must create the container before the program
// can spawn a descendant.
type ownedProcess interface {
	// wait blocks until the root process exits. It returns the natural exit code
	// and any wait error that is not an ordinary non-zero exit.
	wait() (int, error)
	// stdout returns the bounded stdout fact.
	stdout() outputSnapshot
	// stderr returns the bounded stderr fact.
	stderr() outputSnapshot
	// terminate terminates every process still owned by the tree.
	terminate() error
	// activeProcesses reports live processes still owned by the tree.
	activeProcesses() (int, error)
	// release releases the ownership container. The caller calls it after
	// recording the zero-live-process observation; when that observation failed or
	// still showed live processes, releasing is the documented final kill and the
	// caller records the entry unknown instead of a passed cleanup.
	release() error
	// ownership describes the container for the termination evidence.
	ownership() ownershipFacts
}

// observeActive samples the live process count once, reporting whether the
// ownership container could be queried.
func observeActive(process ownedProcess) (int, bool) {
	active, err := process.activeProcesses()
	if err != nil {
		return -1, false
	}
	return active, true
}

// waitForZeroActive polls the ownership container until it reports no live
// process or the deadline passes. It returns the last observed active count and
// the last query error, if any.
func waitForZeroActive(process ownedProcess, deadline time.Time) (int, error) {
	var lastActive int
	var lastErr error
	for {
		active, err := process.activeProcesses()
		if err == nil {
			lastActive = active
			lastErr = nil
			if active == 0 {
				return 0, nil
			}
		} else {
			lastErr = err
		}
		if time.Now().After(deadline) {
			return lastActive, lastErr
		}
		time.Sleep(activeProcessPoll)
	}
}

// startOwnedProcess creates the ownership container, creates the process in a
// non-runnable state, assigns it to the container and only then lets it run. A
// failure performs its own best-effort containment and returns no handle. It is
// implemented per operating system.
