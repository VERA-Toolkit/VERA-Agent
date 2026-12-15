// SPDX-License-Identifier: Apache-2.0

// Package compaction contains the replaceable context-compaction components of
// the VERA Agent (doc34 §2: interface, assembly binding, contract tests and
// version). It is the first component under the components/<name>/ layout.
//
// The kernel-owned seam lives in kernel/runflow: Compactor, ContextSnapshot,
// DerivedSegment and CompactionConfig. A component only derives at most one
// segment from a frozen snapshot; the kernel validates the segment (stable id,
// unchanged prefix hash, unchanged governance version) and appends it to the
// run's append-only event stream. The original sequence is never rewritten.
// Persisted applied segments are restored by the Service from the Store on the
// next turn and rendered by the managed-call adapter as clearly labelled,
// non-authoritative compaction notes; the once-per-session trigger is a
// persistent Store fact check, not an in-memory evictable set.
//
// Built-in implementations:
//   - llm-summary-v0: one managed Router summary call through
//     internal/managedcall (the same configured Router as a normal turn, no
//     second provider credential). A failed call produces no derived segment.
//   - noop: derives nothing and makes no model call.
//
// The assembly layer (cmd/vera-agent-dev) selects one implementation explicitly;
// there is no init/global registration and no external plugin registry. Auto-
// compaction is off by default at assembly and requires an explicit positive
// byte threshold to be enabled.
package compaction
