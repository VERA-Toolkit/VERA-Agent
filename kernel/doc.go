// SPDX-License-Identifier: Apache-2.0

// Package kernel is the minimal-agent kernel: the execution unit the harness
// assembles and the group layer composes. It owns input admission, the context
// invariants (append-only history, deterministic serialization, stable prefix),
// the ReAct loop, tool-call pairing, state/recovery and delivery — and nothing
// about purpose, organization, model transport or storage backends.
//
// Naming: "kernel" is the kernel of the VERA-Agent module, not the VERA-Core
// module (which holds shared primitives and contracts) and not an Agent
// instance (which is one execution unit built on this kernel). The module root
// package stays "agent" as the module-level doc package.
//
// No behavior is implemented yet; interfaces land with the M1/M2 tickets.
package kernel
