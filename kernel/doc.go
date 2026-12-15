// SPDX-License-Identifier: Apache-2.0

// Package kernel is the minimal-agent kernel of the VERA-Agent module: the
// execution unit the harness assembles and the group layer composes. It owns
// input admission, the context invariants (append-only history, deterministic
// serialization, stable prefix), the ReAct loop, tool-call pairing,
// state/recovery and delivery — and nothing about purpose, organization, model
// transport or storage backends.
//
// # Implementation home
//
// The implementation lives in kernel/runflow: the turn/run state machine, the
// SSE event stream, the model/tool lifecycle, the Stop and supplementary-input
// fences, the signal trace seam and the recovery reads. That package is where
// kernel behavior is written; this package root only declares the boundary, so
// new execution behavior belongs there instead of in a private internal package
// that merely claims to be the kernel.
//
// # Non-goals
//
// The kernel does not own, and must not grow: purpose assembly and harness
// presets, organization (group roster, supervisor policy, GroupComm), model
// transport and provider dialects, storage backends and their schemas,
// prompt text, tool selection policy, or retry and backoff policy. Those are
// assembled around the kernel or injected into it.
//
// # Context compaction boundary
//
// The kernel owns the minimal replaceable seam and its invariants: the
// Compactor interface, the frozen ContextSnapshot and DerivedSegment contracts
// (deep-copied paired sequence, canonical prefix hash/size, stable derived id,
// append-only event checks), the trigger gate/state (threshold check, persistent
// once-per-session fact check, failure semantics and the append order before the
// terminal event). It contains no compaction policy. Summary prompt text,
// transcript rendering/truncation, model selection, usage/cost mapping and the
// concrete llm-summary-v0 / noop implementations live in components/compaction
// (over internal/managedcall for the managed Router call). The default assembly
// injects no Compactor, so auto-compaction is off unless the assembly opts in.
//
// # Boundary
//
// Direction: group → kernel/runflow is allowed; the kernel never imports group,
// internal/devhttp or cmd. This is mechanically guarded by boundary_test.go,
// which walks every package under kernel/ (test files included); the kernel root
// additionally must not import internal/**.
//
// Known residual, deliberately not claimed as solved here: kernel/runflow still
// imports the module-internal seams it was built on (internal/sessioninput,
// internal/storeid, internal/tools), and some of its exported signatures mention
// those types. Extracting those seams into a kernel-owned contract is deferred
// per ADR-094 §二, so only the host-layer direction is closed by this boundary.
//
// Naming: "kernel" is the kernel of the VERA-Agent module, not the VERA-Core
// module (which holds shared primitives and contracts) and not an Agent
// instance (which is one execution unit built on this kernel). The module root
// package stays "agent" as the module-level doc package.
//
// The approved layering direction (ADR-094 §二, group → runtime → contracts) is
// unchanged; runtime/ stays a reserved package area and this boundary fixes only
// where the existing single-agent implementation physically lives.
package kernel
