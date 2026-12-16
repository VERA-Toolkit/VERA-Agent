// SPDX-License-Identifier: Apache-2.0

// Package runtime reserves the ADR-094 §二 runtime area (group → runtime →
// contracts). The ControlledChange deep module lives in the child package
// runtime/controlledchange: it owns the M3 task lifecycle, gate transitions,
// append-only evidence, review binding and durable journal. The current
// single-agent execution implementation lives in kernel/runflow; see
// kernel/doc.go for the boundary and its non-goals.
package runtime
