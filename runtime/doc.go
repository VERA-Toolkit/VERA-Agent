// SPDX-License-Identifier: Apache-2.0

// Package runtime reserves an approved package area; no interfaces are declared.
// The ADR-094 §二 layering direction (group → runtime → contracts) is unchanged.
// The current single-agent execution implementation lives in kernel/runflow; see
// kernel/doc.go for the boundary and its non-goals.
package runtime
