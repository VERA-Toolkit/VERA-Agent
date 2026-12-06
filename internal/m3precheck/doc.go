// SPDX-License-Identifier: Apache-2.0

// Package m3precheck implements the Agent-side M3 same-candidate precheck (grill
// decision D4): a deterministic host checklist over the candidate write set, diff,
// manifest and generated artifacts, plus a read-only semantic review by the same
// model in a fresh context. Results are structured documents bound to the
// candidate manifest, so a candidate change invalidates them.
//
// The precheck is deliberately split into two independent halves:
//
//   - the deterministic checklist is pure host code. It recomputes the candidate
//     from the live detached worktree with real Git and re-reads the candidate
//     manifest; nothing the model produced is trusted without a mechanical check.
//     Repeating the checklist on one candidate yields the same item statuses.
//   - the semantic review is a model call through the SemanticModel seam. The
//     host hands it only bounded candidate documents (manifest, changed files,
//     diff); the seam has no execution field, no tool table and no conversation
//     history, so the review cannot run a modified file. The production adapter
//     must call the same model as the agent with a brand-new conversation; the
//     result records the model reference it reports.
//
// The precheck never accepts a candidate on its own. It produces an outcome the
// human review consumes (M3-C); a semantic exception still needs a human decision
// (D4: human only signs semantic exceptions). It does not commit, push or publish
// anything and it never runs the modified code (D10, D12).
//
// Known limits, stated so they are not mistaken for guarantees:
//
//   - the host cannot prove that an adapter really built a fresh model context;
//     it can only prove that the request it sent carries no conversation history
//     or executable content, and it records the model reference the adapter
//     returned;
//   - the checklist proves that the candidate and the published manifest agree
//     with the live worktree; it is not a security sandbox;
//   - an empty candidate diff is reported as a failed checklist item: there is no
//     change to review.
package m3precheck
