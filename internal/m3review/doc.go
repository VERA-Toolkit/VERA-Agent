// SPDX-License-Identifier: Apache-2.0

// Package m3review records the human review decision on one M3 change
// candidate (grill decisions D8/D9, ticket #287).
//
// A review decision is an independent durable fact, not an admission receipt:
// it binds the content-addressed candidate key and the exact candidate manifest
// document, the evidence references the human saw together with their bounded
// content, the decision itself, a reason, the trusted actor and the decision
// time. The content is packet text the reviewer supplied: the package never
// resolves a reference, fetches a body or invents evidence. It never reuses the
// M2 acceptance receipt vocabulary and it never grants, commits, pushes or
// deploys anything.
//
// Candidate change invalidates an old decision: the record binds a
// m3workspace.CandidateKey, so a record created for an earlier candidate can
// never bind a newer one (Record.Binds / Record.Stale), and a read by the new
// candidate's manifest hash does not return the old row. Reading a decision
// performs no model call, tool call or execution.
package m3review
