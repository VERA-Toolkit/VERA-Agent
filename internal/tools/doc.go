// SPDX-License-Identifier: Apache-2.0

// Package tools implements the M2-A read-only tool contract and local
// execution seam for VERA-Agent.
//
// The contract follows the 2026-12-05 M2 tool grill decisions D1-D4: one
// compiled-in table, three narrow schemas, a fixed host root and a structural
// read-only boundary.
//
// The surface is deliberately small and compiled into the package. Table holds
// exactly three entries: list_files, search_text and read_file. Each entry has
// its own narrow parameter schema, output schema and error-code schema. There
// is no registration API, no dynamic loading and no operation multiplexing: a
// tool name selects one narrow call shape.
//
// The execution boundary is host-owned and structural:
//
//   - the host injects one fixed workspace Root through NewRoot; a model never
//     supplies or extends the root;
//   - parameters are relative paths only. Absolute paths, drive/UNC prefixes,
//     embedded ":" and ".." escapes are refused before any file access;
//   - a compiled hard-exclude policy refuses secret material and ignored trees
//     (VCS metadata, dependency and generated trees). It is checked on the
//     requested path and again on the resolved real path;
//   - every path is checked for root containment lexically and again after
//     filepath.EvalSymlinks resolves symlinks (the ADR-059 double check). A
//     symlink whose real path leaves the root is refused;
//   - every call validates its parameters before execution. A missing, extra,
//     mistyped or out-of-range parameter refuses the whole call; a half-shaped
//     call is never executed;
//   - every output is bounded by a byte/match/entry cap and reports
//     truncated=true when the cap stopped the result. A truncated result is
//     never presented as complete;
//   - the package exposes no write path at all: no create/patch/write method,
//     no tool-table entry beyond the three read-only tools, and the only
//     filesystem entry points are os.Open, os.Stat and os.ReadDir. Tests prove
//     this structurally instead of trusting a capability flag.
//
// Result is the minimal canonical shape on top of ADR-059: a tool/version
// envelope around either a schema-validated output value or a structured error
// whose code is part of the tool's declared error schema. Execute refuses to
// return an output that does not validate against the tool's output schema.
//
// Deliberately out of scope here (owned by M2-B / #272 or later slices): tool
// proposal admission, approval, disposition records, supplementary input
// application, Stop ordering, synthetic tool results, persistence, model-loop
// wiring and model-visible schema projection. This package is a pure local read
// seam with no HTTP, model or storage code.
//
// Known limits, stated so they are not mistaken for guarantees:
//
//   - the hard-exclude policy is a fixed compiled list, not a .gitignore
//     parser. It excludes VCS metadata and common credential names; a host with
//     different ignore semantics must extend the policy before relying on it;
//   - resolve-then-open leaves a local TOCTOU window if the workspace is
//     mutated concurrently. M2-A assumes a single-user workspace and does not
//     claim sandbox isolation;
//   - there is exactly one root per Table and no per-task scope yet; M3 extends
//     the root model;
//   - binary files are outside the text search scope and are skipped without
//     producing a match; the tool descriptions say so.
package tools
