// SPDX-License-Identifier: Apache-2.0

// Package skillasset defines the skill asset format and its verified local
// storage.
//
// A skill asset is a directory: the mandatory entry document SKILL.md plus the
// optional references/ and scripts/ subtrees. Every asset is described by an
// immutable manifest that records, for every file, its normalized relative
// path, its SHA-256 digest and its exact byte size. The asset identity is the
// digest of the canonical manifest encoding (see Manifest.CanonicalJSON).
//
// The package has three parts:
//   - manifest: types, frozen limits, path/layout validation and the canonical
//     digest (LoadDir turns a directory into a validated Bundle);
//   - store: a content-addressed local store whose root directory is
//     configured by the assembly layer (never a repository directory) and
//     whose Get verifies the manifest digest and every file before returning
//     anything; any mismatch is refused, recorded through the optional
//     RejectionRecorder and never falls back to an uncontrolled copy;
//   - quarantine: an append-only metadata record store for packs held back
//     from context (reasons and rule identifiers only, never body text).
//
// The package performs no network access, starts no subprocess and evaluates
// no code. Content rules (frontmatter, references, script and injection rule
// sets) live in the sibling internal/skillcheck package and operate on an
// in-memory Bundle.
//
// Changing any frozen limit, layout rule or digest algorithm below is a
// rule-set change: it must be reviewed and approved independently, not only
// edited in place.
package skillasset
