// SPDX-License-Identifier: Apache-2.0

// Package skillassembly turns an admitted, digest-verified skill bundle into
// the bounded content shape and text that the runtime assembles as a
// controlled non-system context block.
//
// It is pure: no I/O, no network, no subprocess and no authorization. The
// caller (the skill loader) has already authorized, retrieved, verified and
// rule-checked the bundle. The block text never includes script contents:
// script paths are listed only, and the static rule layer is not a sandbox.
//
// Frozen limits (changing them is a format/rule-set change):
//   - MaxEntryBytes: the SKILL.md text may not exceed 12 KiB; a larger entry
//     is refused (ErrEntryTooLarge) instead of being truncated mid-document.
//   - MaxBlockBytes: the rendered body (entry + inlined references) is bounded
//     to 16 KiB. References are inlined in manifest path order while they fit;
//     the first one that does not fit stops inclusion and the body carries an
//     explicit truncation marker.
package skillassembly
