// SPDX-License-Identifier: Apache-2.0

// Package skillcatalog implements the runtime side of skill discovery,
// description and controlled loading on top of the content-addressed asset
// store and the governance ports.
//
// Three disclosure levels are kept separate:
//   - directory (ListSkills): identity plus a short description only, never
//     body content; being listed is not being loadable;
//   - detail (DescribeSkill): frontmatter metadata and file paths on demand,
//     still no body;
//   - load (LoadSkill): the controlled path. Every load re-reads the
//     authority (CapabilityAssetAuthorizer), retrieves the asset by digest
//     from the verified store, checks the manifest identity, re-runs the
//     deterministic content rules and the injection gate, then builds the
//     bounded content. Any refusal is recorded through the audit sink; an
//     admitted load is returned only after its audit record is written.
//
// Loading never grants any tool or script permission: the block content is
// data for the model, and scripts are listed by path only. The package never
// imports a governance or storage implementation; the authorizer and the
// store are injected by the assembly layer.
package skillcatalog
