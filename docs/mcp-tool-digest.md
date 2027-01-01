# MCP reviewed snapshot digests

This document freezes the canonical digest algorithms used by MCP release registration, review and runtime discovery verification. Registration/review tooling must compute digests with exactly these rules; the runtime refuses any discovered tool or server snapshot whose digest differs from the reviewed release facts.

## Encoding rules

Both digest inputs are encoded as canonical JSON:

- UTF-8 bytes, no insignificant whitespace, no trailing newline.
- Object members are sorted by key (Go `encoding/json` map key ordering); struct fields keep the field order written below.
- Numbers keep their original JSON literal text (`1.0` and `1` are different; exponent spelling is preserved). No float normalization is applied.
- Strings use Go `encoding/json` escaping with HTML escaping disabled.
- All digests are `sha256:` followed by 64 lowercase hexadecimal characters of the SHA-256 over the canonical bytes.

## Tool digest

Payload shape (field order fixed):

```json
{"name":"<tool name>","description":"<description>","input_schema":<canonical schema JSON or null>}
```

- `input_schema` is the canonicalized input schema; an absent or blank schema canonicalizes to `null`.
- Implemented by `ComputeToolDigest` in `internal/mcpagent/digest.go`.

## Server snapshot digest

Payload shape (field order fixed):

```json
{"instructions":"<server instructions>","tools":[{"name":"<tool name>","digest":"sha256:<tool digest>"}]}
```

- `tools` is the complete discovered tool list sorted ascending by `name` (byte order); duplicate tool names are invalid.
- Each tool entry carries its tool digest from the section above.
- `instructions` is the exact server instructions string (empty string when absent).
- The per-server release snapshot digest (`release_digest` shared by every per-tool release row of one server version) is this digest.
- Implemented by `ComputeServerSnapshotDigest` in `internal/mcpagent/digest.go` and pinned by `TestComputeDigestVectors` plus the shared vectors in `VERA-Capability`.

## Fixed test vectors

Tool descriptors: `name=search`, `description=Search docs` unless noted.

| Vector | Input schema / descriptor | Digest |
|---|---|---|
| T1 | `{"type":"object","properties":{"q":{"type":"string"}}}` | `sha256:7e657a4958c540e7c242dbb827137799d585f26d38596d671e0c87fc974ceb40` |
| T2 | `{"properties": {"q": {"type": "string"}}, "type": "object"}` (same as T1) | `sha256:7e657a4958c540e7c242dbb827137799d585f26d38596d671e0c87fc974ceb40` |
| T3 | `{"type":"object","properties":{"limit":{"type":"number","default":1.0}}}` | `sha256:758c137a4e41150251146106699f6862e4d25e233733b9e68a271a3ecfa381b0` |
| T4 | `{"type":"object","properties":{"limit":{"type":"number","default":1}}}` | `sha256:6a599c9c91a13ec683eb32a2555408f2bcbcd1e18a428f17093def3e816aff70` |
| T5 | `name=lookup`, `description=Look up`, schema `{"type":"object"}` | `sha256:e3b00300bddc1c88d1b3f62ab0fb2b9aaa9ec07aad1089b0ae486351415341b1` |

Server snapshot vectors use tool T1 plus tool T5:

| Vector | Instructions / tools | Digest |
|---|---|---|
| S1 | `Be helpful.`, `[T1, T5]` | `sha256:f14ca3c7aaa59fe788819cc12c7a1eeeab40f0f0177d33cd76ad12c14cb43880` |
| S2 | `Be helpful.`, `[T5, T1]` (same as S1) | `sha256:f14ca3c7aaa59fe788819cc12c7a1eeeab40f0f0177d33cd76ad12c14cb43880` |
| S3 | `Be careful.`, `[T1, T5]` | `sha256:b0742af9a980da0b9fa74e5f7acce2cd73be072442811bf25d0c1d10e84c3f34` |
| S4 | `Be helpful.`, `[T1]` | `sha256:e65972eefcfe7be4a7dbde164975c34080da7e166becdb8f65dcd26b4771da8d` |
