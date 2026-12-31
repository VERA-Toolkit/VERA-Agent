// SPDX-License-Identifier: Apache-2.0

// Package capabilitybuiltin projects the compiled builtin tool declarations
// into static capability release manifests, exact refs and sub_keys. It is a
// pure adapter: it reads only exported, read-only projections of the owner
// packages (internal/tools, internal/m3workspace, internal/shelltool), never
// registers, reviews, grants or executes anything, and never parses private
// schemas or reflects over private fields.
//
// The manifest digest is an opaque content identifier over the normalised
// compiled declaration. It is NOT a binary-integrity, provenance or behavioural
// proof: it covers only the fields listed in digestDocument. If the compiled
// implementation changes without changing those fields, ReleaseVersion and
// ImplementationBinding must be bumped so the new Release gets a new identity
// and cannot inherit the old review or grant.
package capabilitybuiltin

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/shelltool"
	"github.com/VERA-Toolkit/VERA-Agent/internal/tools"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// Compiled release identity constants. ReleaseVersion is the opaque release
// version (not the legacy int ToolVersion); bumping either ReleaseVersion or
// ImplementationBinding turns every builtin tool into a new Release identity.
const (
	ServerID = "builtin"
	// builtin.v3 / capabilitybuiltin.v3: read_file now returns the optional
	// complete-snapshot version only for the observed <=16 MiB path; >16 MiB
	// files remain readable through the legacy bounded chunk path without a
	// version. This is an independent Release identity.
	ReleaseVersion        = "builtin.v3"
	ImplementationBinding = "vera-agent/capabilitybuiltin.v3"
	CapabilityType        = "tool"
	SourceKind            = "builtin"
	Owner                 = "vera-agent"
	SubKeyPrefix          = "tool:"
)

// displayAliases are immutable presentation labels carried by the Release and
// never by the capability identity or authorization key.
var displayAliases = map[string]string{
	"list_files":  "List workspace files",
	"read_file":   "Read workspace file",
	"search_text": "Search workspace text",
	"create_file": "Create workspace file",
	"delete_file": "Delete workspace file",
	"patch_file":  "Patch workspace file",
	"shell":       "Run bounded sandbox command",
}

// Manifest is the static projection of one compiled builtin tool. It carries
// the exact capability ref, the exact sub_key, the Release id/digest and the
// immutable display alias. The composition root maps it onto the authority's
// ReleaseManifest; this package deliberately does not import the authority
// implementation.
type Manifest struct {
	Ref            contracts.CapabilityToolRef `json:"ref"`
	SubKey         string                      `json:"sub_key"`
	ReleaseID      contracts.ReleaseID         `json:"release_id"`
	ReleaseDigest  string                      `json:"release_digest"`
	CapabilityType string                      `json:"capability_type"`
	CapabilityID   string                      `json:"capability_id"`
	SourceKind     string                      `json:"source_kind"`
	Owner          string                      `json:"owner"`
	DisplayAlias   string                      `json:"display_alias,omitempty"`
}

// digestDocument is the exact frozen input of the tool digest. Every field is
// part of the canonical JSON; OutputSchema is the JSON literal null for a tool
// whose owner package does not export an output schema yet. The digest is not
// a binary proof.
type digestDocument struct {
	CapabilityType        string          `json:"capability_type"`
	ToolName              string          `json:"tool_name"`
	ParameterSchema       json.RawMessage `json:"parameter_schema"`
	OutputSchema          json.RawMessage `json:"output_schema"`
	ErrorCodes            []string        `json:"error_codes"`
	Description           string          `json:"description"`
	LegacyToolVersion     int             `json:"legacy_tool_version"`
	ImplementationBinding string          `json:"implementation_binding"`
}

// releaseDigestDocument is the explicit immutable Release content covered by
// the release digest.
type releaseDigestDocument struct {
	ServerID              string `json:"server_id"`
	CapabilityType        string `json:"capability_type"`
	CapabilityID          string `json:"capability_id"`
	Version               string `json:"version"`
	ToolName              string `json:"tool_name"`
	ToolDigest            string `json:"tool_digest"`
	SourceKind            string `json:"source_kind"`
	Owner                 string `json:"owner"`
	DisplayAlias          string `json:"display_alias"`
	ImplementationBinding string `json:"implementation_binding"`
}

// compiledTool is the owner-projected declaration of one tool, already reduced
// to plain values.
type compiledTool struct {
	name        string
	version     int
	description string
	parameters  json.RawMessage
	output      json.RawMessage
	errors      []string
}

// Catalog is the immutable static catalog of the compiled builtin tools.
type Catalog struct {
	manifests []Manifest
	byTool    map[string]Manifest
}

// Compiled returns the catalog projected from the compiled owner declarations.
func Compiled() *Catalog {
	read := tools.CompiledTools()
	write := m3workspace.WriteToolSpecs()
	shell := shelltool.CompiledSpec()
	return buildCatalog(read, write, &shell)
}

// buildCatalog is the pure projection shared by production and parity tests.
func buildCatalog(read []tools.ToolInfo, write []m3workspace.WriteToolSpec, shell *shelltool.Declaration) *Catalog {
	compiled := make([]compiledTool, 0, len(read)+len(write)+1)
	for _, info := range read {
		params, _ := json.Marshal(info.Params)
		output, _ := json.Marshal(info.Output)
		codes := make([]string, len(info.Errors))
		for index, code := range info.Errors {
			codes[index] = string(code)
		}
		compiled = append(compiled, compiledTool{
			name: info.Name, version: info.Version, description: info.Description,
			parameters: params, output: output, errors: codes,
		})
	}
	for _, spec := range write {
		codes := make([]string, len(spec.Errors))
		for index, code := range spec.Errors {
			codes[index] = string(code)
		}
		compiled = append(compiled, compiledTool{
			name: spec.Name, version: spec.Version, description: spec.Description,
			parameters: append(json.RawMessage(nil), spec.Parameters...),
			output:     json.RawMessage("null"),
			errors:     codes,
		})
	}
	if shell != nil && shell.Name != "" {
		compiled = append(compiled, compiledTool{
			name: shell.Name, version: shell.Version, description: shell.Description,
			parameters: append(json.RawMessage(nil), shell.Parameters...),
			output:     json.RawMessage("null"),
			errors:     append([]string(nil), shell.Errors...),
		})
	}
	sort.Slice(compiled, func(a, b int) bool { return compiled[a].name < compiled[b].name })
	catalog := &Catalog{
		manifests: make([]Manifest, 0, len(compiled)),
		byTool:    make(map[string]Manifest, len(compiled)),
	}
	for _, tool := range compiled {
		manifest := buildManifest(tool)
		catalog.manifests = append(catalog.manifests, manifest)
		catalog.byTool[tool.name] = manifest
	}
	return catalog
}

func buildManifest(tool compiledTool) Manifest {
	toolDigest := toolDigestOf(tool)
	alias := displayAliases[tool.name]
	ref := contracts.CapabilityToolRef{
		ServerID: ServerID,
		Version:  ReleaseVersion,
		ToolName: tool.name,
		Digest:   toolDigest,
	}
	releaseDigest := releaseDigestOf(ref, alias)
	return Manifest{
		Ref:            ref,
		SubKey:         SubKeyPrefix + tool.name,
		ReleaseID:      contracts.ReleaseID(fmt.Sprintf("%s:%s:%s", ServerID, tool.name, ReleaseVersion)),
		ReleaseDigest:  releaseDigest,
		CapabilityType: CapabilityType,
		CapabilityID:   tool.name,
		SourceKind:     SourceKind,
		Owner:          Owner,
		DisplayAlias:   alias,
	}
}

func toolDigestOf(tool compiledTool) string {
	codes := append([]string(nil), tool.errors...)
	sort.Strings(codes)
	codes = uniqueStrings(codes)
	doc := digestDocument{
		CapabilityType:        CapabilityType,
		ToolName:              tool.name,
		ParameterSchema:       canonicalJSON(tool.parameters),
		OutputSchema:          canonicalJSON(tool.output),
		ErrorCodes:            codes,
		Description:           tool.description,
		LegacyToolVersion:     tool.version,
		ImplementationBinding: ImplementationBinding,
	}
	return "sha256:" + hashCanonical(doc)
}

func releaseDigestOf(ref contracts.CapabilityToolRef, alias string) string {
	doc := releaseDigestDocument{
		ServerID:              ref.ServerID,
		CapabilityType:        CapabilityType,
		CapabilityID:          ref.ToolName,
		Version:               ref.Version,
		ToolName:              ref.ToolName,
		ToolDigest:            ref.Digest,
		SourceKind:            SourceKind,
		Owner:                 Owner,
		DisplayAlias:          alias,
		ImplementationBinding: ImplementationBinding,
	}
	return "sha256:" + hashCanonical(doc)
}

// canonicalJSON normalises a raw JSON value by decoding and re-encoding it
// with sorted object keys and no insignificant whitespace. Invalid JSON is
// still bound deterministically as its raw bytes so the digest never silently
// drops a declaration.
func canonicalJSON(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return json.RawMessage("null")
	}
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		encoded, _ := json.Marshal(string(raw))
		return encoded
	}
	encoded, err := json.Marshal(value)
	if err != nil {
		fallback, _ := json.Marshal(string(raw))
		return fallback
	}
	return encoded
}

func hashCanonical(value any) string {
	encoded, err := json.Marshal(value)
	if err != nil {
		// The document is composed of plain values; keep a deterministic
		// defensive fallback.
		encoded = []byte(fmt.Sprintf("%#v", value))
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

func uniqueStrings(values []string) []string {
	if len(values) == 0 {
		return []string{}
	}
	out := values[:1]
	for _, value := range values[1:] {
		if value != out[len(out)-1] {
			out = append(out, value)
		}
	}
	return out
}

// Manifests returns a copy of the catalog's manifests in tool-name order.
func (c *Catalog) Manifests() []Manifest {
	if c == nil {
		return nil
	}
	out := make([]Manifest, len(c.manifests))
	copy(out, c.manifests)
	return out
}

// Manifest returns one manifest by compiled tool name.
func (c *Catalog) Manifest(tool string) (Manifest, bool) {
	if c == nil {
		return Manifest{}, false
	}
	manifest, ok := c.byTool[tool]
	return manifest, ok
}

// ResolveCapability resolves the exact ref and sub_key of one compiled tool.
// It satisfies runflow.ToolCapabilityResolver structurally. Unknown tools are
// reported as not found so the runtime fails closed instead of guessing.
func (c *Catalog) ResolveCapability(tool string) (contracts.CapabilityToolRef, string, bool) {
	manifest, ok := c.Manifest(tool)
	if !ok {
		return contracts.CapabilityToolRef{}, "", false
	}
	return manifest.Ref, manifest.SubKey, true
}
