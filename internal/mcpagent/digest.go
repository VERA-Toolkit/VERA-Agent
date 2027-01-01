// SPDX-License-Identifier: Apache-2.0

package mcpagent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"

	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// digestPrefix mirrors the frozen content digest prefix used across the agent.
const digestPrefix = "sha256:"

// ComputeToolDigest returns the deterministic digest of one discovered MCP
// tool descriptor. The digest binds the tool name, description and canonical
// input schema; any reviewed metadata change yields a different digest and is
// refused during discovery. The canonical algorithm and fixed test vectors are
// documented in docs/mcp-tool-digest.md.
func ComputeToolDigest(desc contracts.MCPToolDescriptor) (string, error) {
	schema, err := canonicalJSON(desc.InputSchema)
	if err != nil {
		return "", fmt.Errorf("mcpagent: canonical input schema: %w", err)
	}
	payload, err := encodeCanonical(struct {
		Name        string          `json:"name"`
		Description string          `json:"description"`
		InputSchema json.RawMessage `json:"input_schema"`
	}{Name: desc.Name, Description: desc.Description, InputSchema: schema})
	if err != nil {
		return "", fmt.Errorf("mcpagent: encode tool descriptor: %w", err)
	}
	return contentDigest(payload), nil
}

// ComputeServerSnapshotDigest returns the deterministic digest of a reviewed
// MCP server snapshot: server instructions plus the complete discovered tool
// list, sorted by tool name, with each tool's canonical descriptor digest. A
// reviewed server release uses this value as its shared snapshot digest.
func ComputeServerSnapshotDigest(instructions string, tools []contracts.MCPToolDescriptor) (string, error) {
	sorted := append([]contracts.MCPToolDescriptor(nil), tools...)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	type snapshotTool struct {
		Name   string `json:"name"`
		Digest string `json:"digest"`
	}
	entries := make([]snapshotTool, 0, len(sorted))
	for index, desc := range sorted {
		if index > 0 && sorted[index-1].Name == desc.Name {
			return "", fmt.Errorf("mcpagent: duplicate tool name %q in snapshot", desc.Name)
		}
		digest, err := ComputeToolDigest(desc)
		if err != nil {
			return "", err
		}
		entries = append(entries, snapshotTool{Name: desc.Name, Digest: digest})
	}
	payload, err := encodeCanonical(struct {
		Instructions string         `json:"instructions"`
		Tools        []snapshotTool `json:"tools"`
	}{Instructions: instructions, Tools: entries})
	if err != nil {
		return "", fmt.Errorf("mcpagent: encode server snapshot: %w", err)
	}
	return contentDigest(payload), nil
}

func contentDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return digestPrefix + hex.EncodeToString(sum[:])
}

// canonicalJSON decodes one JSON value with exact number literals and
// re-encodes it canonically: object keys sorted, no insignificant whitespace,
// number literals preserved, and Go JSON string escaping with HTML escaping
// disabled.
func canonicalJSON(raw json.RawMessage) (json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return json.RawMessage("null"), nil
	}
	decoder := json.NewDecoder(bytes.NewReader(trimmed))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, fmt.Errorf("trailing JSON data")
	}
	canonical, err := encodeCanonical(value)
	if err != nil {
		return nil, err
	}
	return canonical, nil
}

func encodeCanonical(value any) ([]byte, error) {
	var buf bytes.Buffer
	encoder := json.NewEncoder(&buf)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}
