// SPDX-License-Identifier: Apache-2.0

package mcpagent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"

	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// digestPrefix mirrors the frozen content digest prefix used across the agent.
const digestPrefix = "sha256:"

// ComputeToolDigest returns the deterministic reviewed-snapshot digest of one
// discovered MCP tool descriptor. The digest binds the tool name, description
// and canonicalized input schema; any reviewed metadata change yields a
// different digest and is refused by Refresh (R5).
func ComputeToolDigest(desc contracts.MCPToolDescriptor) (string, error) {
	schema, err := canonicalJSON(desc.InputSchema)
	if err != nil {
		return "", fmt.Errorf("mcpagent: canonical input schema: %w", err)
	}
	payload, err := json.Marshal(struct {
		Name        string          `json:"name"`
		Description string          `json:"description"`
		InputSchema json.RawMessage `json:"input_schema"`
	}{Name: desc.Name, Description: desc.Description, InputSchema: schema})
	if err != nil {
		return "", fmt.Errorf("mcpagent: encode tool descriptor: %w", err)
	}
	return contentDigest(payload), nil
}

func contentDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return digestPrefix + hex.EncodeToString(sum[:])
}

// canonicalJSON decodes one JSON value with exact number literals and
// re-encodes it with sorted object keys and no insignificant whitespace.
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
	canonical, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return canonical, nil
}
