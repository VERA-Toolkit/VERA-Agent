// SPDX-License-Identifier: Apache-2.0

package signallog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
)

// payloadAuditKeys is the closed ADR-062/ADR-091 audit-metadata whitelist. The
// bootstrap signal_log payload is the audit representation of a signal, never
// the prompt/completion body (doc19 §六, bootstrap signal_log approval). Only
// these root keys are accepted; every other key is refused fail-closed because
// an unlisted name is how body text ({"text": ...}, {"system_prompt": ...}) or
// a future body key would enter the append-only chain.
//
// Matching is on the normalized key: lowercased, with '_' and '-' removed, so
// "content_sha256", "Content-SHA256" and "contentsha256" are the same entry.
// Adding a key is a guard change and must be reviewed against doc19 §六: the key
// must remain metadata, never body text. The list is package data, not caller
// configuration, so a caller cannot widen the guard.
var payloadAuditKeys = []string{
	// Event and state classification.
	"event", "status", "state", "reason", "outcome", "kind",
	// Content metadata: digest and length only, never the body.
	"content_sha256", "content_length", "digest", "length", "media_type",
	// Token accounting.
	"prompt_tokens", "completion_tokens", "total_tokens",
	// Tool/model execution metadata.
	"tool", "tool_call_id", "model", "attempt", "duration_ms",
	// Context-compaction association metadata (ADR-081): the stable session and
	// turn identities let the audit answer which turn of which session was
	// compacted. Ids only, never summary/context text.
	"session_id", "turn_id",
	// Execution-policy decision metadata (#468, shared with the #93/#94 fences):
	// the closed refusal code, its axis, the bounded refusal target and scope,
	// the allow/deny/suspend decision, the escalation flag, the audit event id
	// (also the signal id of the row) and the per-axis enforcement statement, so
	// a partial promise is visible in the audit chain instead of being consumed
	// as full. All are metadata; none is command output or a body field.
	"code", "axis", "target", "scope", "decision", "audit_event_id", "escalation", "enforcement",
	// Tier declaration metadata: the canonical three-axis permission token
	// (file=... network=... process=...). One flat scalar, never a body field;
	// CheckPayload verifies it is canonical and stays inside the closed sets.
	"tiers",
	// Skill capability audit metadata: the asset type, exact skill identity
	// (id and version), the trusted caller and the acting identity. All are
	// scalar metadata; none is skill text or matched content.
	"type", "id", "version", "caller", "actor",
	// MCP capability audit metadata: the pinned server release identity. Only
	// scalar metadata; never arguments, results, instructions, tokens or secrets.
	"server_id", "server_version",
	// Envelope mirrors, so an audit row can be read without joining the columns.
	"signal_id", "trace_id", "channel_type", "source", "destination", "topic", "priority",
}

// payloadAuditKeySet is the normalized lookup form of payloadAuditKeys.
var payloadAuditKeySet = func() map[string]bool {
	set := make(map[string]bool, len(payloadAuditKeys))
	for _, key := range payloadAuditKeys {
		set[normalizePayloadKey(key)] = true
	}
	return set
}()

// payloadSecretRule is one obvious-secret byte rule. boundary requires the token
// to start at the beginning of the payload or after a non-alphanumeric byte, so
// the short "sk-" provider prefix still matches "sk-abc" and " key sk-abc" but
// not ordinary hyphenated metadata such as "task-id" or "risk-assessment".
type payloadSecretRule struct {
	token    []byte
	boundary bool
}

// payloadSecretRules is the fixed obvious-secret byte rule set. The match is
// case-insensitive over the raw payload bytes. This is a fail-closed heuristic:
// an audit representation has no reason to contain a credential-shaped string,
// and the error never echoes the payload or the matching value.
var payloadSecretRules = []payloadSecretRule{
	{token: []byte("sk-"), boundary: true},
	{token: []byte("bearer ")},
	{token: []byte("password=")},
	{token: []byte("passwd=")},
	{token: []byte("secret=")},
	{token: []byte("api_key=")},
	{token: []byte("apikey=")},
	{token: []byte("authorization:")},
	{token: []byte("-----begin")},
}

// CheckPayload enforces the closed audit-metadata contract. It returns an error
// wrapping ErrPayloadRejected when the bytes are not a single JSON object, when
// a root key is not on payloadAuditKeys, when a value is not a JSON scalar, or
// when the bytes contain an obvious secret-shaped string.
//
// The object is deliberately flat: nested objects and arrays are refused
// because they are a place to hide a body key that the root whitelist never
// inspects. Requiring a JSON object is the fail-closed part of the rule: an
// opaque byte blob cannot be proven to be an audit representation, so it is
// refused. Audit metadata is a small flat JSON object (IDs, types,
// source/destination, topic, priority, state, length, digest, ...), never a
// body.
func CheckPayload(payload []byte) error {
	if len(payload) == 0 {
		return fmt.Errorf("%w: payload is empty", ErrPayloadRejected)
	}
	if token := findSecretToken(payload); token != "" {
		return fmt.Errorf("%w: payload contains a secret-shaped token (%s)", ErrPayloadRejected, token)
	}

	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	var value any
	if err := dec.Decode(&value); err != nil {
		return fmt.Errorf("%w: payload is not a JSON audit representation", ErrPayloadRejected)
	}
	// Only whitespace may follow the single JSON value. Token reports io.EOF at
	// the end of the stream; any other answer or error is trailing data.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: payload has trailing data after the JSON value", ErrPayloadRejected)
	}
	object, ok := value.(map[string]any)
	if !ok {
		return fmt.Errorf("%w: payload must be a JSON object", ErrPayloadRejected)
	}
	return checkPayloadObject(object)
}

// checkPayloadObject accepts only whitelisted root keys with scalar values.
// Errors name the key, never the value, so a rejected body is not echoed.
func checkPayloadObject(object map[string]any) error {
	for key, value := range object {
		normalized := normalizePayloadKey(key)
		if !payloadAuditKeySet[normalized] {
			return fmt.Errorf("%w: payload key %q is not in the audit metadata whitelist", ErrPayloadRejected, key)
		}
		if !isAuditScalar(value) {
			return fmt.Errorf("%w: payload value at %q is not a scalar audit metadata value", ErrPayloadRejected, key)
		}
		if normalized == "tiers" && !isCanonicalTiersToken(value) {
			return fmt.Errorf("%w: payload key %q is not the canonical closed-set tier token", ErrPayloadRejected, key)
		}
	}
	return nil
}

// isCanonicalTiersToken reports whether value is the exact canonical token
// rendered by execpolicy.Tiers.String(): the three axes in the fixed order,
// each one inside the closed vocabulary. Only closed-set membership is checked
// here (Tiers.Validate); host usability is the startup gate's concern.
func isCanonicalTiersToken(value any) bool {
	token, ok := value.(string)
	if !ok {
		return false
	}
	parts := strings.Split(token, " ")
	if len(parts) != 3 {
		return false
	}
	file, okFile := strings.CutPrefix(parts[0], "file=")
	network, okNetwork := strings.CutPrefix(parts[1], "network=")
	process, okProcess := strings.CutPrefix(parts[2], "process=")
	if !okFile || !okNetwork || !okProcess {
		return false
	}
	tiers := execpolicy.Tiers{
		File:    execpolicy.FileTier(file),
		Network: execpolicy.NetworkTier(network),
		Process: execpolicy.ProcessTier(process),
	}
	if err := tiers.Validate(); err != nil {
		return false
	}
	return tiers.String() == token
}

// isAuditScalar reports whether value is a JSON scalar. Objects and arrays are
// not audit metadata values in this contract.
func isAuditScalar(value any) bool {
	switch value.(type) {
	case nil, string, bool, json.Number:
		return true
	default:
		return false
	}
}

// findSecretToken returns the first secret rule that matches payload, or "".
// The payload is lowercased once; errors print only the rule token.
func findSecretToken(payload []byte) string {
	lower := bytes.ToLower(payload)
	for _, rule := range payloadSecretRules {
		if rule.boundary {
			if containsWithBoundary(lower, rule.token) {
				return string(rule.token)
			}
			continue
		}
		if bytes.Contains(lower, rule.token) {
			return string(rule.token)
		}
	}
	return ""
}

// containsWithBoundary reports whether token appears at a boundary: at the
// start of data or immediately after a non-alphanumeric byte.
func containsWithBoundary(data, token []byte) bool {
	for search := 0; search < len(data); {
		index := bytes.Index(data[search:], token)
		if index < 0 {
			return false
		}
		start := search + index
		if start == 0 || !isASCIIAlphanumeric(data[start-1]) {
			return true
		}
		search = start + 1
	}
	return false
}

func isASCIIAlphanumeric(b byte) bool {
	return b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9'
}

// normalizePayloadKey folds case and removes separators so "Content-SHA256" and
// "content_sha256" compare consistently against the whitelist.
func normalizePayloadKey(key string) string {
	key = strings.ToLower(key)
	key = strings.ReplaceAll(key, "_", "")
	key = strings.ReplaceAll(key, "-", "")
	return key
}
