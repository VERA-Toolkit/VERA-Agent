// SPDX-License-Identifier: Apache-2.0

package signallog

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// payloadKeyRules is the fixed ADR-062/ADR-091 envelope-key rule set. The
// bootstrap signal_log payload is the audit representation of a signal, never
// the prompt/completion body (doc19 §六, bootstrap signal_log approval). A
// payload that carries any of these keys -- at any nesting depth -- is rejected
// before anything is written.
//
// Matching is on the normalized key: lowercased, with '_' and '-' removed. A
// rule also matches a body-qualified variant such as "completion_text" or
// "content_html". Metadata-qualified variants such as "content_sha256",
// "content_length" or "prompt_tokens" stay allowed: they carry metadata, not the
// body, and doc19 §六 explicitly names length/digest metadata as the payload
// contract.
var payloadKeyRules = []string{
	"messages",
	"prompt",
	"completion",
	"content",
}

// payloadBodyQualifiers are the suffixes that turn a rule key into a body field
// rather than audit metadata.
var payloadBodyQualifiers = map[string]bool{
	"text":     true,
	"body":     true,
	"message":  true,
	"messages": true,
	"string":   true,
	"html":     true,
	"markdown": true,
	"delta":    true,
	"chunk":    true,
}

// payloadSecretRules is the fixed obvious-secret byte rule set. The match is
// case-insensitive over the raw payload bytes. This is a fail-closed heuristic:
// an audit representation has no reason to contain a credential-shaped string,
// and the error never echoes the payload or the matching value.
var payloadSecretRules = [][]byte{
	[]byte("sk-"),
	[]byte("bearer "),
	[]byte("password="),
	[]byte("passwd="),
	[]byte("secret="),
	[]byte("api_key="),
	[]byte("apikey="),
	[]byte("authorization:"),
	[]byte("-----begin"),
}

// CheckPayload enforces the audit-representation guard. It returns an error
// wrapping ErrPayloadRejected when the bytes are not a JSON object, when a
// forbidden envelope key appears at any depth, or when the bytes contain an
// obvious secret-shaped string.
//
// Requiring a JSON object is the fail-closed part of the rule: an opaque byte
// blob cannot be proven to be an audit representation, so it is refused. Audit
// metadata is a small JSON object (IDs, types, source/destination, topic,
// priority, state, length, digest, ...), never a body.
func CheckPayload(payload []byte) error {
	if len(payload) == 0 {
		return fmt.Errorf("%w: payload is empty", ErrPayloadRejected)
	}
	lower := bytes.ToLower(payload)
	for _, rule := range payloadSecretRules {
		if bytes.Contains(lower, rule) {
			return fmt.Errorf("%w: payload contains a secret-shaped token (%s)", ErrPayloadRejected, rule)
		}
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
	if err := checkPayloadKeys(object, ""); err != nil {
		return err
	}
	return nil
}

// checkPayloadKeys walks decoded JSON and rejects a forbidden envelope key at
// any depth, reporting the key path (never the value).
func checkPayloadKeys(object map[string]any, path string) error {
	for key, value := range object {
		if forbiddenPayloadKey(key) {
			return fmt.Errorf("%w: payload carries a body key at %q", ErrPayloadRejected, joinKeyPath(path, key))
		}
		if err := checkPayloadValue(value, joinKeyPath(path, key)); err != nil {
			return err
		}
	}
	return nil
}

func checkPayloadValue(value any, path string) error {
	switch typed := value.(type) {
	case map[string]any:
		return checkPayloadKeys(typed, path)
	case []any:
		for _, item := range typed {
			if err := checkPayloadValue(item, path); err != nil {
				return err
			}
		}
	}
	return nil
}

func forbiddenPayloadKey(key string) bool {
	normalized := normalizePayloadKey(key)
	for _, rule := range payloadKeyRules {
		if normalized == rule {
			return true
		}
		if strings.HasPrefix(normalized, rule) && payloadBodyQualifiers[normalized[len(rule):]] {
			return true
		}
	}
	return false
}

// normalizePayloadKey folds case and removes separators so "Prompt", "prompt"
// and "completion_text" compare consistently against the rule set.
func normalizePayloadKey(key string) string {
	key = strings.ToLower(key)
	key = strings.ReplaceAll(key, "_", "")
	key = strings.ReplaceAll(key, "-", "")
	return key
}

func joinKeyPath(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}
