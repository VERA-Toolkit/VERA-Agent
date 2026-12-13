// SPDX-License-Identifier: Apache-2.0

package sessioninput

import (
	"time"
	"unicode/utf8"
)

// MaxInputContentBytes bounds the inline body text one input-history entry may
// carry. It is a Go-side bound, not a frozen wire value. A longer body is
// returned as a valid-UTF-8 prefix with Truncated set; it is never silently
// dropped or replaced by an empty body.
const MaxInputContentBytes = 8 << 10

// InputEntry is one bounded, read-only projection of an admitted session input.
// It is what a read surface may disclose: the caller-supplied operation id (not
// the durable identity encoding), the acceptance time, and the content. It is
// not a receipt and does not imply that a task exists or that the input was
// executed.
//
// A body is projected as at most MaxInputContentBytes of valid UTF-8;
// BodyBytes carries the full byte length so a reader can tell a bounded prefix
// from the complete body. A content reference is carried as-is and is never
// resolved: the read path does not check availability or fetch the referenced
// content.
type InputEntry struct {
	OperationID OperationID
	AcceptedAt  time.Time
	Content     Content
	// BodyBytes is the full UTF-8 byte length of an inline body. It is 0 for a
	// content reference.
	BodyBytes int
	// Truncated reports that Content.Text is a prefix of the admitted body
	// because it exceeded MaxInputContentBytes.
	Truncated bool
}

// NewInputEntry builds the bounded read projection of one admitted input. A
// body longer than MaxInputContentBytes is cut at a UTF-8 rune boundary, never
// mid-rune, and Truncated is set. A content reference is carried without being
// resolved.
func NewInputEntry(id Identity, content Content, acceptedAt time.Time) InputEntry {
	entry := InputEntry{
		OperationID: id.ID,
		AcceptedAt:  acceptedAt,
		Content:     content,
	}
	if content.Kind != ContentKindBody {
		return entry
	}
	entry.BodyBytes = len(content.Text)
	if entry.BodyBytes > MaxInputContentBytes {
		entry.Content.Text, _ = TruncateBody(content.Text, MaxInputContentBytes)
		entry.Truncated = true
	}
	return entry
}

// TruncateBody returns at most limit bytes of text and reports whether it cut
// the text. A cut is moved back to a UTF-8 rune boundary, so the result is
// always valid UTF-8 (a negative limit is treated as zero). The caller is
// expected to report the truncation; this helper never drops content silently.
func TruncateBody(text string, limit int) (string, bool) {
	if limit < 0 {
		limit = 0
	}
	if len(text) <= limit {
		return text, false
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut], true
}
