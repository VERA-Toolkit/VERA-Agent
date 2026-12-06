// SPDX-License-Identifier: Apache-2.0

package m3precheck

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
)

// ReviewRequest is the complete input of one read-only semantic review. It is a
// bounded document, never a live handle: it carries the candidate manifest, the
// changed files and the real diff, and nothing else. There is no conversation
// history, no tool table, no working directory and no command, so an adapter
// cannot run a modified file through this seam.
type ReviewRequest struct {
	TaskID    string
	Candidate m3workspace.CandidateKey
	Manifest  m3workspace.CandidateManifest
	Files     []m3workspace.CandidateFile
	Diff      string
}

// ReviewResponse is the structured semantic verdict an adapter returns. Model is
// the same-model reference the adapter used; a result without a recorded model
// reference is treated as unconfirmed.
type ReviewResponse struct {
	Model    string
	Verdict  Verdict
	Findings []Finding
}

// SemanticModel is the read-only semantic review seam for the precheck (D4). A
// production adapter must call the same model as the agent with a brand-new
// context that contains only the ReviewRequest documents; it must not attach the
// agent conversation, tool definitions or any executable handle. The host cannot
// prove the adapter's internal context, so it records the model reference and the
// request digest instead.
type SemanticModel interface {
	Review(ctx context.Context, req ReviewRequest) (ReviewResponse, error)
}

const (
	// maxSemanticFindings bounds the findings a result document carries.
	maxSemanticFindings = 20
	// maxFindingFieldBytes bounds one finding field.
	maxFindingFieldBytes = 200
)

// reviewSemantic runs the semantic half and returns its structured fact.
func reviewSemantic(ctx context.Context, reviewer SemanticModel, candidate *m3workspace.Candidate, manifest m3workspace.CandidateManifest) SemanticFact {
	request := ReviewRequest{
		TaskID:    candidate.TaskID,
		Candidate: candidate.Key(),
		Manifest:  manifest,
		Files:     append([]m3workspace.CandidateFile(nil), candidate.Files...),
		Diff:      candidate.Diff,
	}
	fact := SemanticFact{RequestSHA256: reviewRequestDigest(request)}
	response, err := reviewer.Review(ctx, request)
	if err != nil {
		fact.Status = SemanticUnknown
		fact.Detail = "semantic_call_failed"
		return fact
	}
	model := strings.TrimSpace(response.Model)
	if model == "" || len(model) > maxFindingFieldBytes {
		fact.Status = SemanticUnknown
		fact.Detail = "semantic_model_not_recorded"
		return fact
	}
	fact.Model = boundText(model, maxFindingFieldBytes)
	switch response.Verdict {
	case VerdictAccept, VerdictReject, VerdictNeedsHuman:
	default:
		fact.Status = SemanticUnknown
		fact.Detail = "semantic_invalid_verdict"
		return fact
	}
	fact.Status = SemanticReviewed
	fact.Verdict = response.Verdict
	fact.Findings = normalizeFindings(response.Findings)
	return fact
}

// reviewRequestDigest names the exact document handed to the model. It is
// recorded in the result so a later reader can tell which evidence was reviewed.
func reviewRequestDigest(req ReviewRequest) string {
	document := struct {
		TaskID      string                   `json:"task_id"`
		Candidate   m3workspace.CandidateKey `json:"candidate"`
		ManifestSHA string                   `json:"manifest_sha256"`
		FileCount   int                      `json:"file_count"`
		DiffSHA256  string                   `json:"diff_sha256"`
	}{
		TaskID:      req.TaskID,
		Candidate:   req.Candidate,
		ManifestSHA: digestJSON(req.Manifest),
		FileCount:   len(req.Files),
		DiffSHA256:  sha256HexText(req.Diff),
	}
	body, err := json.Marshal(document)
	if err != nil {
		return ""
	}
	return sha256HexText(string(body))
}

// normalizeFindings bounds and sanitizes model-produced findings into canonical
// vocabulary. It never copies control characters or unbounded text.
func normalizeFindings(findings []Finding) []Finding {
	if len(findings) == 0 {
		return nil
	}
	limit := len(findings)
	if limit > maxSemanticFindings {
		limit = maxSemanticFindings
	}
	normalized := make([]Finding, 0, limit)
	for _, finding := range findings[:limit] {
		code := normalizeFindingCode(finding.Code)
		if code == "" {
			continue
		}
		normalized = append(normalized, Finding{
			Code:     code,
			Path:     boundRelativePath(finding.Path),
			Message:  boundText(finding.Message, maxFindingFieldBytes),
			Blocking: finding.Blocking,
		})
	}
	return normalized
}

// normalizeFindingCode keeps a short lowercase identifier; anything else becomes
// the generic review_finding code.
func normalizeFindingCode(code string) string {
	code = strings.TrimSpace(code)
	if code == "" || len(code) > maxFindingFieldBytes {
		return "review_finding"
	}
	for _, character := range code {
		if (character >= 'a' && character <= 'z') || (character >= '0' && character <= '9') || character == '_' {
			continue
		}
		return "review_finding"
	}
	return code
}

// boundRelativePath keeps a worktree-relative slash path, or drops a path that is
// absolute, drive-prefixed or escapes the worktree. Model text never becomes a
// host path in a result.
func boundRelativePath(value string) string {
	value = strings.TrimSpace(value)
	if value == "" || len(value) > maxFindingFieldBytes || strings.ContainsRune(value, 0) {
		return ""
	}
	slashed := strings.ReplaceAll(value, "\\", "/")
	if strings.HasPrefix(slashed, "/") || strings.HasPrefix(slashed, "../") || slashed == ".." {
		return ""
	}
	if len(slashed) >= 2 && slashed[1] == ':' {
		return ""
	}
	return boundText(slashed, maxFindingFieldBytes)
}

// boundText strips control characters and bounds host or model text.
func boundText(value string, maxBytes int) string {
	var builder strings.Builder
	used := 0
	for _, character := range value {
		if character == '\n' || character == '\r' || character == '\t' {
			character = ' '
		}
		if character < 0x20 || character == 0x7f {
			continue
		}
		size := len(string(character))
		if used+size > maxBytes {
			break
		}
		builder.WriteRune(character)
		used += size
	}
	return builder.String()
}

// sha256HexText returns the lowercase hex SHA-256 of a text value.
func sha256HexText(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

// digestJSON hashes the canonical JSON encoding of one document value. An
// encoding failure falls back to the empty digest instead of panicking.
func digestJSON(value any) string {
	body, err := json.Marshal(value)
	if err != nil {
		return ""
	}
	return sha256HexText(string(body))
}
