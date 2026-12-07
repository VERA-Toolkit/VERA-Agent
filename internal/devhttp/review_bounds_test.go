// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3review"
)

// TestReviewCreateBodyBoundCoversEscapedWorstCase pins the review route body
// bound and proves it covers the JSON-escaping worst case of the content bound.
// The shared cross-repo bounds contract lives in the maintainers' contract
// repository, not in this module.
func TestReviewCreateBodyBoundCoversEscapedWorstCase(t *testing.T) {
	const (
		wantBodyBytes   = 4 << 20
		envelopeBytes   = 64 << 10
		escapeWorstCase = 6
	)
	if maxReviewCreateBodyBytes != wantBodyBytes {
		t.Fatalf("maxReviewCreateBodyBytes = %d; want contract value %d", maxReviewCreateBodyBytes, wantBodyBytes)
	}
	worstCase := m3review.MaxCandidateManifestBytes +
		escapeWorstCase*m3review.MaxEvidenceContentTotalBytes +
		envelopeBytes
	if worstCase > maxReviewCreateBodyBytes {
		t.Fatalf("worst-case escaped review packet = %d bytes; body bound = %d bytes", worstCase, maxReviewCreateBodyBytes)
	}
	t.Logf("worst-case escaped review packet = %d bytes; body bound = %d bytes", worstCase, maxReviewCreateBodyBytes)
}
