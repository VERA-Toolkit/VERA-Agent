// SPDX-License-Identifier: Apache-2.0

package m3review

import "testing"

// TestReviewPacketBoundsContract pins the review packet domain bounds to the
// cross-repo contract fixture docs/contracts/review-packet/bounds.json in the
// the shared review-packet contract. Changing a value here requires the same change in
// the fixture, the Client mirror (reviewwire.go) and
// scripts/contracts/check-review-packet-bounds.py.
func TestReviewPacketBoundsContract(t *testing.T) {
	const (
		wantManifestBytes   = 1 << 20
		wantClassBytes      = 64 << 10
		wantTotalBytes      = 256 << 10
		wantReferenceBytes  = 512
		wantOperationIDSize = 256
	)
	if MaxCandidateManifestBytes != wantManifestBytes {
		t.Fatalf("MaxCandidateManifestBytes = %d; want contract value %d", MaxCandidateManifestBytes, wantManifestBytes)
	}
	if MaxEvidenceContentBytes != wantClassBytes {
		t.Fatalf("MaxEvidenceContentBytes = %d; want contract value %d", MaxEvidenceContentBytes, wantClassBytes)
	}
	if MaxEvidenceContentTotalBytes != wantTotalBytes {
		t.Fatalf("MaxEvidenceContentTotalBytes = %d; want contract value %d", MaxEvidenceContentTotalBytes, wantTotalBytes)
	}
	if maxEvidenceRefBytes != wantReferenceBytes {
		t.Fatalf("maxEvidenceRefBytes = %d; want contract value %d", maxEvidenceRefBytes, wantReferenceBytes)
	}
	if maxOperationIDBytes != wantOperationIDSize {
		t.Fatalf("maxOperationIDBytes = %d; want contract value %d", maxOperationIDBytes, wantOperationIDSize)
	}
}
