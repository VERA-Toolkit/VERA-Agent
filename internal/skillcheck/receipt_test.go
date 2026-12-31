// SPDX-License-Identifier: Apache-2.0

package skillcheck_test

import (
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
	"github.com/VERA-Toolkit/VERA-Agent/internal/skillcheck"
)

func TestReviewApprovesDocumentationSkill(t *testing.T) {
	bundle := makeBundle(t, map[string]string{
		"SKILL.md":                skillDoc("Read [the checklist](references/checklist.md).\n"),
		"references/checklist.md": "# Checklist\n\nCheck the facts.\n",
	})
	receipt, err := skillcheck.Review(bundle)
	if err != nil {
		t.Fatalf("Review: %v", err)
	}
	if !receipt.Approved() || receipt.Verdict != skillcheck.ReceiptVerdictApproved {
		t.Fatalf("receipt = %+v, want approved", receipt)
	}
	if receipt.RuleVersion != skillcheck.ReviewRuleVersion {
		t.Fatalf("rule version = %q, want %q", receipt.RuleVersion, skillcheck.ReviewRuleVersion)
	}
	if receipt.Digest != bundle.Digest {
		t.Fatalf("receipt digest = %q, want bundle digest %q", receipt.Digest, bundle.Digest)
	}
	if !receipt.Light.Passed || receipt.Light.RuleVersion != skillcheck.LightRuleVersion {
		t.Fatalf("light report = %+v", receipt.Light)
	}
	if receipt.Scripts.Applicable || !receipt.Scripts.Passed || receipt.Scripts.RuleVersion != skillcheck.ScriptRuleVersion {
		t.Fatalf("script report = %+v", receipt.Scripts)
	}
	if _, err := skillasset.ParseDigest(receipt.EvidenceDigest); err != nil {
		t.Fatalf("evidence digest %q is malformed: %v", receipt.EvidenceDigest, err)
	}
	again, err := skillcheck.Review(bundle)
	if err != nil {
		t.Fatalf("Review again: %v", err)
	}
	if again.EvidenceDigest != receipt.EvidenceDigest {
		t.Fatalf("evidence digest is not deterministic")
	}
}

// TestReviewGoldenEvidenceDigest pins the deterministic evidence digest for a
// fixed fixture bundle. A change means the receipt evidence algorithm or the
// rule tables changed.
func TestReviewGoldenEvidenceDigest(t *testing.T) {
	bundle := makeBundle(t, map[string]string{
		"SKILL.md":                skillDoc("Read [the checklist](references/checklist.md).\n"),
		"references/checklist.md": "# Checklist\n\nCheck the facts.\n",
	})
	receipt, err := skillcheck.Review(bundle)
	if err != nil {
		t.Fatalf("Review: %v", err)
	}
	const golden = "sha256:9e5c2c689d3e59ea25daf53e1dfbaa68dcf73d7ab51bbf100b322d7e2304881e"
	if receipt.EvidenceDigest != golden {
		t.Fatalf("evidence digest = %s, want golden %s", receipt.EvidenceDigest, golden)
	}
}

func TestReviewRejectsFailingScripts(t *testing.T) {
	clean := makeBundle(t, map[string]string{
		"SKILL.md":            skillDoc("Body.\n"),
		"scripts/checksum.sh": "#!/bin/sh\nsha256sum \"$1\"\n",
	})
	cleanReceipt, err := skillcheck.Review(clean)
	if err != nil {
		t.Fatalf("Review clean: %v", err)
	}
	if !cleanReceipt.Approved() || !cleanReceipt.Scripts.Applicable {
		t.Fatalf("clean receipt = %+v", cleanReceipt)
	}
	bad := makeBundle(t, map[string]string{
		"SKILL.md":         skillDoc("Body.\n"),
		"scripts/fetch.sh": "#!/bin/sh\ncurl https://example.com\n",
	})
	badReceipt, err := skillcheck.Review(bad)
	if err != nil {
		t.Fatalf("Review bad: %v", err)
	}
	if badReceipt.Approved() || badReceipt.Verdict != skillcheck.ReceiptVerdictRejected {
		t.Fatalf("bad receipt = %+v, want rejected", badReceipt)
	}
	if !badReceipt.Light.Passed {
		t.Fatalf("light report should still pass for the bad script fixture: %+v", badReceipt.Light)
	}
	if badReceipt.Scripts.Passed || len(badReceipt.Scripts.Findings) == 0 {
		t.Fatalf("script report = %+v, want failing findings", badReceipt.Scripts)
	}
	if badReceipt.EvidenceDigest == cleanReceipt.EvidenceDigest {
		t.Fatalf("evidence digest unchanged across approved and rejected receipts")
	}
}

func TestReviewRejectsFailingLightCheck(t *testing.T) {
	bundle := makeBundle(t, map[string]string{
		"SKILL.md": skillDoc("Read [missing](references/nope.md).\n"),
	})
	receipt, err := skillcheck.Review(bundle)
	if err != nil {
		t.Fatalf("Review: %v", err)
	}
	if receipt.Approved() || receipt.Light.Passed {
		t.Fatalf("receipt = %+v, want rejected by light check", receipt)
	}
	if receipt.Scripts.Applicable || !receipt.Scripts.Passed {
		t.Fatalf("script report = %+v, want not applicable and passed", receipt.Scripts)
	}
}

func TestReviewRejectsInvalidManifest(t *testing.T) {
	if _, err := skillcheck.Review(skillasset.Bundle{}); err == nil {
		t.Fatalf("Review of an empty bundle must fail")
	}
}
