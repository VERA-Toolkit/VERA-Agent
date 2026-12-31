// SPDX-License-Identifier: Apache-2.0

package skillcheck

import (
	"fmt"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
)

// Receipt verdicts.
const (
	ReceiptVerdictApproved = "approved"
	ReceiptVerdictRejected = "rejected"
)

// Receipt is the deterministic review evidence for one asset bundle. Its
// RuleVersion and EvidenceDigest are the values a review record binds to the
// release: rule version names the frozen rule tables, the evidence digest
// covers the asset digest, both report verdicts and every (metadata-only)
// finding. A bundle is approved only when the light review and, when scripts
// are present, the static script rules both pass.
type Receipt struct {
	Digest         string       `json:"digest"`
	RuleVersion    string       `json:"rule_version"`
	Verdict        string       `json:"verdict"`
	Light          LightReport  `json:"light"`
	Scripts        ScriptReport `json:"scripts"`
	EvidenceDigest string       `json:"evidence_digest"`
}

// Approved reports whether the review verdict allows the bundle.
func (r Receipt) Approved() bool { return r.Verdict == ReceiptVerdictApproved }

// Review runs the light review and the script rule set on a bundle and
// returns the deterministic receipt.
//
// The bundle is revalidated before any rule runs: the manifest must be valid
// and the carried files must match it exactly (size, SHA-256 and text rules),
// and a non-empty bundle.Digest must equal the recomputed manifest digest. A
// hand-built bundle with inconsistent files or a foreign digest is an error,
// never an approved receipt.
func Review(bundle skillasset.Bundle) (Receipt, error) {
	verified, err := revalidateBundle(bundle)
	if err != nil {
		return Receipt{}, err
	}
	bundle = verified
	digest, err := bundle.Manifest.Digest()
	if err != nil {
		return Receipt{}, err
	}
	receipt := Receipt{Digest: digest, RuleVersion: ReviewRuleVersion}
	receipt.Light = LightCheck(bundle)
	receipt.Scripts = ScriptCheck(bundle)
	if receipt.Light.Passed && receipt.Scripts.Passed {
		receipt.Verdict = ReceiptVerdictApproved
	} else {
		receipt.Verdict = ReceiptVerdictRejected
	}
	receipt.EvidenceDigest = receiptEvidenceDigest(receipt)
	return receipt, nil
}

// receiptEvidence is the canonical evidence payload hashed into
// Receipt.EvidenceDigest.
type receiptEvidence struct {
	Digest      string          `json:"digest"`
	RuleVersion string          `json:"rule_version"`
	Verdict     string          `json:"verdict"`
	Light       evidenceLight   `json:"light"`
	Scripts     evidenceScripts `json:"scripts"`
}

type evidenceLight struct {
	RuleVersion string    `json:"rule_version"`
	Passed      bool      `json:"passed"`
	Findings    []Finding `json:"findings"`
}

type evidenceScripts struct {
	RuleVersion string    `json:"rule_version"`
	Applicable  bool      `json:"applicable"`
	Passed      bool      `json:"passed"`
	Findings    []Finding `json:"findings"`
}

// receiptEvidenceDigest binds the asset digest, rule versions, verdicts and
// canonically sorted findings into one deterministic digest.
func receiptEvidenceDigest(receipt Receipt) string {
	payload := receiptEvidence{
		Digest:      receipt.Digest,
		RuleVersion: receipt.RuleVersion,
		Verdict:     receipt.Verdict,
		Light: evidenceLight{
			RuleVersion: receipt.Light.RuleVersion,
			Passed:      receipt.Light.Passed,
			Findings:    SortFindings(receipt.Light.Findings),
		},
		Scripts: evidenceScripts{
			RuleVersion: receipt.Scripts.RuleVersion,
			Applicable:  receipt.Scripts.Applicable,
			Passed:      receipt.Scripts.Passed,
			Findings:    SortFindings(receipt.Scripts.Findings),
		},
	}
	return evidenceDigest(payload)
}

// revalidateBundle rebuilds a bundle from its manifest and files, so a
// hand-constructed Bundle whose files or digest do not match the manifest can
// never reach a rule check or an approved receipt.
func revalidateBundle(bundle skillasset.Bundle) (skillasset.Bundle, error) {
	verified, err := skillasset.NewBundle(bundle.Manifest, bundle.Files)
	if err != nil {
		return skillasset.Bundle{}, err
	}
	if bundle.Digest != "" && bundle.Digest != verified.Digest {
		return skillasset.Bundle{}, fmt.Errorf("%w: bundle digest differs from the manifest digest", skillasset.ErrDigestMismatch)
	}
	return verified, nil
}
