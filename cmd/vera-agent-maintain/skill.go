// SPDX-License-Identifier: Apache-2.0

package main

// Skill capability governance maintenance subcommands. Like every capability
// write these are explicit operator actions with fixed trusted actors; nothing
// in the running dev host registers, reviews, grants or revokes a skill.
//
//	vera-agent-maintain capability skill-put -store-root DIR -dir SKILLDIR -name ID -version V
//	vera-agent-maintain capability skill-register -release-id ID -name ID -version V -digest D -owner OWNER [-release-digest RD]
//	vera-agent-maintain capability skill-review -release-id ID -review-id ID -digest D -release-digest RD -rule-version V -evidence-digest EV [-verdict approved|rejected]
//	vera-agent-maintain capability skill-grant -grant-id ID -name ID -version V -digest D -scope SCOPE [-subject-kind role|actor] -subject SUBJECT
//	vera-agent-maintain capability skill-revoke-release -revocation-id ID -release-id ID -reason TEXT
//
// The skill asset type is enabled only for these skill subcommands; the tool
// subcommands keep the default-off capability flag.

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
	"github.com/VERA-Toolkit/VERA-Agent/internal/skillcheck"
	capability "github.com/VERA-Toolkit/VERA-Capability"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// skillReleaseServerID is the origin namespace recorded for department
// self-produced skills (mirrors the capability release rows).
const skillReleaseServerID = "department"

// capabilityOpenWithSkills opens the authority with the additive skill asset
// type enabled. Only the skill maintenance subcommands use it.
func capabilityOpenWithSkills(ctx context.Context, dsn string) (capability.Authority, func(), error) {
	store, err := capability.Open(ctx, dsn, capability.WithSkillType(true))
	if err != nil {
		return nil, nil, err
	}
	return store, store.Close, nil
}

// runCapabilitySkillPut writes one skill asset directory into the
// content-addressed asset store and prints its manifest digest.
func runCapabilitySkillPut(args []string) int {
	fs := flag.NewFlagSet("vera-agent-maintain capability skill-put", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	storeRoot := fs.String("store-root", "", "absolute root of the content-addressed skill asset store (required)")
	dir := fs.String("dir", "", "skill asset directory containing SKILL.md (required)")
	name := fs.String("name", "", "exact skill id (required)")
	version := fs.String("version", "", "exact skill version (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*storeRoot) == "" || !filepath.IsAbs(*storeRoot) || strings.TrimSpace(*dir) == "" {
		fmt.Fprintln(os.Stderr, "capability skill-put: -store-root (absolute) and -dir are required")
		return 2
	}
	bundle, err := skillasset.LoadDir(*dir, skillasset.BuildInput{Name: *name, Version: *version})
	if err != nil {
		fmt.Fprintf(os.Stderr, "capability skill-put: asset invalid: %v\n", err)
		return 1
	}
	store, err := skillasset.NewStore(*storeRoot)
	if err != nil {
		fmt.Fprintln(os.Stderr, "capability skill-put:", err)
		return 2
	}
	digest, err := store.Put(bundle)
	if err != nil {
		fmt.Fprintf(os.Stderr, "capability skill-put: store: %v\n", err)
		return 1
	}
	fmt.Fprintf(os.Stdout, "skill asset stored: name=%s version=%s digest=%s files=%d\n",
		bundle.Manifest.Name, bundle.Manifest.Version, digest, len(bundle.Manifest.Files))
	return 0
}

// runCapabilitySkillRegister registers one skill release (identity + digest;
// no review and no grant is written here).
func runCapabilitySkillRegister(args []string) int {
	fs := flag.NewFlagSet("vera-agent-maintain capability skill-register", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	releaseID := fs.String("release-id", "", "caller-supplied stable release id (required)")
	name := fs.String("name", "", "exact skill id (required)")
	version := fs.String("version", "", "exact skill version (required)")
	digest := fs.String("digest", "", "exact asset digest (sha256:<64 hex>) of the stored skill (required)")
	releaseDigest := fs.String("release-digest", "", "release digest recorded on the release; default equals -digest")
	owner := fs.String("owner", "", "producing department identity, e.g. dept:platform (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*releaseID) == "" || strings.TrimSpace(*name) == "" || strings.TrimSpace(*version) == "" ||
		strings.TrimSpace(*digest) == "" || strings.TrimSpace(*owner) == "" {
		fmt.Fprintln(os.Stderr, "capability skill-register: -release-id, -name, -version, -digest and -owner are required")
		return 2
	}
	if _, err := skillasset.ParseDigest(*digest); err != nil {
		fmt.Fprintln(os.Stderr, "capability skill-register: -digest:", err)
		return 2
	}
	rd := *releaseDigest
	if strings.TrimSpace(rd) == "" {
		rd = *digest
	}
	manifest := capability.ReleaseManifest{
		Ref: contracts.CapabilityToolRef{
			ServerID: skillReleaseServerID, Version: *version, ToolName: *name, Digest: *digest,
		},
		ReleaseDigest:  rd,
		CapabilityType: capability.CapabilityTypeSkill,
		CapabilityID:   *name,
		SourceKind:     capability.SourceKindDepartment,
		Owner:          *owner,
	}
	dsn, err := capabilityDSN()
	if err != nil {
		fmt.Fprintln(os.Stderr, "capability skill-register:", err)
		return 2
	}
	ctx := context.Background()
	store, closeFn, err := capabilityOpenWithSkills(ctx, dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "capability skill-register: %s\n", failureClass(err))
		return 1
	}
	defer closeFn()
	actor := capability.TrustedActor{Subject: capRegistrarActor, Roles: []string{capRegistrarRole}}
	release, err := store.RegisterRelease(ctx, actor, capability.RegisterReleaseCommand{
		ReleaseID: contracts.ReleaseID(*releaseID), Manifest: manifest,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "capability skill-register: %s\n", failureClass(err))
		return 1
	}
	fmt.Fprintf(os.Stdout, "skill release registered: release_id=%s name=%s version=%s digest=%s\n",
		release.ReleaseID, release.Manifest.CapabilityID, release.Manifest.Ref.Version, release.Manifest.Ref.Digest)
	return 0
}

// runCapabilitySkillReview records one review of a skill release (the
// reviewer actor is the fixed governance reviewer).
func runCapabilitySkillReview(args []string) int {
	fs := flag.NewFlagSet("vera-agent-maintain capability skill-review", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	releaseID := fs.String("release-id", "", "release id being reviewed (required)")
	reviewID := fs.String("review-id", "", "caller-supplied stable review id (required)")
	digest := fs.String("digest", "", "exact asset digest bound to the review (required)")
	releaseDigest := fs.String("release-digest", "", "exact release digest bound to the review (required)")
	verdict := fs.String("verdict", "approved", "review verdict: approved or rejected")
	storeRoot := fs.String("store-root", "", "absolute asset store root used to run the deterministic review on the stored asset; when set and rule-version/evidence-digest are empty the receipt supplies them")
	name := fs.String("name", "", "exact skill id recorded on the stored asset (with -store-root)")
	version := fs.String("version", "", "exact skill version recorded on the stored asset (with -store-root)")
	ruleVersion := fs.String("rule-version", "", "rule set version the evidence was produced with (required unless computed from -store-root)")
	evidenceDigest := fs.String("evidence-digest", "", "evidence digest bound to the review (required unless computed from -store-root)")
	validUntil := fs.String("valid-until", "", "optional RFC3339 half-open expiry")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*releaseID) == "" || strings.TrimSpace(*reviewID) == "" || strings.TrimSpace(*digest) == "" ||
		strings.TrimSpace(*releaseDigest) == "" {
		fmt.Fprintln(os.Stderr, "capability skill-review: -release-id, -review-id, -digest and -release-digest are required")
		return 2
	}
	rule := strings.TrimSpace(*ruleVersion)
	evidence := strings.TrimSpace(*evidenceDigest)
	if strings.TrimSpace(*storeRoot) != "" && (rule == "" || evidence == "") {
		computed, err := runStoredAssetReview(*storeRoot, *name, *version, *digest)
		if err != nil {
			fmt.Fprintf(os.Stderr, "capability skill-review: deterministic review refused the asset: %v\n", err)
			return 1
		}
		rule, evidence = computed.RuleVersion, computed.EvidenceDigest
		fmt.Fprintf(os.Stdout, "skill review receipt: rule_version=%s evidence_digest=%s verdict=%s\n",
			computed.RuleVersion, computed.EvidenceDigest, computed.Verdict)
	}
	if rule == "" || evidence == "" {
		fmt.Fprintln(os.Stderr, "capability skill-review: -rule-version and -evidence-digest are required (or pass -store-root to run the deterministic review receipt)")
		return 2
	}
	cmd := capability.RecordReviewCommand{
		ReviewID: contracts.ReviewID(*reviewID), ReleaseID: contracts.ReleaseID(*releaseID),
		ReleaseDigest: *releaseDigest, ToolDigest: *digest,
		Verdict: capability.ReviewVerdict(*verdict), RuleVersion: rule, EvidenceDigest: evidence,
	}
	if *validUntil != "" {
		parsed, err := time.Parse(time.RFC3339, *validUntil)
		if err != nil {
			fmt.Fprintln(os.Stderr, "capability skill-review: -valid-until must be RFC3339")
			return 2
		}
		cmd.ValidUntil = &parsed
	}
	dsn, err := capabilityDSN()
	if err != nil {
		fmt.Fprintln(os.Stderr, "capability skill-review:", err)
		return 2
	}
	ctx := context.Background()
	store, closeFn, err := capabilityOpenWithSkills(ctx, dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "capability skill-review: %s\n", failureClass(err))
		return 1
	}
	defer closeFn()
	actor := capability.TrustedActor{Subject: capReviewerActor, Roles: []string{capReviewerRole}}
	record, err := store.RecordReview(ctx, actor, cmd)
	if err != nil {
		fmt.Fprintf(os.Stderr, "capability skill-review: %s\n", failureClass(err))
		return 1
	}
	fmt.Fprintf(os.Stdout, "skill review recorded: review_id=%s release_id=%s verdict=%s\n",
		record.ReviewID, record.ReleaseID, record.Verdict)
	return 0
}

// runCapabilitySkillGrant grants one exact skill (sub_key skill:<name>) to a
// scope subject.
func runCapabilitySkillGrant(args []string) int {
	fs := flag.NewFlagSet("vera-agent-maintain capability skill-grant", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	grantID := fs.String("grant-id", "", "caller-supplied stable grant id (required)")
	name := fs.String("name", "", "exact skill id (required)")
	version := fs.String("version", "", "exact skill version (required)")
	digest := fs.String("digest", "", "exact asset digest of the skill release (required)")
	scope := fs.String("scope", "", "exact trusted scope the grant covers (required)")
	subjectKind := fs.String("subject-kind", "role", "subject kind: actor or role")
	subject := fs.String("subject", "", "exact actor or role subject (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*grantID) == "" || strings.TrimSpace(*name) == "" || strings.TrimSpace(*version) == "" ||
		strings.TrimSpace(*digest) == "" || strings.TrimSpace(*scope) == "" || strings.TrimSpace(*subject) == "" {
		fmt.Fprintln(os.Stderr, "capability skill-grant: -grant-id, -name, -version, -digest, -scope and -subject are required")
		return 2
	}
	kind := capability.SubjectKind(*subjectKind)
	if kind != capability.SubjectActor && kind != capability.SubjectRole {
		fmt.Fprintln(os.Stderr, "capability skill-grant: -subject-kind must be actor or role")
		return 2
	}
	dsn, err := capabilityDSN()
	if err != nil {
		fmt.Fprintln(os.Stderr, "capability skill-grant:", err)
		return 2
	}
	ctx := context.Background()
	store, closeFn, err := capabilityOpenWithSkills(ctx, dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "capability skill-grant: %s\n", failureClass(err))
		return 1
	}
	defer closeFn()
	actor := capability.TrustedActor{Subject: capGrantorActor, Roles: []string{capGrantorRole}}
	grant, err := store.Grant(ctx, actor, capability.GrantCommand{
		GrantID: contracts.GrantID(*grantID), SubjectKind: kind, Subject: *subject, Scope: *scope,
		Ref: contracts.CapabilityToolRef{
			ServerID: skillReleaseServerID, Version: *version, ToolName: *name, Digest: *digest,
		},
		SubKey: capability.SkillSubKey(*name),
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "capability skill-grant: %s\n", failureClass(err))
		return 1
	}
	fmt.Fprintf(os.Stdout, "skill grant recorded: grant_id=%s skill=%s version=%s scope=%s subject_kind=%s subject=%s\n",
		grant.GrantID, grant.Ref.ToolName, grant.Ref.Version, grant.Scope, grant.SubjectKind, grant.Subject)
	return 0
}

// runCapabilitySkillRevokeRelease appends one soft revocation of a skill
// release (append-only; the row is kept).
func runCapabilitySkillRevokeRelease(args []string) int {
	fs := flag.NewFlagSet("vera-agent-maintain capability skill-revoke-release", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	revocationID := fs.String("revocation-id", "", "caller-supplied stable revocation id (required)")
	releaseID := fs.String("release-id", "", "release id to revoke (required)")
	reason := fs.String("reason", "", "bounded reason text (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*revocationID) == "" || strings.TrimSpace(*releaseID) == "" || strings.TrimSpace(*reason) == "" {
		fmt.Fprintln(os.Stderr, "capability skill-revoke-release: -revocation-id, -release-id and -reason are required")
		return 2
	}
	dsn, err := capabilityDSN()
	if err != nil {
		fmt.Fprintln(os.Stderr, "capability skill-revoke-release:", err)
		return 2
	}
	ctx := context.Background()
	store, closeFn, err := capabilityOpenWithSkills(ctx, dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "capability skill-revoke-release: %s\n", failureClass(err))
		return 1
	}
	defer closeFn()
	actor := capability.TrustedActor{Subject: capRevokerActor, Roles: []string{capRevokerRole}}
	revocation, err := store.RevokeRelease(ctx, actor, capability.RevokeReleaseCommand{
		RevocationID: contracts.RevocationID(*revocationID), ReleaseID: contracts.ReleaseID(*releaseID), Reason: *reason,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "capability skill-revoke-release: %s\n", failureClass(err))
		return 1
	}
	fmt.Fprintf(os.Stdout, "skill release revoked: revocation_id=%s target=%s\n", revocation.RevocationID, revocation.TargetID)
	return 0
}

// runStoredAssetReview retrieves the stored skill asset by digest, checks its
// manifest identity and runs the deterministic review (light check + script
// static rules). A rejected receipt is refused: only an approved asset yields
// a rule version and evidence digest to bind into RecordReview.
func runStoredAssetReview(storeRoot, name, version, digest string) (skillcheck.Receipt, error) {
	store, err := skillasset.NewStore(storeRoot)
	if err != nil {
		return skillcheck.Receipt{}, err
	}
	bundle, err := store.Get(digest)
	if err != nil {
		return skillcheck.Receipt{}, err
	}
	if bundle.Manifest.Name != name || bundle.Manifest.Version != version {
		return skillcheck.Receipt{}, fmt.Errorf("stored asset identity %s@%s differs from %s@%s",
			bundle.Manifest.Name, bundle.Manifest.Version, name, version)
	}
	receipt, err := skillcheck.Review(bundle)
	if err != nil {
		return skillcheck.Receipt{}, err
	}
	if !receipt.Approved() {
		return receipt, fmt.Errorf("review receipt rejected the asset (rule_version=%s evidence_digest=%s)",
			receipt.RuleVersion, receipt.EvidenceDigest)
	}
	return receipt, nil
}
