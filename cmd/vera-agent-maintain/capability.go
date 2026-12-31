// SPDX-License-Identifier: Apache-2.0

package main

// Explicit capability governance maintenance entry point. Every write below is
// an operator action: nothing in the running dev host automatically records a
// review, grants a capability, or revokes one. The trusted governance actors are
// fixed by subcommand and never come from a request body.
//
//	vera-agent-maintain capability migrate
//	vera-agent-maintain capability seed
//	vera-agent-maintain capability review -release-id ID -review-id ID -tool NAME -verdict approved|rejected -rule-version V -evidence-digest D [-valid-until RFC3339]
//	vera-agent-maintain capability grant -grant-id ID -tool NAME -scope SCOPE -subject-kind actor|role -subject SUBJECT
//	vera-agent-maintain capability revoke-grant -revocation-id ID -grant-id ID -reason TEXT
//	vera-agent-maintain capability revoke-release -revocation-id ID -release-id ID -reason TEXT

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/capabilitybuiltin"
	capability "github.com/VERA-Toolkit/VERA-Capability"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

const (
	capRegistrarActor = "builtin-compiler"
	capReviewerActor  = "builtin-reviewer"
	capGrantorActor   = "builtin-grantor"
	capRevokerActor   = "builtin-revoker"
	capRegistrarRole  = "capability-registrar"
	capReviewerRole   = "capability-reviewer"
	capGrantorRole    = "capability-grantor"
	capRevokerRole    = "capability-revoker"
)

func runCapability(args []string) int {
	if len(args) == 0 {
		capabilityUsage()
		return 2
	}
	switch args[0] {
	case "migrate":
		return runCapabilityMigrate(args[1:])
	case "seed":
		return runCapabilitySeed(args[1:])
	case "review":
		return runCapabilityReview(args[1:])
	case "grant":
		return runCapabilityGrant(args[1:])
	case "revoke-grant":
		return runCapabilityRevokeGrant(args[1:])
	case "revoke-release":
		return runCapabilityRevokeRelease(args[1:])
	case "skill-put":
		return runCapabilitySkillPut(args[1:])
	case "skill-register":
		return runCapabilitySkillRegister(args[1:])
	case "skill-review":
		return runCapabilitySkillReview(args[1:])
	case "skill-grant":
		return runCapabilitySkillGrant(args[1:])
	case "skill-revoke-release":
		return runCapabilitySkillRevokeRelease(args[1:])
	case "-h", "--help", "help":
		capabilityUsage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "capability: unknown subcommand %q\n", args[0])
		capabilityUsage()
		return 2
	}
}

func capabilityUsage() {
	fmt.Fprintln(os.Stderr, "usage: vera-agent-maintain capability <migrate|seed|review|grant|revoke-grant|revoke-release|skill-put|skill-register|skill-review|skill-grant|skill-revoke-release> [flags]")
	fmt.Fprintf(os.Stderr, "the PostgreSQL DSN is read from %s\n", dsnEnv)
}

func capabilityDSN() (string, error) {
	dsn := strings.TrimSpace(os.Getenv(dsnEnv))
	if dsn == "" {
		return "", errors.New("capability governance requires PostgreSQL: set " + dsnEnv)
	}
	return dsn, nil
}

func runCapabilityMigrate(args []string) int {
	fs := flag.NewFlagSet("vera-agent-maintain capability migrate", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	dsn, err := capabilityDSN()
	if err != nil {
		fmt.Fprintln(os.Stderr, "capability migrate:", err)
		return 2
	}
	result, err := capability.Migrate(context.Background(), dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "capability migrate: %s\n", failureClass(err))
		return 1
	}
	fmt.Fprintf(os.Stdout, "capability schema up to date: version=%d applied=%d\n", result.Version, len(result.Applied))
	return 0
}

func runCapabilitySeed(args []string) int {
	fs := flag.NewFlagSet("vera-agent-maintain capability seed", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	if err := fs.Parse(args); err != nil {
		return 2
	}
	dsn, err := capabilityDSN()
	if err != nil {
		fmt.Fprintln(os.Stderr, "capability seed:", err)
		return 2
	}
	ctx := context.Background()
	if _, err := capability.Migrate(ctx, dsn); err != nil {
		fmt.Fprintf(os.Stderr, "capability seed: migrate: %s\n", failureClass(err))
		return 1
	}
	store, err := capability.Open(ctx, dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "capability seed: %s\n", failureClass(err))
		return 1
	}
	defer store.Close()
	manifests := capabilitybuiltin.Compiled().Manifests()
	actor := capability.TrustedActor{Subject: capRegistrarActor, Roles: []string{capRegistrarRole}}
	for _, manifest := range manifests {
		if _, err := store.RegisterRelease(ctx, actor, capability.RegisterReleaseCommand{
			ReleaseID: manifest.ReleaseID,
			Manifest: capability.ReleaseManifest{
				Ref: manifest.Ref, ReleaseDigest: manifest.ReleaseDigest,
				CapabilityType: manifest.CapabilityType, CapabilityID: manifest.CapabilityID,
				SourceKind: manifest.SourceKind, Owner: manifest.Owner, DisplayAlias: manifest.DisplayAlias,
			},
		}); err != nil {
			fmt.Fprintf(os.Stderr, "capability seed: register %s: %s\n", manifest.Ref.ToolName, failureClass(err))
			return 1
		}
	}
	fmt.Fprintf(os.Stdout, "capability seed: registered=%d (releases only; no review or grant written)\n", len(manifests))
	return 0
}

// capabilityOpen opens the authority for one governance write. The schema must
// already be migrated to the version this binary expects; Open fails closed
// otherwise.
func capabilityOpen(ctx context.Context, dsn string) (capability.Authority, func(), error) {
	store, err := capability.Open(ctx, dsn)
	if err != nil {
		return nil, nil, err
	}
	return store, store.Close, nil
}

func compiledManifest(tool string) (capabilitybuiltin.Manifest, error) {
	manifest, ok := capabilitybuiltin.Compiled().Manifest(strings.TrimSpace(tool))
	if !ok {
		return capabilitybuiltin.Manifest{}, fmt.Errorf("unknown compiled builtin tool %q", tool)
	}
	return manifest, nil
}

func runCapabilityReview(args []string) int {
	fs := flag.NewFlagSet("vera-agent-maintain capability review", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	releaseID := fs.String("release-id", "", "release id (default: the compiled builtin manifest release id)")
	reviewID := fs.String("review-id", "", "caller-supplied stable review id (required)")
	tool := fs.String("tool", "", "builtin tool name (required)")
	verdict := fs.String("verdict", "approved", "review verdict: approved or rejected")
	ruleVersion := fs.String("rule-version", "", "review rule version (required)")
	evidenceDigest := fs.String("evidence-digest", "", "evidence digest bound to the review (required)")
	validUntil := fs.String("valid-until", "", "optional RFC3339 half-open expiry (now >= valid_until is expired)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*reviewID) == "" || strings.TrimSpace(*ruleVersion) == "" || strings.TrimSpace(*evidenceDigest) == "" {
		fmt.Fprintln(os.Stderr, "capability review: -review-id, -rule-version and -evidence-digest are required")
		return 2
	}
	manifest, err := compiledManifest(*tool)
	if err != nil {
		fmt.Fprintln(os.Stderr, "capability review:", err)
		return 2
	}
	cmd := capability.RecordReviewCommand{
		ReviewID: contracts.ReviewID(*reviewID), ReleaseID: manifest.ReleaseID,
		ReleaseDigest: manifest.ReleaseDigest, ToolDigest: manifest.Ref.Digest,
		Verdict: capability.ReviewVerdict(*verdict), RuleVersion: *ruleVersion, EvidenceDigest: *evidenceDigest,
	}
	if strings.TrimSpace(*releaseID) != "" {
		cmd.ReleaseID = contracts.ReleaseID(*releaseID)
	}
	if *validUntil != "" {
		parsed, err := time.Parse(time.RFC3339, *validUntil)
		if err != nil {
			fmt.Fprintln(os.Stderr, "capability review: -valid-until must be RFC3339")
			return 2
		}
		cmd.ValidUntil = &parsed
	}
	dsn, err := capabilityDSN()
	if err != nil {
		fmt.Fprintln(os.Stderr, "capability review:", err)
		return 2
	}
	ctx := context.Background()
	store, closeFn, err := capabilityOpen(ctx, dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "capability review: %s\n", failureClass(err))
		return 1
	}
	defer closeFn()
	actor := capability.TrustedActor{Subject: capReviewerActor, Roles: []string{capReviewerRole}}
	record, err := store.RecordReview(ctx, actor, cmd)
	if err != nil {
		fmt.Fprintf(os.Stderr, "capability review: %s\n", failureClass(err))
		return 1
	}
	fmt.Fprintf(os.Stdout, "capability review recorded: review_id=%s release_id=%s verdict=%s\n",
		record.ReviewID, record.ReleaseID, record.Verdict)
	return 0
}

func runCapabilityGrant(args []string) int {
	fs := flag.NewFlagSet("vera-agent-maintain capability grant", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	grantID := fs.String("grant-id", "", "caller-supplied stable grant id (required)")
	tool := fs.String("tool", "", "builtin tool name (required)")
	scope := fs.String("scope", "", "exact trusted scope the grant covers (required)")
	subjectKind := fs.String("subject-kind", "role", "subject kind: actor or role")
	subject := fs.String("subject", "", "exact actor or role subject (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*grantID) == "" || strings.TrimSpace(*scope) == "" || strings.TrimSpace(*subject) == "" {
		fmt.Fprintln(os.Stderr, "capability grant: -grant-id, -scope and -subject are required")
		return 2
	}
	kind := capability.SubjectKind(*subjectKind)
	if kind != capability.SubjectActor && kind != capability.SubjectRole {
		fmt.Fprintln(os.Stderr, "capability grant: -subject-kind must be actor or role")
		return 2
	}
	manifest, err := compiledManifest(*tool)
	if err != nil {
		fmt.Fprintln(os.Stderr, "capability grant:", err)
		return 2
	}
	dsn, err := capabilityDSN()
	if err != nil {
		fmt.Fprintln(os.Stderr, "capability grant:", err)
		return 2
	}
	ctx := context.Background()
	store, closeFn, err := capabilityOpen(ctx, dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "capability grant: %s\n", failureClass(err))
		return 1
	}
	defer closeFn()
	actor := capability.TrustedActor{Subject: capGrantorActor, Roles: []string{capGrantorRole}}
	grant, err := store.Grant(ctx, actor, capability.GrantCommand{
		GrantID: contracts.GrantID(*grantID), SubjectKind: kind, Subject: *subject,
		Scope: *scope, Ref: manifest.Ref, SubKey: manifest.SubKey,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "capability grant: %s\n", failureClass(err))
		return 1
	}
	fmt.Fprintf(os.Stdout, "capability grant recorded: grant_id=%s tool=%s scope=%s subject_kind=%s subject=%s\n",
		grant.GrantID, grant.Ref.ToolName, grant.Scope, grant.SubjectKind, grant.Subject)
	return 0
}

func runCapabilityRevokeGrant(args []string) int {
	fs := flag.NewFlagSet("vera-agent-maintain capability revoke-grant", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	revocationID := fs.String("revocation-id", "", "caller-supplied stable revocation id (required)")
	grantID := fs.String("grant-id", "", "grant id to revoke (required)")
	reason := fs.String("reason", "", "bounded revocation reason (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*revocationID) == "" || strings.TrimSpace(*grantID) == "" || strings.TrimSpace(*reason) == "" {
		fmt.Fprintln(os.Stderr, "capability revoke-grant: -revocation-id, -grant-id and -reason are required")
		return 2
	}
	dsn, err := capabilityDSN()
	if err != nil {
		fmt.Fprintln(os.Stderr, "capability revoke-grant:", err)
		return 2
	}
	ctx := context.Background()
	store, closeFn, err := capabilityOpen(ctx, dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "capability revoke-grant: %s\n", failureClass(err))
		return 1
	}
	defer closeFn()
	actor := capability.TrustedActor{Subject: capRevokerActor, Roles: []string{capRevokerRole}}
	revocation, err := store.RevokeGrant(ctx, actor, capability.RevokeGrantCommand{
		RevocationID: contracts.RevocationID(*revocationID), GrantID: contracts.GrantID(*grantID), Reason: *reason,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "capability revoke-grant: %s\n", failureClass(err))
		return 1
	}
	fmt.Fprintf(os.Stdout, "capability grant revoked: revocation_id=%s grant_id=%s\n", revocation.RevocationID, revocation.TargetID)
	return 0
}

func runCapabilityRevokeRelease(args []string) int {
	fs := flag.NewFlagSet("vera-agent-maintain capability revoke-release", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	revocationID := fs.String("revocation-id", "", "caller-supplied stable revocation id (required)")
	releaseID := fs.String("release-id", "", "release id to revoke (required)")
	reason := fs.String("reason", "", "bounded revocation reason (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if strings.TrimSpace(*revocationID) == "" || strings.TrimSpace(*releaseID) == "" || strings.TrimSpace(*reason) == "" {
		fmt.Fprintln(os.Stderr, "capability revoke-release: -revocation-id, -release-id and -reason are required")
		return 2
	}
	dsn, err := capabilityDSN()
	if err != nil {
		fmt.Fprintln(os.Stderr, "capability revoke-release:", err)
		return 2
	}
	ctx := context.Background()
	store, closeFn, err := capabilityOpen(ctx, dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "capability revoke-release: %s\n", failureClass(err))
		return 1
	}
	defer closeFn()
	actor := capability.TrustedActor{Subject: capRevokerActor, Roles: []string{capRevokerRole}}
	revocation, err := store.RevokeRelease(ctx, actor, capability.RevokeReleaseCommand{
		RevocationID: contracts.RevocationID(*revocationID), ReleaseID: contracts.ReleaseID(*releaseID), Reason: *reason,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "capability revoke-release: %s\n", failureClass(err))
		return 1
	}
	fmt.Fprintf(os.Stdout, "capability release revoked: revocation_id=%s release_id=%s\n", revocation.RevocationID, revocation.TargetID)
	return 0
}
