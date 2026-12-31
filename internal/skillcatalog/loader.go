// SPDX-License-Identifier: Apache-2.0

package skillcatalog

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillassembly"
	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
	"github.com/VERA-Toolkit/VERA-Agent/internal/skillcheck"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// ErrIdentityMismatch reports a verified bundle whose manifest identity differs
// from the requested release identity (a digest reused across id or version).
var ErrIdentityMismatch = errors.New("skillcatalog: asset identity differs from the requested release")

// Closed refusal reason codes of the loader. Authority decision reasons
// (allowed, release_unknown, release_revoked, review_missing, review_rejected,
// review_expired, grant_missing, grant_revoked, capability_input_invalid) are
// passed through verbatim when they deny a load.
const (
	ReasonInvalidRequest           = "invalid_request"
	ReasonReleaseUnconfigured      = "release_unconfigured"
	ReasonAuthorizationUnavailable = "authorization_unavailable"
	ReasonAssetUnavailable         = "asset_unavailable"
	ReasonIdentityMismatch         = "identity_mismatch"
	ReasonRulesRejected            = "rules_rejected"
	ReasonInjectionQuarantine      = "injection_quarantine"
	ReasonAssetTooLarge            = "asset_too_large_for_context"
	ReasonContentInvalid           = "content_invalid"
	ReasonAuditUnavailable         = "audit_unavailable"
)

// Loader implements contracts.SkillLoader: the single controlled load path.
// Every call authorizes against current authority facts, retrieves and
// verifies the asset, re-runs the deterministic rule and injection gates and
// audits the outcome. It never grants any tool or script permission.
type Loader struct {
	store      *skillasset.Store
	authorizer contracts.CapabilityAssetAuthorizer
	audit      contracts.AuditSink
	releases   map[string]Release
	now        func() time.Time
}

// NewLoader builds the loader. All four dependencies are required: an asset
// store, the authority asset authorizer port, the audit sink and the
// configured releases. There is no un-audited or un-authorized load path.
func NewLoader(store *skillasset.Store, authorizer contracts.CapabilityAssetAuthorizer, audit contracts.AuditSink, releases []Release, opts Options) (*Loader, error) {
	if store == nil {
		return nil, errors.New("skillcatalog: loader requires an asset store")
	}
	if authorizer == nil {
		return nil, errors.New("skillcatalog: loader requires a capability asset authorizer")
	}
	if audit == nil {
		return nil, errors.New("skillcatalog: loader requires an audit sink")
	}
	_, index, err := indexReleases(releases)
	if err != nil {
		return nil, err
	}
	return &Loader{
		store:      store,
		authorizer: authorizer,
		audit:      audit,
		releases:   index,
		now:        newClock(opts.Clock),
	}, nil
}

// LoadSkill authorizes, retrieves, verifies and audits one skill load.
//
// Refusals return a result with Admitted=false and the closed reason code plus
// a nil error (unless the refusal could not be audited, in which case the
// audit error is joined). An admitted result is returned only after the audit
// record was written.
func (l *Loader) LoadSkill(ctx context.Context, caller contracts.TrustedCaller, req contracts.SkillLoadRequest) (contracts.SkillLoadResult, error) {
	if err := validateCaller(caller); err != nil {
		return contracts.SkillLoadResult{}, err
	}
	if err := validateLoadRequest(req); err != nil {
		return l.refuse(ctx, caller, req, ReasonInvalidRequest, "", nil, 0)
	}
	release, ok := l.releases[releaseKey(req.Ref)]
	if !ok {
		return l.refuse(ctx, caller, req, ReasonReleaseUnconfigured, "", nil, 0)
	}
	result, releaseID, allowed, authErr := l.authorize(ctx, caller, req)
	if !allowed {
		return result, authErr
	}
	return l.loadAuthorized(ctx, caller, req, release, releaseID)
}

// authorize reads the authority decision for the exact request. It returns
// (refusedResult, releaseID, true, nil) when the decision allowed the load and
// (refusedResult, "", false, auditErr) otherwise.
func (l *Loader) authorize(ctx context.Context, caller contracts.TrustedCaller, req contracts.SkillLoadRequest) (contracts.SkillLoadResult, string, bool, error) {
	decision, err := l.authorizer.AuthorizeCapability(ctx, caller, req.Ref, req.SubKey)
	if err != nil {
		result, auditErr := l.refuse(ctx, caller, req, ReasonAuthorizationUnavailable, "", nil, 0)
		return result, "", false, auditErr
	}
	if !decision.Allowed {
		result, auditErr := l.refuse(ctx, caller, req, string(decision.Reason), string(decision.ReleaseID), nil, 0)
		return result, "", false, auditErr
	}
	if decision.Ref != req.Ref || decision.SubKey != req.SubKey ||
		decision.Reason != contracts.AuthorizationReasonAllowed ||
		decision.GrantID == "" || decision.ReleaseID == "" || decision.ReviewID == "" ||
		decision.ObservedAt.IsZero() {
		result, auditErr := l.refuse(ctx, caller, req, ReasonAuthorizationUnavailable, string(decision.ReleaseID), nil, 0)
		return result, "", false, auditErr
	}
	return contracts.SkillLoadResult{}, string(decision.ReleaseID), true, nil
}

// loadAuthorized runs the retrieval, verification, rule, injection and
// assembly stages for an authorized request.
func (l *Loader) loadAuthorized(ctx context.Context, caller contracts.TrustedCaller, req contracts.SkillLoadRequest, release Release, releaseID string) (contracts.SkillLoadResult, error) {
	bundle, err := l.store.Get(req.Ref.Digest)
	if err != nil {
		return l.refuse(ctx, caller, req, ReasonAssetUnavailable, releaseID, nil, 0)
	}
	if bundle.Manifest.Name != req.Ref.ID || bundle.Manifest.Version != req.Ref.Version {
		return l.refuse(ctx, caller, req, ReasonIdentityMismatch, releaseID, nil, 0)
	}
	receipt, err := skillcheck.Review(bundle)
	if err != nil {
		return l.refuse(ctx, caller, req, ReasonContentInvalid, releaseID, nil, 0)
	}
	if !receipt.Approved() {
		return l.refuse(ctx, caller, req, ReasonRulesRejected, releaseID, findingRules(receipt), 0)
	}
	injection, err := skillcheck.Inspect(bundle, skillcheck.Source{Class: release.SourceClass, Freshness: release.Freshness})
	if err != nil {
		return l.refuse(ctx, caller, req, ReasonContentInvalid, releaseID, nil, 0)
	}
	if !injection.Admitted {
		return l.refuse(ctx, caller, req, ReasonInjectionQuarantine, releaseID, injectionRules(injection), 0)
	}
	content, err := skillassembly.BuildContent(bundle, skillassembly.Labels{
		SourceLevel: injection.Label.SourceLevel,
		Freshness:   injection.Label.Freshness,
		LowTrust:    injection.LowTrust,
	})
	if err != nil {
		reason := ReasonContentInvalid
		if errors.Is(err, skillassembly.ErrEntryTooLarge) {
			reason = ReasonAssetTooLarge
		}
		return l.refuse(ctx, caller, req, reason, releaseID, nil, 0)
	}
	length := len(skillassembly.RenderText(content))
	if auditErr := l.record(ctx, caller, req, "allowed", "allowed", releaseID, nil, length); auditErr != nil {
		return contracts.SkillLoadResult{Admitted: false, Reason: ReasonAuditUnavailable},
			fmt.Errorf("skillcatalog: record admitted skill load: %w", auditErr)
	}
	return contracts.SkillLoadResult{Admitted: true, Content: &content}, nil
}

// validateLoadRequest checks the exact request shape: valid asset ref, the
// exact skill sub_key of the requested id.
func validateLoadRequest(req contracts.SkillLoadRequest) error {
	if err := req.Ref.Validate(); err != nil {
		return err
	}
	if req.SubKey != contracts.SkillSubKey(req.Ref.ID) {
		return errors.New("skillcatalog: load request sub_key must equal the exact skill sub_key")
	}
	return nil
}

// refuse records one refusal and returns the refused result plus any audit
// error (the refusal is still returned).
func (l *Loader) refuse(ctx context.Context, caller contracts.TrustedCaller, req contracts.SkillLoadRequest, reason, releaseID string, findings []string, length int) (contracts.SkillLoadResult, error) {
	auditErr := l.record(ctx, caller, req, "refused", reason, releaseID, findings, length)
	result := contracts.SkillLoadResult{Admitted: false, Reason: reason}
	if auditErr != nil {
		return result, fmt.Errorf("skillcatalog: record refused skill load: %w", auditErr)
	}
	return result, nil
}

// record writes one metadata-only AuditEvent for a load outcome. The event
// never carries skill text or matched content.
func (l *Loader) record(ctx context.Context, caller contracts.TrustedCaller, req contracts.SkillLoadRequest, outcome, reason, releaseID string, findings []string, contentLength int) error {
	event := contracts.AuditEvent{
		OccurredAt:    l.now().UTC(),
		Event:         "skill_load",
		Outcome:       outcome,
		Reason:        reason,
		Kind:          "skill",
		TargetKind:    "skill_release",
		TargetID:      releaseID,
		SkillID:       req.Ref.ID,
		Version:       req.Ref.Version,
		Digest:        req.Ref.Digest,
		Scope:         req.Scope,
		Caller:        caller.Subject,
		Actor:         caller.Subject,
		ContentLength: contentLength,
		FindingRules:  findings,
	}
	if err := l.audit.Emit(ctx, event); err != nil {
		return err
	}
	return nil
}

// findingRules extracts the sorted unique rule identifiers of a rejected
// receipt (metadata only, never matched text).
func findingRules(receipt skillcheck.Receipt) []string {
	return uniqueRules(append(append([]skillcheck.Finding(nil), receipt.Light.Findings...), receipt.Scripts.Findings...))
}

// injectionRules extracts the sorted unique rule identifiers of an injection
// decision that refused admission.
func injectionRules(decision skillcheck.InjectionDecision) []string {
	return uniqueRules(decision.Findings)
}

func uniqueRules(findings []skillcheck.Finding) []string {
	seen := make(map[string]struct{}, len(findings))
	out := make([]string, 0, len(findings))
	for _, finding := range findings {
		if _, duplicate := seen[finding.Rule]; duplicate {
			continue
		}
		seen[finding.Rule] = struct{}{}
		out = append(out, finding.Rule)
	}
	sortStrings(out)
	return out
}

func sortStrings(values []string) {
	for i := 1; i < len(values); i++ {
		for j := i; j > 0 && values[j] < values[j-1]; j-- {
			values[j], values[j-1] = values[j-1], values[j]
		}
	}
}
