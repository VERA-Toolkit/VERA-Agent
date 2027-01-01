// SPDX-License-Identifier: Apache-2.0

package main

// Capability mode composition root. The dev host exposes tool surfaces only
// under VERA_AGENT_CAPABILITY_MODE=required with a real PostgreSQL capability
// schema and a constructed authority. The static builtin releases are seeded
// idempotently (RegisterRelease only); reviews and grants are explicit operator
// actions through the maintenance entry point and are never created here.
//
// Any other value (or absence) of the mode variable keeps every tool surface
// disabled and fails startup closed when a tool surface was requested. The
// SQLite bootstrap path never attaches the authority: it can start only without
// tool surfaces and logs NOT GOVERNED.

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/capabilitybuiltin"
	"github.com/VERA-Toolkit/VERA-Agent/internal/mcpagent"
	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/skillcatalog"
	capability "github.com/VERA-Toolkit/VERA-Capability"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

const (
	// capabilityModeEnv is the single frozen switch of the governed tool
	// surface. required is the only value that can start tool surfaces.
	capabilityModeEnv      = "VERA_AGENT_CAPABILITY_MODE"
	capabilityModeRequired = "required"
	// capabilityCallerSubject/Role are the host-trusted service identity the
	// dev host injects into runs. They are host configuration constants, never
	// model or request fields. Grants may target this actor or the agent-runtime
	// role.
	capabilityCallerSubject = "service:vera-agent"
	capabilityCallerRole    = "agent-runtime"
	// Builtin seed governance actors. Each explicit governance step uses a
	// distinct trusted actor/role; startup only ever plays the registrar role.
	builtinRegistrarActor = "builtin-compiler"
	roleRegistrar         = "capability-registrar"
)

// capabilityCaller returns the host-trusted service caller (Scope is filled by
// runflow from the trusted turn/task scope at each call).
func capabilityCaller() contracts.TrustedCaller {
	return contracts.TrustedCaller{Subject: capabilityCallerSubject, Roles: []string{capabilityCallerRole}}
}

// constructionDenyAll is a fail-closed placeholder authorizer used only while
// building a not-governed host that is guaranteed to be refused before the
// listener opens. It denies every call, so even a programming error cannot make
// an ungoverned tool call succeed. It is never installed on a serving host.
type constructionDenyAll struct{}

func (constructionDenyAll) Authorize(context.Context, contracts.TrustedCaller, contracts.CapabilityToolRef, string) (contracts.AuthorizationDecision, error) {
	return contracts.AuthorizationDecision{
		Allowed: false, Reason: contracts.AuthorizationReasonReleaseUnknown,
	}, nil
}

// toolSurfaceRequested reports whether the flags ask for any tool surface: the
// M2 read-only tool seam, an M3 controlled-change surface (including the legacy
// direct tool route or the bounded shell), or the group worker surface.
func toolSurfaceRequested(opts *devFlags) bool {
	if opts == nil {
		return false
	}
	value := func(p *string) string {
		if p == nil {
			return ""
		}
		return strings.TrimSpace(*p)
	}
	values := []string{
		value(opts.workspaceRoot), value(opts.m3WorktreeBase), value(opts.m3TargetRepo), value(opts.m3VerifyManifest),
		value(opts.m3FileTier), value(opts.m3NetworkTier), value(opts.m3ShellWriteDomain),
		value(opts.groupWorkspaceRoot), value(opts.groupFileA), value(opts.groupFileB),
	}
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return true
		}
	}
	if backend := value(opts.m3ShellBackend); backend != "" && backend != "none" {
		return true
	}
	reviewer := value(opts.m3PrecheckReviewer)
	if reviewer != "" && reviewer != "none" {
		return true
	}
	return mcpFlagOn(opts)
}

// initCapability resolves the capability mode and constructs the authority when
// governed. It never silently degrades a requested tool surface.
func (h *devHost) initCapability(ctx context.Context, opts *devFlags) error {
	mode := strings.TrimSpace(os.Getenv(capabilityModeEnv))
	requested := toolSurfaceRequested(opts)
	h.capabilityCaller = capabilityCaller()
	if mode != capabilityModeRequired {
		// Not governed: no authority is constructed; any tool surface request is
		// refused before listening. A pure text host may still start.
		h.capabilityAuthorizer = constructionDenyAll{}
		reason := "VERA_AGENT_CAPABILITY_MODE is not required"
		if mode != "" {
			reason = fmt.Sprintf("unsupported capability mode %q", mode)
		}
		h.capabilityLine = "capability: NOT GOVERNED (tool surfaces disabled; reason=" + reason + ")"
		if requested {
			h.capabilityRefusal = fmt.Errorf("tool surfaces require %s=%s and a PostgreSQL capability authority (got %q)",
				capabilityModeEnv, capabilityModeRequired, mode)
		}
		return nil
	}

	dsn := strings.TrimSpace(os.Getenv(dsnEnv))
	if dsn == "" {
		return errors.New("capability mode required needs " + dsnEnv)
	}
	pool, ok := h.signalDB.(*pgstore.Pool)
	if !ok || pool == nil {
		return errors.New("capability mode required needs the PostgreSQL backend (the SQLite bootstrap path has no authority)")
	}
	// Startup never migrates or upgrades the capability schema: missing schema,
	// a different ledger version or an unreachable DSN must fail closed before
	// listening. Migrations are an explicit operator action through
	// `vera-agent-maintain capability migrate`. Open runs CheckSchema after the
	// connection ping.
	openOpts := make([]capability.Option, 0, 2)
	if skillFlagOn(opts) {
		// The additive skill asset type is enabled only when the operator
		// opted in with --skills=on; the default host keeps the tool-only
		// capability flag off.
		openOpts = append(openOpts, capability.WithSkillType(true))
	}
	if mcpFlagOn(opts) {
		// The additive MCP asset type is enabled only when the operator
		// opted in with --mcp=on; the default host keeps it off.
		openOpts = append(openOpts, capability.WithMCPType(true))
	}
	store, err := capability.Open(ctx, dsn, openOpts...)
	if err != nil {
		return fmt.Errorf("capability schema/authority: %w", err)
	}
	registered, err := seedBuiltinReleases(ctx, store)
	if err != nil {
		store.Close()
		return fmt.Errorf("seed compiled builtin releases: %w", err)
	}
	h.capabilityStore = store
	h.capabilityAuthorizer = store
	h.capabilityLine = fmt.Sprintf("capability: governed (mode=%s, schema=%d, releases=%d)",
		capabilityModeRequired, capability.SchemaVersion, registered)
	return nil
}

// seedBuiltinReleases idempotently registers the compiled builtin Release
// manifests as the trusted registrar actor. It writes ONLY Release rows: no
// ReviewRecord and no Grant is ever created automatically.
func seedBuiltinReleases(ctx context.Context, store capability.Authority) (int, error) {
	manifests := capabilitybuiltin.Compiled().Manifests()
	actor := capability.TrustedActor{Subject: builtinRegistrarActor, Roles: []string{roleRegistrar}}
	for _, manifest := range manifests {
		_, err := store.RegisterRelease(ctx, actor, capability.RegisterReleaseCommand{
			ReleaseID: manifest.ReleaseID,
			Manifest: capability.ReleaseManifest{
				Ref:            manifest.Ref,
				ReleaseDigest:  manifest.ReleaseDigest,
				CapabilityType: manifest.CapabilityType,
				CapabilityID:   manifest.CapabilityID,
				SourceKind:     manifest.SourceKind,
				Owner:          manifest.Owner,
				DisplayAlias:   manifest.DisplayAlias,
			},
		})
		if err != nil {
			return 0, fmt.Errorf("register %s: %w", manifest.Ref.ToolName, err)
		}
	}
	return len(manifests), nil
}

// capabilityStatusLine returns the startup capability line. A manually built
// devHost in unit tests that never ran the composition root is labelled NOT
// GOVERNED rather than printing an empty line.
func (h *devHost) capabilityStatusLine() string {
	if h.capabilityLine != "" {
		return h.capabilityLine
	}
	return "capability: NOT GOVERNED (tool surfaces disabled; reason=capability not initialized)"
}

// capabilityGateConfigured reports whether the host was actually governed at
// startup (a real authority, not the construction placeholder).
func (h *devHost) capabilityGoverned() bool {
	return h.capabilityStore != nil
}

// capabilityAssetAuthorizer adapts the authority's skill asset read port
// (AuthorizeCapability over capability.CapabilityRef) to the neutral
// contracts.CapabilityAssetAuthorizer the runtime consumes. Every call reads
// the authority's current committed facts; nothing is cached here.
type capabilityAssetAuthorizer struct{ store *capability.Store }

// AuthorizeCapability implements contracts.CapabilityAssetAuthorizer.
func (a capabilityAssetAuthorizer) AuthorizeCapability(ctx context.Context, caller contracts.TrustedCaller, ref contracts.CapabilityAssetRef, subKey string) (contracts.AssetAuthorizationDecision, error) {
	decision, err := a.store.AuthorizeCapability(ctx, caller, capability.CapabilityRef{
		Type:    ref.Type,
		ID:      ref.ID,
		Version: ref.Version,
		Digest:  ref.Digest,
	}, subKey)
	if err != nil {
		return contracts.AssetAuthorizationDecision{}, err
	}
	return contracts.AssetAuthorizationDecision{
		Allowed:    decision.Allowed,
		Reason:     decision.Reason,
		GrantID:    decision.GrantID,
		ReleaseID:  decision.ReleaseID,
		ReviewID:   decision.ReviewID,
		ObservedAt: decision.ObservedAt,
		Ref: contracts.CapabilityAssetRef{
			Type:    decision.Ref.Type,
			ID:      decision.Ref.ID,
			Version: decision.Ref.Version,
			Digest:  decision.Ref.Digest,
		},
		SubKey: decision.SubKey,
	}, nil
}

// listConfiguredSkillReleases reads the authority's skill releases (active and
// revoked) and maps them to the runtime catalog release list. Revoked rows are
// kept so the loader reaches the authority's own refusal; the catalog hides
// them.
func listConfiguredSkillReleases(ctx context.Context, store *capability.Store) ([]skillcatalog.Release, error) {
	assets, err := store.ListSkillReleases(ctx)
	if err != nil {
		return nil, err
	}
	releases := make([]skillcatalog.Release, 0, len(assets))
	for _, asset := range assets {
		sourceClass, err := skillSourceClass(asset.Source)
		if err != nil {
			return nil, fmt.Errorf("skill %s@%s: %w", asset.Name, asset.Version, err)
		}
		releases = append(releases, skillcatalog.Release{
			Ref: contracts.CapabilityAssetRef{
				Type:    contracts.CapabilityAssetTypeSkill,
				ID:      asset.Name,
				Version: asset.Version,
				Digest:  asset.BodyDigest,
			},
			SourceClass: sourceClass,
			Revoked:     asset.Lifecycle == capability.LifecycleRevoked,
		})
	}
	return releases, nil
}

// skillSourceClass maps the authority's closed skill source vocabulary to the
// runtime injection source class.
func skillSourceClass(source capability.SkillSource) (string, error) {
	switch source {
	case capability.SourceKindDepartment:
		return skillcatalog.SourceClassDepartment, nil
	default:
		return "", fmt.Errorf("unsupported skill source %q", source)
	}
}

// capabilityMCPReleaseLister adapts the governed capability store read-only
// MCP listing to the agent catalog release seam. It lives beside the other
// composition-root capability seams.
type capabilityMCPReleaseLister struct{ store *capability.Store }

func (l capabilityMCPReleaseLister) ListMCPReleases(ctx context.Context) ([]mcpagent.ReleaseRecord, error) {
	rows, err := l.store.ListMCPReleaseReviewStates(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]mcpagent.ReleaseRecord, 0, len(rows))
	for _, row := range rows {
		out = append(out, mcpagent.ReleaseRecord{
			ServerID: row.ServerID, Version: row.Version, ToolName: row.ToolName,
			ToolDigest: row.ToolDigest, ReleaseDigest: row.ReleaseDigest,
			Lifecycle: string(row.Lifecycle), ReviewState: string(row.ReviewState),
		})
	}
	return out, nil
}
