// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/devhttp"
	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
	"github.com/VERA-Toolkit/VERA-Agent/internal/skillaudit"
	"github.com/VERA-Toolkit/VERA-Agent/internal/skillcatalog"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// Skill host modes of the --skills flag.
const (
	skillsModeOff = "off"
	skillsModeOn  = "on"
)

// skillApplyList collects the repeatable --skill-apply selectors
// ("<id>@<version>#sha256:<hex>") in the order they were given.
type skillApplyList []string

func (l *skillApplyList) String() string { return strings.Join(*l, ",") }

func (l *skillApplyList) Set(value string) error {
	*l = append(*l, value)
	return nil
}

// skillFlagOn reports whether the operator opted in to the skill subsystem
// with --skills=on (the default is off).
func skillFlagOn(opts *devFlags) bool {
	if opts == nil || opts.skills == nil {
		return false
	}
	return strings.TrimSpace(*opts.skills) == skillsModeOn
}

// skillFlagsIgnoredWarning returns the startup warning shown when skill-only
// flags were given while the subsystem stays off, so a forgotten --skills=on
// is visible instead of silently yielding skill-less turns.
func skillFlagsIgnoredWarning(opts *devFlags) string {
	if opts == nil {
		return ""
	}
	root := ""
	if opts.skillAssetRoot != nil {
		root = strings.TrimSpace(*opts.skillAssetRoot)
	}
	applied := 0
	if opts.skillApply != nil {
		applied = len(*opts.skillApply)
	}
	if root == "" && applied == 0 {
		return ""
	}
	return "skills: --skills=off ignores --skill-asset-root/--skill-apply (skill subsystem disabled; pass --skills=on to enable)"
}

// devSkillHost is the optional skill subsystem of the development host:
// content-addressed asset store, discovery catalog, controlled loader and the
// signal_log audit sink. It is off by default: with --skills=off there is no
// catalog route, no loader and no skill block in any request, so every
// existing behavior is unchanged.
type devSkillHost struct {
	store    *skillasset.Store
	catalog  *skillcatalog.Catalog
	loader   *skillcatalog.Loader
	audit    *skillaudit.Sink
	caller   contracts.TrustedCaller
	requests []contracts.SkillLoadRequest
	line     string
}

// skillHostConfig is the read-only discovery surface handed to the dev HTTP
// handler; nil keeps the skill routes unregistered.
func (h *devHost) skillHostConfig() *devhttp.SkillHostConfig {
	if h.skills == nil {
		return nil
	}
	return &devhttp.SkillHostConfig{Catalog: h.skills.catalog, Caller: h.skills.caller}
}

// parseSkillSelectors parses the repeatable --skill-apply selectors into exact
// skill load requests: "<id>@<version>#sha256:<64 lowercase hex>". The exact
// sub_key is derived from the id; no wildcard or empty field is accepted.
func parseSkillSelectors(values []string) ([]contracts.SkillLoadRequest, error) {
	requests := make([]contracts.SkillLoadRequest, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, raw := range values {
		value := strings.TrimSpace(raw)
		idPart, digest, ok := strings.Cut(value, "#")
		if !ok {
			return nil, fmt.Errorf("skill selector %q must be <id>@<version>#<digest>", raw)
		}
		id, version, ok := strings.Cut(idPart, "@")
		if !ok {
			return nil, fmt.Errorf("skill selector %q must be <id>@<version>#<digest>", raw)
		}
		ref := contracts.CapabilityAssetRef{
			Type:    contracts.CapabilityAssetTypeSkill,
			ID:      id,
			Version: version,
			Digest:  digest,
		}
		if err := ref.Validate(); err != nil {
			return nil, fmt.Errorf("skill selector %q: %w", raw, err)
		}
		if _, err := skillasset.ParseDigest(ref.Digest); err != nil {
			return nil, fmt.Errorf("skill selector %q: %w", raw, err)
		}
		key := ref.ID + "@" + ref.Version
		if _, duplicate := seen[key]; duplicate {
			return nil, fmt.Errorf("skill selector %q repeats %s", raw, key)
		}
		seen[key] = struct{}{}
		requests = append(requests, contracts.SkillLoadRequest{
			Ref:    ref,
			SubKey: contracts.SkillSubKey(ref.ID),
		})
	}
	return requests, nil
}

// initSkills assembles the optional skill subsystem from the flags and the
// governed capability authority. It returns a process exit code (0 = ok or
// off, 2 = invalid configuration, 1 = runtime assembly error).
func (h *devHost) initSkills(ctx context.Context, opts *devFlags) int {
	if opts == nil || opts.skills == nil {
		return 0
	}
	mode := strings.TrimSpace(*opts.skills)
	switch mode {
	case "", skillsModeOff:
		if warning := skillFlagsIgnoredWarning(opts); warning != "" {
			fmt.Fprintln(os.Stderr, warning)
		}
		return 0
	case skillsModeOn:
	default:
		fmt.Fprintf(os.Stderr, "skills: --skills must be %q or %q (got %q)\n", skillsModeOff, skillsModeOn, mode)
		return 2
	}
	root := strings.TrimSpace(*opts.skillAssetRoot)
	if root == "" || !filepath.IsAbs(root) {
		fmt.Fprintln(os.Stderr, "skills: --skills=on requires an absolute --skill-asset-root configured by the operator")
		return 2
	}
	var selectors []string
	if opts.skillApply != nil {
		selectors = append(selectors, (*opts.skillApply)...)
	}
	requests, err := parseSkillSelectors(selectors)
	if err != nil {
		fmt.Fprintf(os.Stderr, "skills: %v\n", err)
		return 2
	}
	if h.capabilityStore == nil {
		fmt.Fprintf(os.Stderr, "skills: --skills=on requires a governed capability authority (%s=%s with a PostgreSQL capability store)\n",
			capabilityModeEnv, capabilityModeRequired)
		return 1
	}
	audit := skillaudit.NewSink(h.signalDB)
	if audit == nil {
		fmt.Fprintln(os.Stderr, "skills: --skills=on requires the signal_log audit seam")
		return 1
	}
	host, line, err := h.buildSkillHost(ctx, root, audit, requests)
	if err != nil {
		fmt.Fprintf(os.Stderr, "skills: %v\n", err)
		return 1
	}
	h.skills = host
	h.skills.line = line
	h.skillsLine = line
	return 0
}

// wireSkills initializes the optional skill subsystem and attaches its seam to
// the run service config; it returns the process exit code.
func (h *devHost) wireSkills(ctx context.Context, opts *devFlags, cfg *runflow.Config) int {
	if code := h.initSkills(ctx, opts); code != 0 {
		return code
	}
	if h.skills != nil {
		cfg.SkillLoader = h.skills.loader
		cfg.SkillCaller = h.skills.caller
		cfg.SkillRequests = h.skills.requests
	}
	return 0
}

// buildSkillHost validates the configured selectors against the authority
// release list and assembles the store, catalog, loader and audit sink.
func (h *devHost) buildSkillHost(ctx context.Context, root string, audit *skillaudit.Sink, requests []contracts.SkillLoadRequest) (*devSkillHost, string, error) {
	store, err := skillasset.NewStore(root, skillasset.WithRejectionRecorder(audit))
	if err != nil {
		return nil, "", fmt.Errorf("asset store: %w", err)
	}
	releases, err := listConfiguredSkillReleases(ctx, h.capabilityStore)
	if err != nil {
		return nil, "", fmt.Errorf("list releases: %w", err)
	}
	if err := selectorsKnown(requests, releases); err != nil {
		return nil, "", err
	}
	catalog, err := skillcatalog.NewCatalog(store, releases)
	if err != nil {
		return nil, "", fmt.Errorf("catalog: %w", err)
	}
	loader, err := skillcatalog.NewLoader(store, capabilityAssetAuthorizer{store: h.capabilityStore}, audit, releases, skillcatalog.Options{})
	if err != nil {
		return nil, "", fmt.Errorf("loader: %w", err)
	}
	host := &devSkillHost{store: store, catalog: catalog, loader: loader, audit: audit, caller: capabilityCaller(), requests: requests}
	line := fmt.Sprintf("skills: on (asset store %s, releases=%d, applied=%d)", root, len(releases), len(requests))
	return host, line, nil
}

// selectorsKnown refuses a startup selector that is not a skill release known
// to the authority or whose digest differs from the authority's release
// digest, so a typo or a stale selector cannot silently yield skill-less turns
// (or bind a different asset than the reviewed release).
func selectorsKnown(requests []contracts.SkillLoadRequest, releases []skillcatalog.Release) error {
	known := make(map[string]string, len(releases))
	for _, release := range releases {
		known[release.Ref.ID+"@"+release.Ref.Version] = release.Ref.Digest
	}
	for _, request := range requests {
		key := request.Ref.ID + "@" + request.Ref.Version
		digest, ok := known[key]
		if !ok {
			return fmt.Errorf("selector %s is not a configured skill release in the authority", key)
		}
		if digest != request.Ref.Digest {
			return fmt.Errorf("selector %s digest %s does not match the configured release digest %s", key, request.Ref.Digest, digest)
		}
	}
	return nil
}
