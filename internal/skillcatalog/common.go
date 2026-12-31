// SPDX-License-Identifier: Apache-2.0

package skillcatalog

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillcheck"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// Closed source classes of a configured skill release.
const (
	// SourceClassDepartment is an internally authored department skill: the
	// internal shared surface, annotated and not injection-scanned.
	SourceClassDepartment = "department"
	// SourceClassExternal is an external pack: scanned before admission.
	SourceClassExternal = "external"
)

// MaxShortDescriptionBytes bounds the catalog row description. It is cut on a
// UTF-8 rune boundary and never splits the body content in.
const MaxShortDescriptionBytes = 160

// Release is one host-configured skill release candidate: the exact asset
// identity plus its injection source class and freshness marker. The
// authority still decides availability on every load; this list only tells
// the catalog which identities exist and how their source is classified.
type Release struct {
	Ref         contracts.CapabilityAssetRef
	SourceClass string
	Freshness   string
	// Revoked marks a release the authority reports as revoked. The catalog
	// hides it (a revoked release is not discoverable); the loader keeps it
	// configured so the authority decides the refusal with its own reason
	// (release_revoked) instead of the release looking unconfigured.
	Revoked bool
}

// Validate checks one configured release.
func (r Release) Validate() error {
	if err := r.Ref.Validate(); err != nil {
		return err
	}
	switch r.SourceClass {
	case SourceClassDepartment, SourceClassExternal:
	default:
		return fmt.Errorf("skillcatalog: release %s@%s has unknown source class %q", r.Ref.ID, r.Ref.Version, r.SourceClass)
	}
	switch r.Freshness {
	case "", skillcheck.FreshnessCurrent, skillcheck.FreshnessStaleSnapshot:
	default:
		return fmt.Errorf("skillcatalog: release %s@%s has unknown freshness %q", r.Ref.ID, r.Ref.Version, r.Freshness)
	}
	return nil
}

// Options configures the catalog and the loader.
type Options struct {
	// Clock overrides the audit/evidence clock (tests).
	Clock func() time.Time
}

func newClock(clock func() time.Time) func() time.Time {
	if clock != nil {
		return clock
	}
	return time.Now
}

// validateCaller requires a host-trusted caller identity. The caller never
// comes from a model or from asset text; an empty subject is a wiring error.
func validateCaller(caller contracts.TrustedCaller) error {
	if strings.TrimSpace(caller.Subject) == "" {
		return errors.New("skillcatalog: trusted caller subject is required")
	}
	return nil
}

// sourceLevelFor maps a configured source class to the three-tier source level
// label that travels with the content.
func sourceLevelFor(class string) string {
	if class == SourceClassExternal {
		return skillcheck.SourceLevelExternal
	}
	return skillcheck.SourceLevelInternalShared
}

// releaseKey indexes releases by their exact identity.
func releaseKey(ref contracts.CapabilityAssetRef) string {
	return ref.Type + "\x00" + ref.ID + "\x00" + ref.Version + "\x00" + ref.Digest
}

// indexReleases validates and sorts the configured releases and returns them
// with an exact-identity index.
func indexReleases(releases []Release) ([]Release, map[string]Release, error) {
	seen := make(map[string]struct{}, len(releases))
	sorted := make([]Release, 0, len(releases))
	index := make(map[string]Release, len(releases))
	for _, release := range releases {
		if err := release.Validate(); err != nil {
			return nil, nil, err
		}
		key := releaseKey(release.Ref)
		if _, duplicate := seen[key]; duplicate {
			return nil, nil, fmt.Errorf("skillcatalog: duplicate release %s@%s", release.Ref.ID, release.Ref.Version)
		}
		seen[key] = struct{}{}
		sorted = append(sorted, release)
		index[key] = release
	}
	sort.SliceStable(sorted, func(i, j int) bool {
		if sorted[i].Ref.ID != sorted[j].Ref.ID {
			return sorted[i].Ref.ID < sorted[j].Ref.ID
		}
		if sorted[i].Ref.Version != sorted[j].Ref.Version {
			return sorted[i].Ref.Version < sorted[j].Ref.Version
		}
		return sorted[i].Ref.Digest < sorted[j].Ref.Digest
	})
	return sorted, index, nil
}

// ShortenDescription derives the short catalog description from the full
// frontmatter description: whitespace-collapsed, cut to
// MaxShortDescriptionBytes on a rune boundary with an ellipsis.
func ShortenDescription(description string) string {
	fields := strings.Fields(description)
	compact := strings.Join(fields, " ")
	if len(compact) <= MaxShortDescriptionBytes {
		return compact
	}
	// The ellipsis counts toward the byte bound: the returned description is
	// never longer than MaxShortDescriptionBytes.
	cut := MaxShortDescriptionBytes - len("…")
	for cut > 0 && !utf8.RuneStart(compact[cut]) {
		cut--
	}
	return strings.TrimRight(compact[:cut], " ") + "…"
}
