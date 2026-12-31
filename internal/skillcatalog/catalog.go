// SPDX-License-Identifier: Apache-2.0

package skillcatalog

import (
	"context"
	"errors"
	"fmt"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
	"github.com/VERA-Toolkit/VERA-Agent/internal/skillcheck"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// ErrUnknownSkill reports a describe request for an identity that is not in the
// configured release set.
var ErrUnknownSkill = errors.New("skillcatalog: skill identity is not configured")

// Catalog implements contracts.SkillCatalog over the verified asset store. It
// never returns body content: ListSkills returns short descriptions only and
// DescribeSkill returns frontmatter metadata and file paths only.
type Catalog struct {
	store    *skillasset.Store
	releases []Release
	index    map[string]Release
}

// NewCatalog validates the configured releases and builds the catalog.
func NewCatalog(store *skillasset.Store, releases []Release) (*Catalog, error) {
	if store == nil {
		return nil, errors.New("skillcatalog: catalog requires an asset store")
	}
	sorted, index, err := indexReleases(releases)
	if err != nil {
		return nil, err
	}
	return &Catalog{store: store, releases: sorted, index: index}, nil
}

// ListSkills returns one directory row per configured release whose asset is
// retrievable and verifies: identity, name, short description and source level
// only (no body). A release whose asset is unavailable or fails verification is
// omitted; the store records the refusal through its rejection recorder.
func (c *Catalog) ListSkills(ctx context.Context, caller contracts.TrustedCaller) ([]contracts.SkillCatalogEntry, error) {
	if err := validateCaller(caller); err != nil {
		return nil, err
	}
	entries := make([]contracts.SkillCatalogEntry, 0, len(c.releases))
	for _, release := range c.releases {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if release.Revoked {
			continue
		}
		frontmatter, ok := c.readFrontmatter(release.Ref)
		if !ok {
			continue
		}
		entries = append(entries, contracts.SkillCatalogEntry{
			Ref:              release.Ref,
			Name:             frontmatter.Name,
			ShortDescription: ShortenDescription(frontmatter.Description),
			SourceLevel:      sourceLevelFor(release.SourceClass),
		})
	}
	return entries, nil
}

// DescribeSkill returns the on-demand metadata detail of one configured skill:
// frontmatter fields, the manifest file paths and whether the asset carries
// scripts. It never returns file contents.
func (c *Catalog) DescribeSkill(ctx context.Context, caller contracts.TrustedCaller, ref contracts.CapabilityAssetRef) (contracts.SkillDescriptor, error) {
	if err := validateCaller(caller); err != nil {
		return contracts.SkillDescriptor{}, err
	}
	if err := ref.Validate(); err != nil {
		return contracts.SkillDescriptor{}, fmt.Errorf("skillcatalog: describe: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return contracts.SkillDescriptor{}, err
	}
	release, ok := c.index[releaseKey(ref)]
	if !ok || release.Revoked {
		return contracts.SkillDescriptor{}, ErrUnknownSkill
	}
	bundle, err := c.verifiedBundle(ref)
	if err != nil {
		return contracts.SkillDescriptor{}, fmt.Errorf("skillcatalog: describe %s@%s: %w", ref.ID, ref.Version, err)
	}
	frontmatter, err := skillcheck.ParseFrontmatter(bundle.Files[skillasset.EntryFile])
	if err != nil {
		return contracts.SkillDescriptor{}, fmt.Errorf("skillcatalog: describe %s@%s: %w", ref.ID, ref.Version, err)
	}
	files := make([]string, 0, len(bundle.Manifest.Files))
	for _, file := range bundle.Manifest.Files {
		files = append(files, file.Path)
	}
	return contracts.SkillDescriptor{
		Ref:           release.Ref,
		Name:          frontmatter.Name,
		Version:       bundle.Manifest.Version,
		Description:   frontmatter.Description,
		License:       frontmatter.License,
		Compatibility: frontmatter.Compatibility,
		Files:         files,
		HasScripts:    bundle.HasScripts(),
	}, nil
}

// readFrontmatter retrieves and verifies one release asset and parses its
// SKILL.md frontmatter; any failure reports false so the entry is omitted.
func (c *Catalog) readFrontmatter(ref contracts.CapabilityAssetRef) (skillcheck.Frontmatter, bool) {
	bundle, err := c.verifiedBundle(ref)
	if err != nil {
		return skillcheck.Frontmatter{}, false
	}
	frontmatter, err := skillcheck.ParseFrontmatter(bundle.Files[skillasset.EntryFile])
	if err != nil {
		return skillcheck.Frontmatter{}, false
	}
	return frontmatter, true
}

// verifiedBundle retrieves the asset by digest and checks that the manifest
// identity equals the requested release identity.
func (c *Catalog) verifiedBundle(ref contracts.CapabilityAssetRef) (skillasset.Bundle, error) {
	bundle, err := c.store.Get(ref.Digest)
	if err != nil {
		return skillasset.Bundle{}, err
	}
	if bundle.Manifest.Name != ref.ID || bundle.Manifest.Version != ref.Version {
		return skillasset.Bundle{}, ErrIdentityMismatch
	}
	return bundle, nil
}
