// SPDX-License-Identifier: Apache-2.0

package skillassembly

import (
	"errors"
	"fmt"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// Frozen assembly limits.
const (
	// MaxEntryBytes bounds the SKILL.md text inlined into one skill block.
	MaxEntryBytes = 12 << 10
	// MaxBlockBytes bounds the whole rendered body (entry plus references).
	MaxBlockBytes = 16 << 10
)

// ErrEntryTooLarge reports a SKILL.md entry whose text exceeds MaxEntryBytes.
var ErrEntryTooLarge = errors.New("skillassembly: skill entry text exceeds the context limit")

// Labels are the provenance labels attached to one skill content block. They
// come from the injection discipline decision, never from the asset text.
type Labels struct {
	SourceLevel string
	Freshness   string
	LowTrust    bool
}

// truncationMarker is the explicit notice appended when a reference does not
// fit the remaining body budget. It is part of the rendered text so the model
// and the audit can see that content was bounded.
const truncationMarker = "\n[references omitted: skill block size limit reached]\n"

// BuildContent builds the bounded skill content from a verified bundle:
//   - Entry is the SKILL.md text; an entry over MaxEntryBytes is refused.
//   - Files are the references/** in manifest path order that fit the
//     MaxBlockBytes budget after the entry; the first one that does not fit
//     stops inclusion and sets Truncated.
//   - Scripts are the scripts/** paths only, in manifest order; their content
//     is never inlined.
func BuildContent(bundle skillasset.Bundle, labels Labels) (contracts.SkillContent, error) {
	entry, ok := bundle.File(skillasset.EntryFile)
	if !ok {
		return contracts.SkillContent{}, fmt.Errorf("skillassembly: entry %s is missing", skillasset.EntryFile)
	}
	if len(entry) > MaxEntryBytes {
		return contracts.SkillContent{}, fmt.Errorf("%w: %d bytes > %d", ErrEntryTooLarge, len(entry), MaxEntryBytes)
	}
	content := contracts.SkillContent{
		Ref: contracts.CapabilityAssetRef{
			Type:    contracts.CapabilityAssetTypeSkill,
			ID:      bundle.Manifest.Name,
			Version: bundle.Manifest.Version,
			Digest:  bundle.Digest,
		},
		Name:        bundle.Manifest.Name,
		Version:     bundle.Manifest.Version,
		Digest:      bundle.Digest,
		SourceLevel: labels.SourceLevel,
		Freshness:   labels.Freshness,
		LowTrust:    labels.LowTrust,
		Entry:       string(entry),
	}
	used := len(content.Entry)
	for _, file := range bundle.Manifest.Files {
		path := file.Path
		switch {
		case path == skillasset.EntryFile:
			continue
		case strings.HasPrefix(path, skillasset.ScriptsDir+"/"):
			content.Scripts = append(content.Scripts, path)
		case strings.HasPrefix(path, skillasset.ReferencesDir+"/"):
			reference := bundle.Files[path]
			if content.Truncated || used+len(reference) > MaxBlockBytes {
				content.Truncated = true
				continue
			}
			content.Files = append(content.Files, contracts.SkillContentFile{
				Path:    path,
				Content: string(reference),
			})
			used += len(reference)
		}
	}
	return content, nil
}

// RenderText renders the bounded body of one skill content: the SKILL.md text
// followed by each inlined reference under a path heading, then the
// truncation marker when references were omitted. Script paths are not part of
// the body; the block header lists them by path only.
func RenderText(content contracts.SkillContent) string {
	var builder strings.Builder
	builder.WriteString(content.Entry)
	for _, file := range content.Files {
		builder.WriteString("\n\n--- reference: ")
		builder.WriteString(file.Path)
		builder.WriteString(" ---\n")
		builder.WriteString(file.Content)
	}
	if content.Truncated {
		builder.WriteString(truncationMarker)
	}
	return builder.String()
}
