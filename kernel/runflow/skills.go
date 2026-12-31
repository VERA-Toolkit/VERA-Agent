// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"
	"fmt"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillassembly"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// SkillBlock is one admitted skill content block for one model round. It is
// data for the model, never a system instruction and never an authorization:
// the block carries its provenance labels (exact ref, digest, source level,
// freshness, low-trust marker) so the request bytes show where it came from.
type SkillBlock struct {
	ID          string
	Version     string
	Digest      string
	SourceLevel string
	Freshness   string
	LowTrust    bool
	Scripts     []string
	Text        string
}

// prepareSkillSeam validates the assembly-injected skill seam and copies the
// caller roles and request slice so the service owns what it reads.
func prepareSkillSeam(cfg *Config) error {
	if err := validateSkillSeam(*cfg); err != nil {
		return err
	}
	cfg.SkillCaller.Roles = append([]string(nil), cfg.SkillCaller.Roles...)
	cfg.SkillRequests = append([]contracts.SkillLoadRequest(nil), cfg.SkillRequests...)
	return nil
}

// validateSkillSeam checks the assembly-injected skill seam. The default is
// off (no loader and no requests); requesting skills without a loader or
// caller is a configuration error, never a silent no-op.
func validateSkillSeam(cfg Config) error {
	if cfg.SkillLoader == nil {
		if len(cfg.SkillRequests) > 0 {
			return fmt.Errorf("%w: skill requests require a skill loader", ErrInvalid)
		}
		return nil
	}
	if strings.TrimSpace(cfg.SkillCaller.Subject) == "" {
		return fmt.Errorf("%w: a skill loader requires the host-trusted skill caller", ErrInvalid)
	}
	for _, request := range cfg.SkillRequests {
		if err := request.Ref.Validate(); err != nil {
			return fmt.Errorf("%w: skill request: %v", ErrInvalid, err)
		}
		if request.SubKey != contracts.SkillSubKey(request.Ref.ID) {
			return fmt.Errorf("%w: skill request sub_key must equal the exact skill sub_key", ErrInvalid)
		}
	}
	return nil
}

// skillBlocksForRound loads every host-selected skill for the trusted caller
// and the trusted turn scope. The load runs again on every model round, so
// each round reads the authority's current committed facts: a release revoked
// (or a grant/review withdrawn) between rounds is refused at the next round
// and contributes no block. Blocks already assembled into earlier rounds are
// never rewritten or withdrawn here. Refusals are recorded by the loader's
// audit sink; this method never lets a refused or failed load produce a block.
func (s *Service) skillBlocksForRound(ctx context.Context, turn Turn) []SkillBlock {
	if s.cfg.SkillLoader == nil || len(s.cfg.SkillRequests) == 0 {
		return nil
	}
	caller := s.cfg.SkillCaller
	caller.Roles = append([]string(nil), s.cfg.SkillCaller.Roles...)
	caller.Scope = string(turn.Scope)
	blocks := make([]SkillBlock, 0, len(s.cfg.SkillRequests))
	for _, request := range s.cfg.SkillRequests {
		request.Scope = string(turn.Scope)
		result, err := s.cfg.SkillLoader.LoadSkill(ctx, caller, request)
		if err != nil || !result.Admitted || result.Content == nil {
			continue
		}
		content := result.Content
		blocks = append(blocks, SkillBlock{
			ID:          content.Ref.ID,
			Version:     content.Ref.Version,
			Digest:      content.Ref.Digest,
			SourceLevel: content.SourceLevel,
			Freshness:   content.Freshness,
			LowTrust:    content.LowTrust,
			Scripts:     append([]string(nil), content.Scripts...),
			Text:        skillassembly.RenderText(*content),
		})
	}
	return blocks
}
