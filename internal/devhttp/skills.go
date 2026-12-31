// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"errors"
	"net/http"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillcatalog"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// SkillHostConfig is the optional skill discovery surface of the development
// host. The catalog is read-only: it exposes directory metadata (short
// description) and on-demand detail (metadata and file paths), never skill
// body text. Loading an admitted skill body is a runtime decision made through
// the skill loader, not an HTTP read.
type SkillHostConfig struct {
	Catalog contracts.SkillCatalog
	Caller  contracts.TrustedCaller
}

func (c *SkillHostConfig) validate() error {
	if c == nil {
		return nil
	}
	if c.Catalog == nil {
		return errors.New("devhttp: skill host requires a skill catalog")
	}
	if c.Caller.Subject == "" {
		return errors.New("devhttp: skill host requires the trusted caller identity")
	}
	return nil
}

type skillCatalogResponse struct {
	Outcome         string                        `json:"outcome"`
	Skills          []contracts.SkillCatalogEntry `json:"skills"`
	DevelopmentOnly bool                          `json:"development_only"`
}

// registerSkillRoutes registers the read-only skill discovery routes. They
// exist only when the host was configured with a skill catalog (default off).
func (h *handler) registerSkillRoutes(mux *http.ServeMux, prefix string) {
	if h.cfg.Skills == nil {
		return
	}
	mux.HandleFunc("GET "+prefix+"/skills", h.listSkills)
	mux.HandleFunc("GET "+prefix+"/skills/{id}/{version}", h.getSkill)
}

// listSkills returns the directory rows: exact identity, name, short
// description and source level. Being listed is not being loadable.
func (h *handler) listSkills(w http.ResponseWriter, r *http.Request) {
	entries, err := h.cfg.Skills.Catalog.ListSkills(r.Context(), h.cfg.Skills.Caller)
	if err != nil {
		writeRefused(w, http.StatusServiceUnavailable, "unavailable", "skill_catalog_unavailable")
		return
	}
	writeJSON(w, http.StatusOK, skillCatalogResponse{Outcome: "ok", Skills: entries, DevelopmentOnly: true})
}

// getSkill returns the on-demand detail of one configured skill: frontmatter
// metadata, manifest file paths and whether the asset carries scripts. It
// never returns file contents.
func (h *handler) getSkill(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	version := r.PathValue("version")
	entries, err := h.cfg.Skills.Catalog.ListSkills(r.Context(), h.cfg.Skills.Caller)
	if err != nil {
		writeRefused(w, http.StatusServiceUnavailable, "unavailable", "skill_catalog_unavailable")
		return
	}
	var ref *contracts.CapabilityAssetRef
	for index := range entries {
		if entries[index].Ref.ID == id && entries[index].Ref.Version == version {
			candidate := entries[index].Ref
			ref = &candidate
			break
		}
	}
	if ref == nil {
		writeRefused(w, http.StatusNotFound, "not_found", "skill_unknown")
		return
	}
	descriptor, err := h.cfg.Skills.Catalog.DescribeSkill(r.Context(), h.cfg.Skills.Caller, *ref)
	if err != nil {
		if errors.Is(err, skillcatalog.ErrUnknownSkill) {
			writeRefused(w, http.StatusNotFound, "not_found", "skill_unknown")
			return
		}
		writeRefused(w, http.StatusServiceUnavailable, "unavailable", "skill_describe_unavailable")
		return
	}
	writeJSON(w, http.StatusOK, descriptor)
}
