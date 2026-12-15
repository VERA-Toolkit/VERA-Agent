// SPDX-License-Identifier: Apache-2.0

package compaction

import (
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// Built-in component names and versions. The name is recorded on every derived
// segment; the version is part of the stable derived-segment id, so a later
// implementation is a distinct derivation rather than a silent overwrite.
const (
	NameLLMSummaryV0    = "llm-summary-v0"
	VersionLLMSummaryV0 = "v0"
	NameNoop            = "noop"
	VersionNoop         = "v0"
)

// Descriptor is the component version and capability declaration doc34 §2
// asks the assembly to record. It never contains secrets or host paths.
type Descriptor struct {
	Name             string `json:"name"`
	Version          string `json:"version"`
	DerivesSegment   bool   `json:"derives_segment"`
	ManagedModelCall bool   `json:"managed_model_call"`
}

// describer is the optional descriptor face used by the assembly log line.
type describer interface {
	Descriptor() Descriptor
}

// Describe returns the declaration of a component when it carries one.
func Describe(compactor runflow.Compactor) (Descriptor, bool) {
	described, ok := compactor.(describer)
	if !ok {
		return Descriptor{}, false
	}
	return described.Descriptor(), true
}
