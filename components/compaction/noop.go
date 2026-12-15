// SPDX-License-Identifier: Apache-2.0

package compaction

import (
	"context"

	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

// Noop is the replaceable do-nothing Compactor: it derives no segment, makes
// no model call and leaves the original context untouched. Swapping it in for
// llm-summary-v0 at assembly changes the observable behavior (no derived
// segment, zero managed calls) without touching the kernel.
type Noop struct{}

var _ runflow.Compactor = Noop{}

// Compact derives nothing.
func (Noop) Compact(context.Context, runflow.ContextSnapshot) (*runflow.DerivedSegment, error) {
	return nil, nil
}

// Descriptor implements the component declaration.
func (Noop) Descriptor() Descriptor {
	return Descriptor{Name: NameNoop, Version: VersionNoop}
}
