// SPDX-License-Identifier: Apache-2.0

package runflow

import (
	"context"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// These same-package test helpers preserve the historical nil-gate lifecycle
// and fingerprint goldens for tests written before capability authorization was
// mandatory. They are only compiled into kernel/runflow tests; no exported
// constructor or cross-package test can reach them.
func newLegacyServiceForTest(cfg Config) (*Service, error) {
	return newService(cfg, true)
}

func legacyPrecheckToolCall(ctx context.Context, call ToolCall, executor ToolExecutor, permit *ToolPermit, scope sessioninput.Scope, inputEpoch int64, proposalVersion int, policy ToolPolicy) (ToolProposal, ToolPrecheck) {
	return precheckToolCall(ctx, call, executor, permit, scope, inputEpoch, proposalVersion, policy, nil)
}
