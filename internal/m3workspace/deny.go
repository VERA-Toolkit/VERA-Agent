// SPDX-License-Identifier: Apache-2.0

package m3workspace

import "sort"

// The M3 product capability boundary (grill decision D10): the product surface
// has three write tools and nothing else. Git, commit, push, deploy, shell and
// network-write capabilities are not registered anywhere, there is no
// registration API that could add them, and the write table refuses a denied
// name explicitly so a counterexample is checkable instead of merely absent.
//
// Git appears only as a host-internal lifecycle: the Host runs the compiled
// hostGitSubcommands (worktree add/remove/prune, read-only rev-parse/status/diff
// and intent-to-add) to create and clean up the detached worktree and to compute
// the real diff. Those operations are never model-facing tools, and none of them
// commits or pushes.

// deniedToolNames are product capabilities deliberately refused by name. A call
// with one of these names is refused with CodeDeniedTool and performs zero
// writes; tests assert the set is outside the compiled write table.
var deniedToolNames = map[string]bool{
	"git":           true,
	"git_add":       true,
	"git_commit":    true,
	"git_push":      true,
	"git_fetch":     true,
	"git_pull":      true,
	"git_clone":     true,
	"git_remote":    true,
	"git_checkout":  true,
	"git_reset":     true,
	"git_clean":     true,
	"git_tag":       true,
	"git_branch":    true,
	"git_merge":     true,
	"git_rebase":    true,
	"git_submodule": true,
	"commit":        true,
	"push":          true,
	"fetch":         true,
	"pull":          true,
	"clone":         true,
	"deploy":        true,
	"release":       true,
	"publish":       true,
	"upload":        true,
	"http_request":  true,
	"http_post":     true,
	"network_write": true,
	"shell":         true,
	"exec":          true,
	"run_command":   true,
}

// IsDeniedTool reports whether name is a product-level denied capability.
func IsDeniedTool(name string) bool {
	return deniedToolNames[name]
}

// Capabilities is the static, machine-readable product capability table of the
// M3 Agent host. It is the counterexample surface for "accepting a candidate
// never commits or publishes": it lists exactly what is registered, and
// explicitly states that auto-commit, auto-push and network writes are absent.
type Capabilities struct {
	// WriteTools are the only model-facing M3 tools.
	WriteTools []string `json:"write_tools"`
	// DeniedTools are capabilities that exist nowhere in the product surface.
	DeniedTools []string `json:"denied_tools"`
	// HostGitOperations are host-internal lifecycle operations, never tools.
	HostGitOperations []string `json:"host_git_operations"`
	// NetworkWriteTools is always empty: there is no network write tool.
	NetworkWriteTools []string `json:"network_write_tools"`
	// AutoCommit and AutoPush are always false.
	AutoCommit bool `json:"auto_commit"`
	AutoPush   bool `json:"auto_push"`
}

// ProductCapabilities returns the compiled product capability table.
func ProductCapabilities() Capabilities {
	denied := make([]string, 0, len(deniedToolNames))
	for name := range deniedToolNames {
		denied = append(denied, name)
	}
	sort.Strings(denied)
	gitOps := append([]string(nil), hostGitSubcommands...)
	sort.Strings(gitOps)
	return Capabilities{
		WriteTools:        writeToolNames(),
		DeniedTools:       denied,
		HostGitOperations: gitOps,
		NetworkWriteTools: []string{},
		AutoCommit:        false,
		AutoPush:          false,
	}
}
