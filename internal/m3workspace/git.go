// SPDX-License-Identifier: Apache-2.0

package m3workspace

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// hostGitSubcommands is the complete set of Git subcommands the M3 host may run
// as part of its own lifecycle. None of them is exposed as a product tool: the
// model-facing write table never contains a Git entry, and there is no commit,
// push, fetch, deploy or network-write capability at all. Tests assert this set
// structurally against the package source.
var hostGitSubcommands = []string{
	"add", "diff", "prune", "rev-parse", "status", "symbolic-ref", "worktree",
}

// gitRunner executes Git with an argument vector, never through a shell. The
// environment is pinned just enough to keep the plumbing deterministic and
// non-interactive.
type gitRunner struct {
	bin string
}

// run executes one Git command in dir and returns trimmed stdout. A failure
// carries bounded stderr text for the host log; it never becomes a canonical
// tool result.
func (g gitRunner) run(ctx context.Context, dir string, args ...string) (string, error) {
	command := exec.CommandContext(ctx, g.bin, args...)
	command.Dir = dir
	command.Env = append(os.Environ(),
		"GIT_TERMINAL_PROMPT=0",
		"GIT_PAGER=cat",
		"PAGER=cat",
		"LC_ALL=C",
	)
	var stdout, stderr strings.Builder
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return "", fmt.Errorf("git %s: %w: %s", boundedGitArguments(args), err, boundedMessage(stderr.String()))
		}
		return "", fmt.Errorf("git %s: %w", boundedGitArguments(args), err)
	}
	return stdout.String(), nil
}

// boundedGitArguments renders a bounded argument summary for host errors so a
// startup log stays inspectable. Repository and worktree paths are part of the
// trusted host configuration, not model input.
func boundedGitArguments(args []string) string {
	return boundedMessage(strings.Join(args, " "))
}

// gitAvailable resolves the real git executable. There is no fake or embedded
// Git implementation: M3 tests and the host both use the real program.
func gitAvailable() (string, error) {
	bin, err := exec.LookPath("git")
	if err != nil {
		return "", fmt.Errorf("%w: a real git executable is required on PATH", ErrHostInvalid)
	}
	return bin, nil
}

// worktreeList returns the Git-registered worktree paths of repo.
func (h *Host) worktreeList(ctx context.Context, repo string) ([]string, error) {
	out, err := h.git.run(ctx, repo, "worktree", "list", "--porcelain")
	if err != nil {
		return nil, err
	}
	var registered []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "worktree ") {
			continue
		}
		registered = append(registered, cleanGitPath(strings.TrimPrefix(line, "worktree ")))
	}
	return registered, nil
}

// cleanGitPath normalizes a Git-printed path for comparison.
func cleanGitPath(value string) string {
	return filepath.Clean(filepath.FromSlash(strings.TrimSpace(value)))
}
