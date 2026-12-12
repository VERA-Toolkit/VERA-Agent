// SPDX-License-Identifier: Apache-2.0

package shelltool

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sandbox"
)

// Tool-level refusal codes. The policy-refusal closed set of SL1-b is #468's
// scope (S4); this face only carries the minimum two structural refusals plus
// the sandbox availability refusal it already consumes.
const (
	// CodeInvalidCommand means the proposed command is not one structurally
	// valid argv command; it never entered execution.
	CodeInvalidCommand = "invalid_command"
	// CodeForbiddenCommand means the command is well formed but its binary is
	// denied by the compiled policy; it never entered execution.
	CodeForbiddenCommand = "forbidden_command"
	// CodeSandboxUnavailable means the sandbox backend cannot execute commands;
	// it is fail-closed and never a bare-host fallback.
	CodeSandboxUnavailable = sandbox.CodeSandboxUnavailable
	// CodeInternal means the host could not build an execution request at all.
	CodeInternal = "internal"
)

// Machine-readable refusal hints. They are short tokens a model or a retry
// adapter can branch on; the human-readable cause is in Message.
const (
	// HintArgvShape means the argument object is not the declared closed shape.
	HintArgvShape = "argv_is_an_array_of_plain_strings"
	// HintBareCommand means argv[0] must be a bare command name, not a path.
	HintBareCommand = "use_a_bare_command_name_on_the_sandbox_path"
	// HintShellSyntax means the token contains shell syntax; the fix is to split
	// the command into plain argv tokens.
	HintShellSyntax = "split_into_plain_argv_tokens"
	// HintForbiddenCommand means the binary is denied by this face.
	HintForbiddenCommand = "command_is_denied_by_the_shell_tool_policy"
	// HintRelativeCwd means cwd must be relative to the write domain.
	HintRelativeCwd = "cwd_is_relative_to_the_granted_write_domain"
	// HintWriteDomain means cwd must stay inside the write domain.
	HintWriteDomain = "cwd_must_stay_inside_the_granted_write_domain"
	// HintCwdMissing means the cwd directory does not exist in the workspace.
	HintCwdMissing = "cwd_directory_does_not_exist"
	// HintSandbox means a usable sandbox backend is required.
	HintSandbox = "sandbox_backend_required"
	// HintInternal means the failure is a host-side request assembly error.
	HintInternal = "host_side_request_assembly_failed"
)

// Refusal is one structural or availability refusal of the decision face. It is
// produced before execution, carries a stable code and a machine-readable hint,
// and never reports a success.
type Refusal struct {
	Code    string
	Hint    string
	Message string
}

// command is the decoded, not yet validated proposal.
type command struct {
	Argv []string
	Cwd  string
}

// commandParams is the closed argument object of the shell tool. It is written
// next to the declaration schema as one specification; a package test pins the
// two together.
type commandParams struct {
	Argv []string `json:"argv"`
	Cwd  string   `json:"cwd"`
}

// maxCommandArgumentsBytes bounds the raw argument JSON of one proposal. It is
// the same order as the runflow proposal bound, so a structurally oversized
// proposal is refused here instead of becoming an unbounded decode.
const maxCommandArgumentsBytes = 16 << 10

// decodeCommand decodes the closed argument object and applies the plain shape
// bounds. It performs no shell-syntax or path check: those are the decision
// face's structural step and keep a structured code even when the runflow
// precheck only sees a boolean.
func decodeCommand(raw json.RawMessage) (command, *Refusal) {
	if len(raw) > maxCommandArgumentsBytes {
		return command{}, shapeRefusal("the argument object is too large")
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = json.RawMessage("{}")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var params commandParams
	if err := decoder.Decode(&params); err != nil {
		return command{}, shapeRefusal("the arguments are not the declared closed object")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return command{}, shapeRefusal("the arguments must be exactly one JSON object")
	}
	if len(params.Argv) == 0 {
		return command{}, shapeRefusal("argv must contain at least one token")
	}
	if len(params.Argv) > sandbox.MaxArgvTokens {
		return command{}, shapeRefusal("argv is longer than the compiled bound")
	}
	for _, token := range params.Argv {
		if token == "" || len(token) > sandbox.MaxArgTokenBytes {
			return command{}, shapeRefusal("an argv token is empty or too long")
		}
		if strings.ContainsRune(token, 0) {
			return command{}, shapeRefusal("an argv token contains NUL")
		}
	}
	if len(params.Cwd) > sandbox.MaxArgTokenBytes || strings.ContainsRune(params.Cwd, 0) {
		return command{}, shapeRefusal("cwd is empty or malformed")
	}
	return command{Argv: params.Argv, Cwd: params.Cwd}, nil
}

func shapeRefusal(message string) *Refusal {
	return &Refusal{Code: CodeInvalidCommand, Hint: HintArgvShape, Message: message}
}

// shellNodes is the closed list of shell syntax nodes ADR-059 Q3 refuses
// structurally. The first matching node of an argv token is reported, so the
// refusal is deterministic.
type shellNode struct {
	name  string
	match func(token string) bool
}

var shellNodes = []shellNode{
	{name: "newline", match: func(token string) bool { return strings.ContainsAny(token, "\r\n") }},
	{name: "command_substitution", match: func(token string) bool {
		return strings.ContainsRune(token, '`') || strings.Contains(token, "$(")
	}},
	{name: "variable_expansion", match: func(token string) bool { return strings.Contains(token, "${") }},
	{name: "heredoc", match: func(token string) bool { return strings.Contains(token, "<<") }},
	{name: "process_substitution", match: func(token string) bool {
		return strings.Contains(token, "<(") || strings.Contains(token, ">(")
	}},
	{name: "redirection", match: func(token string) bool { return strings.ContainsAny(token, "<>") }},
	{name: "pipe", match: func(token string) bool { return strings.ContainsRune(token, '|') }},
	{name: "control_flow", match: func(token string) bool { return strings.ContainsAny(token, ";&") }},
}

// validateStructure refuses shell syntax and a non-bare command name. It runs at
// the decision face, before any backend work, and never rewrites the tokens.
func validateStructure(argv []string) *Refusal {
	if refusal := validateCommandName(argv[0]); refusal != nil {
		return refusal
	}
	for index, token := range argv {
		for _, node := range shellNodes {
			if !node.match(token) {
				continue
			}
			return &Refusal{
				Code:    CodeInvalidCommand,
				Hint:    HintShellSyntax,
				Message: fmt.Sprintf("argv token %d contains the shell syntax node %q; the shell tool executes argv directly and has no shell", index, node.name),
			}
		}
	}
	return nil
}

// validateCommandName refuses a path-shaped command and every binary that would
// re-introduce shell composition or defeat the sandbox mechanism. The list is
// compiled policy, not a model-supplied allowlist; adding an entry needs a
// justified test like every other refusal.
func validateCommandName(name string) *Refusal {
	if strings.ContainsAny(name, `/\`) || strings.HasPrefix(name, "-") || name == "." || name == ".." {
		return &Refusal{
			Code:    CodeInvalidCommand,
			Hint:    HintBareCommand,
			Message: "argv[0] must be a bare command name resolved on the sandbox PATH, not a path",
		}
	}
	if category, denied := forbiddenCommands[name]; denied {
		return &Refusal{
			Code:    CodeForbiddenCommand,
			Hint:    HintForbiddenCommand,
			Message: fmt.Sprintf("command %q is denied by the shell tool policy (%s)", name, category),
		}
	}
	return nil
}

// forbiddenCommands is the compiled command deny list. It is intentionally
// small and is matched against the direct argv[0] only: it covers a second
// shell/interpreter launcher, command-runner wrappers that would execute another
// command (nice/timeout/xargs/env/...), the sandbox and host control planes,
// process signalling and network fetchers. Other interpreters (for example
// python) and command-owned subprocess execution (find -exec, awk system(), a
// Makefile) stay argv-level and are bounded by the sandbox, not by this
// structure check; execve-level interception is a separate later layer.
var forbiddenCommands = map[string]string{
	// A second shell would re-introduce shell composition after the structure
	// check, so the reviewed argv would no longer be the executed command.
	"sh": "shell_interpreters", "bash": "shell_interpreters", "dash": "shell_interpreters",
	"zsh": "shell_interpreters", "ksh": "shell_interpreters", "fish": "shell_interpreters",
	"busybox": "shell_interpreters", "pwsh": "shell_interpreters", "powershell": "shell_interpreters",
	"cmd": "shell_interpreters", "cmd.exe": "shell_interpreters",
	// Command-runner wrappers take another command as their argument; allowing
	// one would re-open the composition path through a non-shell binary.
	"env": "command_launchers", "xargs": "command_launchers", "eval": "command_launchers",
	"exec": "command_launchers", "nohup": "command_launchers", "setsid": "command_launchers",
	"nice": "command_launchers", "ionice": "command_launchers", "timeout": "command_launchers",
	"stdbuf": "command_launchers", "chrt": "command_launchers", "taskset": "command_launchers",
	"watch": "command_launchers", "flock": "command_launchers",
	// The backend owns the container argv; a nested runtime or a namespace/mount
	// tool would let a command escape the granted container.
	"podman": "sandbox_control", "docker": "sandbox_control", "nerdctl": "sandbox_control",
	"buildah": "sandbox_control", "crun": "sandbox_control", "runc": "sandbox_control",
	"mount": "sandbox_control", "umount": "sandbox_control", "nsenter": "sandbox_control",
	"unshare": "sandbox_control", "chroot": "sandbox_control", "pivot_root": "sandbox_control",
	// Host control and process signalling must not be reachable from a tool.
	"systemctl": "host_control", "service": "host_control", "reboot": "host_control",
	"shutdown": "host_control", "poweroff": "host_control", "kill": "host_control",
	"killall": "host_control", "pkill": "host_control",
	"iptables": "host_control", "nft": "host_control", "ip": "host_control",
	"ifconfig": "host_control", "route": "host_control",
	// Network fetchers/remote channels have no legitimate use with network:none
	// and would be exfiltration paths under a future allowlist.
	"curl": "network_fetchers", "wget": "network_fetchers", "nc": "network_fetchers",
	"ncat": "network_fetchers", "netcat": "network_fetchers", "socat": "network_fetchers",
	"ssh": "network_fetchers", "scp": "network_fetchers", "sftp": "network_fetchers",
	"rsync": "network_fetchers",
}
