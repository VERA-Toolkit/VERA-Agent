// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// BuildRunArgv assembles the complete podman argv of one run. This function is
// the single owner of the container flags: a RunSpec carries only data, so a
// tool call can never add `--privileged`, an extra `-v`, `--env-host` or any
// other flag (spike §5.3 invariant 1). The command argv is appended after the
// image reference and is executed directly: podman never receives a shell
// string.
func BuildRunArgv(binary string, spec RunSpec) ([]string, error) {
	if strings.TrimSpace(binary) == "" {
		return nil, fmt.Errorf("%w: podman binary is empty", ErrSpecInvalid)
	}
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	argv := make([]string, 0, 24+len(spec.Labels)*2+len(spec.EnvDeclared)*2+len(spec.Mounts)*2+len(spec.Argv))
	argv = append(argv, binary, "run", "--rm", "--pull=never", "--name", spec.ContainerName())
	argv = append(argv, "--label", managedLabel+"="+managedLabelValue)
	for _, key := range sortedLabelKeys(spec.Labels) {
		argv = append(argv, "--label", key+"="+spec.Labels[key])
	}
	if spec.ReadOnlyRoot {
		argv = append(argv, "--read-only", "--tmpfs", "/tmp:rw,size=64m")
	}
	argv = append(argv, "--network", string(spec.Network))
	argv = append(argv, "--cpus", formatCPU(spec.Limits.CPUMilli))
	argv = append(argv, "--memory", strconv.FormatInt(spec.Limits.MemoryBytes, 10))
	argv = append(argv, "--pids-limit", strconv.Itoa(spec.Limits.Pids))
	// The built-in timeout is only a backstop: the host watchdog is the
	// classification authority, so give podman a grace window over it.
	argv = append(argv, "--timeout", strconv.Itoa(int(spec.Timeout.Seconds())+killGraceSeconds))
	for _, name := range spec.EnvDeclared {
		// Name form only: podman reads the value from the governance process env,
		// so no env value ever enters the argv (ADR-064).
		argv = append(argv, "-e", name)
	}
	for _, mount := range spec.Mounts {
		argv = append(argv, "-v", mountArgument(mount))
	}
	argv = append(argv, "--workdir", filepathSlash(spec.Cwd))
	argv = append(argv, spec.ImageRef)
	argv = append(argv, spec.Argv...)
	return argv, nil
}

func sortedLabelKeys(labels map[string]string) []string {
	keys := make([]string, 0, len(labels))
	for key := range labels {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func formatCPU(milli int) string {
	if milli%1000 == 0 {
		return strconv.Itoa(milli / 1000)
	}
	return strconv.FormatFloat(float64(milli)/1000, 'f', -1, 64)
}

func mountArgument(mount Mount) string {
	argument := mount.HostPath + ":" + filepathSlash(mount.ContainerPath)
	if mount.ReadOnly {
		return argument + ":ro"
	}
	return argument + ":rw"
}

// filepathSlash normalizes an absolute container path to the slash form podman
// expects on every host.
func filepathSlash(value string) string {
	return strings.ReplaceAll(value, "\\", "/")
}
