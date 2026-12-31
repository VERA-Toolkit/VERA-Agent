// SPDX-License-Identifier: Apache-2.0

package releaseartifact

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
)

const probeOutputLimit = 1024

type boundedWriter struct {
	buf   bytes.Buffer
	limit int
}

func (w *boundedWriter) Write(p []byte) (int, error) {
	if w.buf.Len()+len(p) > w.limit {
		remaining := w.limit - w.buf.Len()
		if remaining > 0 {
			_, _ = w.buf.Write(p[:remaining])
		}
		return len(p), nil
	}
	return w.buf.Write(p)
}

func expectedVersionOutput(br BuildRecord) string {
	return "program=vera-agent-dev\n" +
		"go=" + br.GoVersion + "\n" +
		"source_revision=" + br.SourceRevision + "\n" +
		"source_tree_sha256=" + br.SourceTreeSHA256 + "\n"
}

// probeVersion runs only the side-effect-free -version entry on an artifact
// whose bytes have already been verified against the trusted build record.
// The output is a consistency check, never an authority on its own.
func probeVersion(parent context.Context, artifactPath string, br BuildRecord) error {
	ctx, cancel := probeTimeout(parent)
	defer cancel()
	stdout := &boundedWriter{limit: probeOutputLimit}
	stderr := &boundedWriter{limit: probeOutputLimit}
	cmd := exec.CommandContext(ctx, artifactPath, "-version")
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	// Do not pass caller secrets, Router configuration or VERA_* environment to
	// the artifact. Only the OS root directory variables needed to start a
	// Windows process are retained.
	env := make([]string, 0, 2)
	for _, key := range []string{"SYSTEMROOT", "WINDIR"} {
		if value := os.Getenv(key); value != "" {
			env = append(env, key+"="+value)
		}
	}
	cmd.Env = env
	if err := cmd.Run(); err != nil {
		// Windows reports a process killed by CommandContext with a plain exit
		// status (for example "exit status 1") and drops the context cause.
		// Keep the bounded-timeout identity visible so a slow host is
		// diagnosed as a probe deadline rather than a probe assertion failure.
		if ctxErr := ctx.Err(); ctxErr != nil {
			return fmt.Errorf("%w: probe context: %w: %w", ErrProbeFailed, ctxErr, err)
		}
		return fmt.Errorf("%w: %w", ErrProbeFailed, err)
	}
	if ctx.Err() != nil {
		return fmt.Errorf("%w: probe timeout", ErrProbeFailed)
	}
	if stdout.buf.Len() >= probeOutputLimit || stderr.buf.Len() != 0 {
		return fmt.Errorf("%w: probe produced unexpected stderr or oversized output", ErrProbeFailed)
	}
	if got, want := stdout.buf.String(), expectedVersionOutput(br); got != want {
		return fmt.Errorf("%w: version identity does not match the trusted build record", ErrProbeFailed)
	}
	return nil
}
