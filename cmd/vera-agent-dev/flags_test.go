// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"flag"
	"log"
	"net"
	"strconv"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/devhttp"
	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sqlitestore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/store"
)

// pinnedFlag is the expected default value and usage of one development flag.
type pinnedFlag struct {
	def   string
	usage string
}

func pinnedDevFlagSurface() map[string]pinnedFlag {
	return map[string]pinnedFlag{
		"access-file": {"", "path to the owner-injected access file: {\"subject\",\"scope\",\"expires_at\"}"},
		"addr":        {"127.0.0.1:0", "loopback listen address"},
		"agent-instance": {"",
			"agent instance id reported by GET /health; generated and logged when empty"},
		"compaction": {"off",
			"automatic context compaction after an over-threshold turn: off|llm-summary-v0|noop (uses the configured Router for llm-summary-v0; default off adds no model calls)"},
		"compaction-threshold-bytes": {"0",
			"model-visible snapshot size in bytes above which automatic compaction triggers once per session; required when --compaction is not off"},
		"dev-unauthenticated": {"false", "enable the development-only host (required)"},
		"group-file-a": {"",
			"group workspace relative file read by roster worker 1; empty leaves the /group run surface not configured"},
		"group-file-b": {"",
			"group workspace relative file read by roster worker 2; empty leaves the /group run surface not configured"},
		"group-workspace-root": {"",
			"absolute directory of the group workers' fixed M2 read-only root; empty leaves the /group run surface not configured"},
		"m3-file-tier": {"",
			"declared M3 execution file tier: read-only|workspace-write; empty derives workspace-write from the task contract (the generic default without a contract is read-only)"},
		"m3-network-tier": {"",
			"declared M3 execution network tier: none (allowlist stays in the closed vocabulary but is rejected at startup because this phase has no egress enforcement); empty keeps the task-contract baseline none"},
		"m3-precheck-reviewer": {"none",
			"development-only deterministic M3 precheck reviewer: none|accept|reject|needs-human|unavailable"},
		"m3-shell-backend": {"none",
			"sandbox backend of the bounded M3 shell tool: none|podman; podman is the only implemented backend and its availability is probed at startup"},
		"m3-shell-write-domain": {"",
			"task-worktree-relative directory granted to the bounded M3 shell tool (must exist in --m3-target-repo); empty leaves the shell tool unexposed"},
		"m3-target-repo": {"",
			"absolute root of the one target Git work tree the M3 host may use; a request can never supply or widen it"},
		"m3-verify-manifest": {"",
			"path to the task-level fixed-verification manifest JSON; empty leaves the /m3 surface not configured"},
		"m3-worktree-base": {"",
			"absolute directory below which the M3 host creates one detached worktree per task; empty leaves the /m3 surface not configured"},
		"title-llm": {"false",
			"generate an LLM session title after the first input (uses the configured Router; default off keeps model_calls at 0)"},
		"tool-permit-version": {"0",
			"read-only range permit version; zero means 1 when --workspace-root is set"},
		"tool-root-ref": {"",
			"opaque, non-secret root reference for the tool permit; empty means dev-workspace"},
		"skills": {"off",
			"skill subsystem: off|on (default off registers no skill route, no loader and no skill block)"},
		"skill-asset-root": {"",
			"absolute root directory of the content-addressed skill asset store (required with --skills=on)"},
		"skill-apply": {"",
			"repeatable skill applied to every model round: <id>@<version>#sha256:<64 hex> (exact identity; requires --skills=on)"},
		"mcp": {"off",
			"MCP subsystem: off|on (default off exposes no MCP tools and leaves tool/skill behavior unchanged)"},
		"mcp-config": {"",
			"absolute path to the MCP server config JSON (required with --mcp=on)"},
		"mcp-quarantine-root": {"",
			"absolute quarantine staging directory for high-risk MCP metadata/results (required with --mcp=on)"},
		"workspace-root": {"",
			"absolute workspace directory for the M2 read-only tool seam; empty disables the tool seam"},
		"version": {"false",
			"print build identity and exit without starting the host"},
	}
}

// TestRegisterDevFlagsPinsTheCLISurface freezes every flag name, default value
// and usage string of the development host. The refactor of run() only moved
// registration behind registerDevFlags; this test makes any drift in the
// command-line surface (missing, renamed, added flag or changed default/help)
// fail here instead of silently changing how the host is started.
func TestRegisterDevFlagsPinsTheCLISurface(t *testing.T) {
	fs := flag.NewFlagSet("vera-agent-dev", flag.ContinueOnError)
	registerDevFlags(fs)
	want := pinnedDevFlagSurface()
	seen := 0
	fs.VisitAll(func(f *flag.Flag) {
		seen++
		w, ok := want[f.Name]
		if !ok {
			t.Errorf("unexpected flag registered: -%s", f.Name)
			return
		}
		if f.DefValue != w.def {
			t.Errorf("-%s default = %q; want %q", f.Name, f.DefValue, w.def)
		}
		if f.Usage != w.usage {
			t.Errorf("-%s usage = %q; want %q", f.Name, f.Usage, w.usage)
		}
	})
	if seen != len(want) {
		t.Errorf("registered flags = %d; want %d", seen, len(want))
	}

	// Parsing through parseDevFlags must bind the typed pointers, not only
	// register matching names: a kind change (bool/int/string) would otherwise
	// escape the metadata check above.
	parsed, code := parseDevFlags([]string{
		"--dev-unauthenticated",
		"--addr=127.0.0.1:9",
		"--tool-permit-version=2",
		"--title-llm",
		"--compaction=llm-summary-v0",
		"--compaction-threshold-bytes=4096",
		"--m3-shell-backend=podman",
	})
	if code != 0 || parsed == nil {
		t.Fatalf("parseDevFlags(valid args) = (%v, %d); want (flags, 0)", parsed, code)
	}
	if !*parsed.devUnauthenticated || *parsed.addr != "127.0.0.1:9" || *parsed.toolPermitVersion != 2 ||
		!*parsed.titleLLM || *parsed.m3ShellBackend != "podman" ||
		*parsed.compaction != "llm-summary-v0" || *parsed.compactionThreshold != 4096 {
		t.Fatalf("parseDevFlags bound wrong values: %+v", parsed)
	}
	if *parsed.agentInstance != "" || *parsed.m3PrecheckReviewer != "none" || *parsed.toolRootRef != "" {
		t.Fatalf("parseDevFlags defaults changed: agent=%q reviewer=%q rootRef=%q",
			*parsed.agentInstance, *parsed.m3PrecheckReviewer, *parsed.toolRootRef)
	}
}

// startupLogBackend is a store.Backend double for logStartup. Only the two
// methods logStartup calls are implemented; any other call panics on the nil
// embedded interface.
type startupLogBackend struct {
	store.Backend
	version int
	caps    store.Capabilities
}

func (b startupLogBackend) SchemaVersion() int               { return b.version }
func (b startupLogBackend) Capabilities() store.Capabilities { return b.caps }

// startupLogCase is one assembled devHost and the exact startup lines it prints.
type startupLogCase struct {
	name string
	host *devHost
	want []string
}

const disabledToolsStartupLine = "M2 tools: disabled; tool proposals are closed as unavailable and the M1 text path is unchanged"
const notGovernedCapabilityStartupLine = "capability: NOT GOVERNED (tool surfaces disabled; reason=capability not initialized)"

func postgresStartupLogCase(listener net.Listener, addr string) startupLogCase {
	return startupLogCase{
		name: "postgresql durable surface",
		host: &devHost{
			backend: startupLogBackend{version: 4, caps: store.Capabilities{
				DurableRuns: true, DurableReviews: true, ExecLayer: true,
			}},
			source:         pgstore.SourceLabel,
			statusLine:     "PostgreSQL",
			instanceID:     "agent-test",
			accessPath:     "/tmp/access.json",
			modelLine:      "model-line",
			titleLine:      "title-line",
			compactionLine: "compaction-line",
			signalLine:     "signal-line",
			m3Line:         "m3-line",
			groupLine:      "group-line",
			groupWriteLine: "group write timeout: 2m0s (derived from worker_timeout=1m30s)",
			listener:       listener,
			handlerConfig:  devhttp.Config{SchemaVersion: 4},
		},
		want: []string{
			"!!! DEVELOPMENT ONLY: loopback-only, access-file-scoped, no isolation !!!",
			"agent instance id: agent-test",
			"access file: /tmp/access.json",
			"store: PostgreSQL (internal schema version 4; wire schema_version 4)",
			"turn/run facts: durable (PostgreSQL authority)",
			"review decisions: durable (" + pgstore.SourceLabel + ")",
			"exec layer: task plans and append-only steps (" + pgstore.SourceLabel + ")",
			"model-line",
			"title-line",
			"compaction-line",
			"signal-line",
			disabledToolsStartupLine,
			notGovernedCapabilityStartupLine,
			"m3-line",
			"group-line",
			"group write timeout: 2m0s (derived from worker_timeout=1m30s)",
			"listening on http://" + addr,
		},
	}
}

func sqliteStartupLogCase(listener net.Listener, addr string) startupLogCase {
	return startupLogCase{
		name: "sqlite bootstrap without group write line",
		host: &devHost{
			backend: startupLogBackend{version: sqlitestore.SchemaVersion, caps: store.Capabilities{
				DurableRuns: false, DurableReviews: true, ExecLayer: false,
			}},
			source:         sqlitestore.SourceLabel,
			statusLine:     sqlitestore.StatusLine,
			instanceID:     "agent-test",
			accessPath:     "/tmp/access.json",
			modelLine:      "model-line",
			titleLine:      "title-line",
			compactionLine: "compaction-line",
			signalLine:     "signal-line",
			m3Line:         "m3-line",
			groupLine:      "group run: not configured (missing --group-workspace-root, --group-file-a, --group-file-b)",
			groupWriteLine: "",
			listener:       listener,
			handlerConfig:  devhttp.Config{SchemaVersion: sqlitestore.WireSchemaVersionFor(sqlitestore.SchemaVersion)},
		},
		want: []string{
			"!!! DEVELOPMENT ONLY: loopback-only, access-file-scoped, no isolation !!!",
			"agent instance id: agent-test",
			"access file: /tmp/access.json",
			"store: " + sqlitestore.StatusLine + " (internal schema version " + strconv.Itoa(sqlitestore.SchemaVersion) +
				"; wire schema_version " + strconv.Itoa(sqlitestore.WireSchemaVersionFor(sqlitestore.SchemaVersion)) + ")",
			"turn/run facts: process-local in-memory (durable PostgreSQL is the acceptance authority)",
			"review decisions: durable (" + sqlitestore.SourceLabel + ")",
			"exec layer: unavailable (" + sqlitestore.SourceLabel + "); the agent group requires PostgreSQL",
			"model-line",
			"title-line",
			"compaction-line",
			"signal-line",
			disabledToolsStartupLine,
			notGovernedCapabilityStartupLine,
			"m3-line",
			"group run: not configured (missing --group-workspace-root, --group-file-a, --group-file-b)",
			"listening on http://" + addr,
		},
	}
}

func processLocalStartupLogCase(listener net.Listener, addr string) startupLogCase {
	return startupLogCase{
		name: "process-local review decisions",
		host: &devHost{
			backend:        startupLogBackend{version: 7, caps: store.Capabilities{}},
			source:         "test-source",
			statusLine:     "test store",
			instanceID:     "agent-test",
			accessPath:     "/tmp/access.json",
			modelLine:      "model-line",
			titleLine:      "title-line",
			compactionLine: "compaction-line",
			signalLine:     "signal-line",
			m3Line:         "m3-line",
			groupLine:      "group-line",
			listener:       listener,
			handlerConfig:  devhttp.Config{SchemaVersion: 9},
		},
		want: []string{
			"!!! DEVELOPMENT ONLY: loopback-only, access-file-scoped, no isolation !!!",
			"agent instance id: agent-test",
			"access file: /tmp/access.json",
			"store: test store (internal schema version 7; wire schema_version 9)",
			"turn/run facts: process-local in-memory (durable PostgreSQL is the acceptance authority)",
			"review decisions: process-local in-memory",
			"exec layer: unavailable (test-source); the agent group requires PostgreSQL",
			"model-line",
			"title-line",
			"compaction-line",
			"signal-line",
			disabledToolsStartupLine,
			notGovernedCapabilityStartupLine,
			"m3-line",
			"group-line",
			"listening on http://" + addr,
		},
	}
}

func startupLogCases(listener net.Listener, addr string) []startupLogCase {
	return []startupLogCase{
		postgresStartupLogCase(listener, addr),
		sqliteStartupLogCase(listener, addr),
		processLocalStartupLogCase(listener, addr),
	}
}

// TestLogStartupPinsStartupLines freezes the text and order of every startup
// log line run() prints after assembly: the development banner, instance id,
// access file, store/capability lines, the selected surface lines, the group
// write-timeout line and the listening address. The refactor moved these lines
// out of run() into logStartup; splitting them must not change one byte.
func TestLogStartupPinsStartupLines(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = listener.Close() }()
	addr := listener.Addr().String()

	prevOut, prevFlags := log.Writer(), log.Flags()
	defer log.SetOutput(prevOut)
	defer log.SetFlags(prevFlags)
	log.SetFlags(0)

	for _, tc := range startupLogCases(listener, addr) {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			log.SetOutput(&buf)
			defer log.SetOutput(prevOut)
			tc.host.logStartup()
			got := buf.String()
			want := strings.Join(tc.want, "\n") + "\n"
			if got != want {
				t.Fatalf("startup log =\n%s\nwant:\n%s", got, want)
			}
		})
	}
}
