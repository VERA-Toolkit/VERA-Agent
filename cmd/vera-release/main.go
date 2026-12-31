// SPDX-License-Identifier: Apache-2.0

// Command vera-release is the isolated release-slot candidate. It acts only on
// an explicit isolated release root and requires an injected trusted authority
// and independently injected trusted access scope for every operation.
//
// By default neither is configured and every command refuses before touching a
// root or executing an artifact. A host may explicitly configure the durable
// authority with the three environment variables below; the authority then
// reads the existing PostgreSQL review/evidence stores and configured build
// records. There is deliberately no flag that accepts a caller-authored review
// record, caller boolean, candidate evidence or scope claim:
//
//	VERA_RELEASE_TRUSTED_SCOPE   trusted access scope used for durable reads
//	VERA_AGENT_PG_DSN            host PostgreSQL connection (never printed)
//	VERA_RELEASE_BUILD_RECORDS   os.PathListSeparator list of build record files/dirs
//
// A partially configured durable authority refuses; it never falls back to an
// unauthenticated or in-memory authority.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
	"github.com/VERA-Toolkit/VERA-Agent/internal/releaseartifact"
	"github.com/VERA-Toolkit/VERA-Agent/internal/releaseauthority"
	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

func main() {
	os.Exit(runMain(context.Background(), os.Args[1:], os.Getenv))
}

const (
	envTrustedScope = "VERA_RELEASE_TRUSTED_SCOPE"
	envPGDSN        = "VERA_AGENT_PG_DSN"
	envBuildRecords = "VERA_RELEASE_BUILD_RECORDS"
)

// durableConfig is the host-provided durable-authority configuration read from
// the process environment. It never carries a review decision, evidence packet
// or accept boolean.
type durableConfig struct {
	scope        sessioninput.Scope
	dsn          string
	buildRecords []string
}

// durableConfigFromEnv resolves the complete durable configuration or reports
// configured=false when none of its variables is set (preserving the default
// always-refuse entry). A partial or malformed configuration is an error.
func durableConfigFromEnv(getenv func(string) string) (durableConfig, bool, error) {
	scope := strings.TrimSpace(getenv(envTrustedScope))
	dsn := strings.TrimSpace(getenv(envPGDSN))
	rawRecords := strings.TrimSpace(getenv(envBuildRecords))
	if scope == "" && dsn == "" && rawRecords == "" {
		return durableConfig{}, false, nil
	}
	if scope == "" || dsn == "" || rawRecords == "" {
		return durableConfig{}, false, fmt.Errorf("incomplete durable authority configuration: %s, %s and %s are all required", envTrustedScope, envPGDSN, envBuildRecords)
	}
	records := make([]string, 0, 4)
	for _, part := range strings.Split(rawRecords, string(os.PathListSeparator)) {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			records = append(records, trimmed)
		}
	}
	if len(records) == 0 {
		return durableConfig{}, false, fmt.Errorf("durable authority configuration requires at least one build record location")
	}
	return durableConfig{scope: sessioninput.Scope(scope), dsn: dsn, buildRecords: records}, true, nil
}

// runMain is the production dispatch. With no durable configuration it keeps
// the original no-authority refusal; with a complete configuration it opens
// the durable authority, validates the store schema and runs the same CLI.
func runMain(ctx context.Context, args []string, getenv func(string) string) int {
	cfg, configured, err := durableConfigFromEnv(getenv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "vera-release: %v\n", err)
		return 1
	}
	if !configured {
		return run(ctx, args, nil, "")
	}
	command, opts, ok := parseReleaseArguments(args)
	if !ok {
		return 2
	}
	return runDurable(ctx, command, opts, cfg)
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage: vera-release <verify|stage|activate|rollback> -root <isolated-release-root> [-manifest <candidate-manifest.json>] [-artifact <binary>]")
}

type releaseCommand struct {
	name                       string
	needManifest, needArtifact bool
}

type releaseOptions struct {
	root, manifest, artifact string
}

// commandFor resolves the subcommand and which inputs it requires.
func commandFor(args []string) (releaseCommand, bool) {
	if len(args) == 0 {
		usage(os.Stderr)
		return releaseCommand{}, false
	}
	command := releaseCommand{name: args[0]}
	switch command.name {
	case "verify", "stage":
		command.needManifest, command.needArtifact = true, true
	case "activate":
		command.needManifest = true
	case "rollback":
	default:
		fmt.Fprintf(os.Stderr, "vera-release: unknown command %q\n", command.name)
		usage(os.Stderr)
		return releaseCommand{}, false
	}
	return command, true
}

// parseReleaseFlags parses and validates the flags of one resolved command.
func parseReleaseFlags(command releaseCommand, args []string) (releaseOptions, bool) {
	fs := flag.NewFlagSet("vera-release "+command.name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: vera-release %s -root <isolated-release-root>", command.name)
		if command.needManifest {
			fmt.Fprint(os.Stderr, " -manifest <candidate-manifest.json>")
		}
		if command.needArtifact {
			fmt.Fprint(os.Stderr, " -artifact <binary>")
		}
		fmt.Fprintln(os.Stderr)
	}
	root := fs.String("root", "", "explicit isolated release root directory")
	manifest := fs.String("manifest", "", "candidate manifest JSON path")
	artifact := fs.String("artifact", "", "locally built artifact path")
	if err := fs.Parse(args); err != nil {
		return releaseOptions{}, false
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(os.Stderr, "vera-release: unexpected argument %q\n", fs.Arg(0))
		return releaseOptions{}, false
	}
	if *root == "" {
		fmt.Fprintln(os.Stderr, "vera-release: -root is required")
		return releaseOptions{}, false
	}
	if command.needManifest && *manifest == "" {
		fmt.Fprintln(os.Stderr, "vera-release: -manifest is required for "+command.name)
		return releaseOptions{}, false
	}
	if command.needArtifact && *artifact == "" {
		fmt.Fprintln(os.Stderr, "vera-release: -artifact is required for "+command.name)
		return releaseOptions{}, false
	}
	return releaseOptions{root: *root, manifest: *manifest, artifact: *artifact}, true
}

// executeReleaseCommand dispatches one validated command to the store.
func executeReleaseCommand(ctx context.Context, store *releaseartifact.Store, command string, opts releaseOptions) (any, error) {
	switch command {
	case "verify":
		return store.Verify(ctx, opts.manifest, opts.artifact)
	case "stage":
		return store.Stage(ctx, opts.manifest, opts.artifact)
	case "activate":
		return store.Activate(ctx, opts.manifest)
	default:
		return store.Rollback(ctx)
	}
}

// encodeReleaseResult writes the indented command result to stdout.
func encodeReleaseResult(result any) error {
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return encoder.Encode(result)
}

func run(ctx context.Context, args []string, authority releaseartifact.TrustedAuthority, trustedScope sessioninput.Scope) int {
	command, opts, ok := parseReleaseArguments(args)
	if !ok {
		return 2
	}
	return executeRelease(ctx, command, opts, authority, trustedScope)
}

// parseReleaseArguments validates the command and flags before any authority
// or release root is opened.
func parseReleaseArguments(args []string) (releaseCommand, releaseOptions, bool) {
	command, ok := commandFor(args)
	if !ok {
		return releaseCommand{}, releaseOptions{}, false
	}
	opts, ok := parseReleaseFlags(command, args[1:])
	if !ok {
		return releaseCommand{}, releaseOptions{}, false
	}
	return command, opts, true
}

// executeRelease opens the explicit release root with the supplied authority
// and dispatches one validated command.
func executeRelease(ctx context.Context, command releaseCommand, opts releaseOptions, authority releaseartifact.TrustedAuthority, trustedScope sessioninput.Scope) int {
	store, err := releaseartifact.Open(opts.root, authority, trustedScope)
	if err != nil {
		fmt.Fprintf(os.Stderr, "vera-release: %v\n", err)
		return 1
	}
	defer func() { _ = store.Close() }()

	result, err := executeReleaseCommand(ctx, store, command.name, opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "vera-release: %v\n", err)
		return 1
	}
	if err := encodeReleaseResult(result); err != nil {
		fmt.Fprintf(os.Stderr, "vera-release: write output: %v\n", err)
		return 1
	}
	return 0
}

// runDurable opens the host-configured durable authority for one validated
// command. It connects PostgreSQL, requires the existing schema readiness check
// and only then enters the release state machine. Connection failures print a
// bounded failure class, never the configured DSN.
func runDurable(parent context.Context, command releaseCommand, opts releaseOptions, cfg durableConfig) int {
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	pool, err := pgstore.NewPool(cfg.dsn)
	if err != nil {
		fmt.Fprintln(os.Stderr, "vera-release: durable authority connection configuration is invalid")
		return 1
	}
	if err := pool.Connect(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "vera-release: durable authority store unavailable (%s)\n", pgstore.FailureClass(err))
		return 1
	}
	defer pool.Close()
	if err := pool.Check(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "vera-release: durable authority store is not ready (%s)\n", pgstore.FailureClass(err))
		return 1
	}
	authority, err := releaseauthority.New(releaseauthority.Config{
		Scope: cfg.scope, Pool: pool, BuildRecords: cfg.buildRecords,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "vera-release: durable authority is not configured correctly: %v\n", err)
		return 1
	}
	return executeRelease(parent, command, opts, authority, cfg.scope)
}
