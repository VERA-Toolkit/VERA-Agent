// SPDX-License-Identifier: Apache-2.0

// Command vera-agent-dev runs the loopback-only, access-file-scoped development
// HTTP host for the session directory and session-input admission.
//
// It is not a production entry point. It starts only with an explicit
// --dev-unauthenticated flag, binds only to loopback, reads its trusted access
// basis from --access-file on every request, and never isolates callers.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/devhttp"
	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
)

const dsnEnv = "VERA_AGENT_PG_DSN"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("vera-agent-dev", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	devUnauthenticated := fs.Bool("dev-unauthenticated", false,
		"enable the development-only host (required)")
	addr := fs.String("addr", "127.0.0.1:0", "loopback listen address")
	agentInstance := fs.String("agent-instance", "",
		"agent instance id reported by GET /health; generated and logged when empty")
	accessPath := fs.String("access-file", "",
		"path to the owner-injected access file: {\"subject\",\"scope\",\"expires_at\"}")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !*devUnauthenticated {
		fmt.Fprintln(os.Stderr, "refusing to start: --dev-unauthenticated is required")
		fmt.Fprintln(os.Stderr, "this host is development-only, loopback-only and access-file-scoped")
		return 2
	}
	if err := devhttp.ValidateListenAddr(*addr); err != nil {
		fmt.Fprintf(os.Stderr, "invalid listen address: %v\n", err)
		return 2
	}
	if *accessPath == "" {
		fmt.Fprintln(os.Stderr, "refusing to start: --access-file is required")
		return 2
	}

	dsn := os.Getenv(dsnEnv)
	if dsn == "" {
		fmt.Fprintf(os.Stderr, "%s is not set\n", dsnEnv)
		return 2
	}

	// The access file must yield a current access basis at startup; otherwise
	// the host would serve nothing but denials.
	accessFile, err := devhttp.LoadAccessFile(*accessPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "access file is not usable: %v\n", err)
		return 2
	}

	pool, err := pgstore.NewPool(dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid config (class=%s)\n", pgstore.FailureClass(err))
		return 2
	}
	defer pool.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := pool.Connect(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "connect failed (class=%s)\n", pgstore.FailureClass(err))
		return 1
	}
	if err := pool.Check(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "check failed (class=%s)\n", pgstore.FailureClass(err))
		fmt.Fprintln(os.Stderr, "run the explicit maintenance command with -migrate before starting this host")
		return 1
	}

	instanceID := *agentInstance
	if instanceID == "" {
		instanceID, err = devhttp.NewInstanceID()
		if err != nil {
			fmt.Fprintf(os.Stderr, "generate instance id: %v\n", err)
			return 1
		}
	}

	gate, err := pgstore.NewSessionInputGate(pool, nil, devhttp.AccessBasisVerifier)
	if err != nil {
		fmt.Fprintf(os.Stderr, "build gate: %v\n", err)
		return 1
	}

	listener, err := net.Listen("tcp", *addr)
	if err != nil {
		fmt.Fprintf(os.Stderr, "listen: %v\n", err)
		return 1
	}
	tcpAddr, ok := listener.Addr().(*net.TCPAddr)
	if !ok || !tcpAddr.IP.IsLoopback() {
		_ = listener.Close()
		fmt.Fprintf(os.Stderr, "refusing non-loopback listener %q\n", listener.Addr())
		return 1
	}
	hostAllowlist := devhttp.HostAllowlistFromAddr(listener.Addr())
	if len(hostAllowlist) == 0 {
		_ = listener.Close()
		fmt.Fprintln(os.Stderr, "refusing start: listener address yielded no Host allowlist")
		return 1
	}

	// This batch has no model or tool adapter; the injected counters exist so
	// GET /health can prove both stay at zero.
	var modelCalls, toolCalls atomic.Int64

	handler, err := devhttp.NewHandler(devhttp.Config{
		Enabled:       true,
		Gate:          gate,
		InstanceID:    instanceID,
		HostAllowlist: hostAllowlist,
		Access:        accessFile,
		Counters:      devhttp.Counters{ModelCalls: &modelCalls, ToolCalls: &toolCalls},
		SchemaVersion: pgstore.SchemaVersion,
	})
	if err != nil {
		_ = listener.Close()
		fmt.Fprintf(os.Stderr, "build handler: %v\n", err)
		return 1
	}

	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	log.Printf("!!! DEVELOPMENT ONLY: loopback-only, access-file-scoped, no isolation !!!")
	log.Printf("agent instance id: %s", instanceID)
	log.Printf("access file: %s", *accessPath)
	log.Printf("listening on http://%s", listener.Addr().String())
	if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, "serve failed")
		return 1
	}
	return 0
}
