// SPDX-License-Identifier: Apache-2.0

// Command vera-agent-dev runs the development-only, unauthenticated, unisolated
// HTTP host for the session directory and session-input admission.
//
// It is not a production entry point. It starts only with an explicit
// --dev-unauthenticated flag, binds only to loopback, and never authenticates
// or isolates callers.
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
		"enable the development-only, unauthenticated, unisolated host (required)")
	addr := fs.String("addr", "127.0.0.1:0", "loopback listen address")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if !*devUnauthenticated {
		fmt.Fprintln(os.Stderr, "refusing to start: --dev-unauthenticated is required")
		fmt.Fprintln(os.Stderr, "this host is development-only, unauthenticated and unisolated")
		return 2
	}
	if err := devhttp.ValidateListenAddr(*addr); err != nil {
		fmt.Fprintf(os.Stderr, "invalid listen address: %v\n", err)
		return 2
	}

	dsn := os.Getenv(dsnEnv)
	if dsn == "" {
		fmt.Fprintf(os.Stderr, "%s is not set\n", dsnEnv)
		return 2
	}
	pool, err := pgstore.NewPool(dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "invalid config: %v\n", err)
		return 2
	}
	defer pool.Close()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := pool.Connect(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "connect: %v\n", err)
		return 1
	}
	if err := pool.Check(ctx); err != nil {
		fmt.Fprintf(os.Stderr, "check: %v\n", err)
		fmt.Fprintln(os.Stderr, "run the explicit maintenance command with -migrate before starting this host")
		return 1
	}

	gate, err := pgstore.NewSessionInputGate(pool, nil, devhttp.DevAccessVerifier(devhttp.DevScope))
	if err != nil {
		fmt.Fprintf(os.Stderr, "build gate: %v\n", err)
		return 1
	}
	handler, err := devhttp.NewHandler(devhttp.Config{
		Enabled: true,
		Scope:   devhttp.DevScope,
		Subject: devhttp.DevSubject,
		Gate:    gate,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "build handler: %v\n", err)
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

	log.Printf("!!! DEVELOPMENT ONLY: unauthenticated, unisolated !!!")
	log.Printf("subject=%s (fixed label, not an authenticated principal) scope=%s", devhttp.DevSubject, devhttp.DevScope)
	log.Printf("listening on http://%s", listener.Addr().String())
	if err := srv.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(os.Stderr, "serve: %v\n", err)
		return 1
	}
	return 0
}
