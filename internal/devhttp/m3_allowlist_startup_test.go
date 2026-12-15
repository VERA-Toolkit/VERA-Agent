// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
)

// TestM3HostConfigAllowlistIsRefusedAtStartup proves the program host entry
// point (M3HostConfig.Tiers through NewHandler) rejects an allowlist network
// tier for every valid file tier without producing a handler that can accept a
// task.
func TestM3HostConfigAllowlistIsRefusedAtStartup(t *testing.T) {
	repo, _ := m3TestRepo(t)
	for _, file := range []execpolicy.FileTier{execpolicy.FileReadOnly, execpolicy.FileWorkspaceWrite} {
		t.Run(string(file), func(t *testing.T) {
			host, err := m3workspace.NewHost(t.TempDir())
			if err != nil {
				t.Fatalf("m3workspace.NewHost: %v", err)
			}
			cfg := validConfig(t, &fakeGate{}, writeAccessFile(t, testScope, time.Now().Add(time.Hour)))
			tiers := execpolicy.Tiers{File: file, Network: execpolicy.NetworkAllowlist, Process: execpolicy.ProcessSharedHost}
			cfg.M3 = &M3HostConfig{
				Host:           host,
				TargetRepo:     repo,
				Verifier:       m3verify.New(nil),
				VerifyManifest: m3verify.Manifest{Entries: []m3verify.Entry{m3HostHelperEntry(t)}},
				Reviewer:       m3precheck.NewFakeSemanticModel(m3precheck.VerdictAccept),
				Tiers:          &tiers,
			}
			handler, err := NewHandler(cfg)
			if handler != nil {
				t.Fatal("NewHandler returned a handler for an allowlist network tier; no host may accept tasks")
			}
			if !errors.Is(err, execpolicy.ErrTierNotSupported) {
				t.Fatalf("NewHandler = %v; want ErrTierNotSupported", err)
			}
			if !strings.Contains(err.Error(), "allowlist") || !strings.Contains(err.Error(), "not enabled") {
				t.Fatalf("NewHandler error = %q; want the allowlist value and not-enabled reason", err)
			}
		})
	}
}

// TestM3OpenTaskBodyCannotCarryTiers proves a task request body cannot inject a
// tier grant: the strict decoder refuses the unknown tiers field and no task is
// registered.
func TestM3OpenTaskBodyCannotCarryTiers(t *testing.T) {
	env := newM3TestEnv(t, m3precheck.VerdictAccept)
	body := fmt.Sprintf(`{"task_id":"task-tiers","baseline_commit":%q,"write_set":{"allow":["readme.txt"]},"tiers":{"file":"workspace-write","network":"allowlist","process":"shared-host"}}`, env.baseline)
	rec := do(t, env.handler, http.MethodPost, "/m3/tasks", body)
	assertStatus(t, rec, http.StatusBadRequest)
	if !strings.Contains(rec.Body.String(), "invalid") {
		t.Fatal("open with a tiers body did not produce an invalid refusal")
	}
	m3AssertUnknownTask(t, do(t, env.handler, http.MethodGet, "/m3/tasks/task-tiers", ""))
}
