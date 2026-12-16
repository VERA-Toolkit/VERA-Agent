// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"context"
	"errors"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/execpolicy"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3precheck"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3verify"
	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// TestCapabilityConstructorGuards directly pins the fail-closed constructor
// guards: M3HostConfig.validate, BuildToolSeam and buildM3RunHost each reject a
// tool-enabled assembly without the capability authority/caller.
func TestCapabilityConstructorGuards(t *testing.T) {
	t.Run("M3HostConfig.validate requires capability gate for runs", func(t *testing.T) {
		repo, baseline := m3TestRepo(t)
		_ = baseline
		host, err := m3workspace.NewHost(t.TempDir())
		if err != nil {
			t.Fatalf("m3workspace.NewHost: %v", err)
		}
		base := M3HostConfig{
			Host:           host,
			TargetRepo:     repo,
			Verifier:       m3verify.New(nil),
			VerifyManifest: m3verify.Manifest{Entries: []m3verify.Entry{m3HostHelperEntry(t)}},
			Reviewer:       m3precheck.NewFakeSemanticModel(m3precheck.VerdictAccept),
			RunModel:       runflow.NewFakeModel(),
		}
		if err := base.validate(); !errors.Is(err, runflow.ErrCapabilityRequired) {
			t.Fatalf("validate(run model, nil capability) = %v; want ErrCapabilityRequired", err)
		}
		withAuth := base
		withAuth.Capability = &fixtureCapabilityAuthorizer{}
		if err := withAuth.validate(); !errors.Is(err, runflow.ErrCapabilityRequired) {
			t.Fatalf("validate(run model, capability but empty caller) = %v; want ErrCapabilityRequired", err)
		}
		withBadRole := withAuth
		withBadRole.CapabilityCaller = contracts.TrustedCaller{Subject: "service:test", Roles: []string{" "}}
		if err := withBadRole.validate(); !errors.Is(err, runflow.ErrCapabilityRequired) {
			t.Fatalf("validate(capability caller with blank role) = %v; want ErrCapabilityRequired", err)
		}
		valid := withAuth
		valid.CapabilityCaller = testTrustedCaller()
		if err := valid.validate(); err != nil {
			t.Fatalf("validate(valid capability gate) = %v; want nil", err)
		}
		// Capability mode without a run model still requires a trusted caller and
		// disables the direct route (validated in TestM3DirectRouteScopeAndDisabled).
		modeOnly := M3HostConfig{
			Host: host, TargetRepo: repo, Verifier: m3verify.New(nil),
			VerifyManifest: m3verify.Manifest{Entries: []m3verify.Entry{m3HostHelperEntry(t)}},
			Capability:     &fixtureCapabilityAuthorizer{},
		}
		if err := modeOnly.validate(); !errors.Is(err, runflow.ErrCapabilityRequired) {
			t.Fatalf("validate(capability without caller) = %v; want ErrCapabilityRequired", err)
		}
	})

	t.Run("BuildToolSeam requires capability authorizer and caller", func(t *testing.T) {
		root := t.TempDir()
		if _, err := BuildToolSeam(ToolHostConfig{WorkspaceRoot: root}, testScope); !errors.Is(err, runflow.ErrCapabilityRequired) {
			t.Fatalf("BuildToolSeam(nil capability) = %v; want ErrCapabilityRequired", err)
		}
		if _, err := BuildToolSeam(ToolHostConfig{WorkspaceRoot: root, Capability: &fixtureCapabilityAuthorizer{}}, testScope); !errors.Is(err, runflow.ErrCapabilityRequired) {
			t.Fatalf("BuildToolSeam(empty caller) = %v; want ErrCapabilityRequired", err)
		}
		authorizer, caller := fixtureToolHostCapability()
		seam, err := BuildToolSeam(ToolHostConfig{WorkspaceRoot: root, Capability: authorizer, CapabilityCaller: caller}, testScope)
		if err != nil || !seam.Enabled() || seam.Capability == nil {
			t.Fatalf("BuildToolSeam(valid gate) = %+v, %v", seam, err)
		}
	})

	t.Run("buildM3RunHost requires capability authorizer and trusted caller", func(t *testing.T) {
		task, _, _ := m3WriteExecutorFixture(t, []string{"readme.txt"})
		_, err := buildM3RunHost(context.Background(), task, testScope, runflow.NewFakeModel(), runflow.Counters{},
			execpolicy.TaskContractTiers(), nil, nil, nil, nil, testTrustedCaller())
		if !errors.Is(err, runflow.ErrCapabilityRequired) {
			t.Fatalf("buildM3RunHost(nil capability) = %v; want ErrCapabilityRequired", err)
		}
		_, err = buildM3RunHost(context.Background(), task, testScope, runflow.NewFakeModel(), runflow.Counters{},
			execpolicy.TaskContractTiers(), nil, nil, nil, &fixtureCapabilityAuthorizer{}, contracts.TrustedCaller{})
		if !errors.Is(err, runflow.ErrCapabilityRequired) {
			t.Fatalf("buildM3RunHost(empty caller) = %v; want ErrCapabilityRequired", err)
		}
	})
}
