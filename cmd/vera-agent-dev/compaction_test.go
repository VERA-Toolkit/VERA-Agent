// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/components/compaction"
	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall"
	"github.com/VERA-Toolkit/VERA-Agent/kernel/runflow"
)

func clearRouterEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{managedcall.EnvBaseURL, managedcall.EnvCredential, managedcall.EnvModel} {
		t.Setenv(key, "")
	}
}

func setCompleteRouterEnv(t *testing.T) {
	t.Helper()
	t.Setenv(managedcall.EnvBaseURL, "http://127.0.0.1:1")
	t.Setenv(managedcall.EnvCredential, "do-not-log-this-credential")
	t.Setenv(managedcall.EnvModel, "deepseek-flash")
}

// TestSelectCompactionIsOffByDefault pins AC3's assembly default: no
// Compaction config is injected, so the run service builds no snapshot and
// calls no Compactor for any turn.
func TestSelectCompactionIsOffByDefault(t *testing.T) {
	clearRouterEnv(t)
	for _, mode := range []string{"off", ""} {
		cfg, line, err := selectCompaction(mode, 0, nil)
		if err != nil || cfg != nil {
			t.Fatalf("selectCompaction(%q) = (%+v,%v); want (nil,nil) = disabled", mode, cfg, err)
		}
		if !strings.Contains(line, "disabled") || !strings.Contains(line, "default") {
			t.Fatalf("compaction log line = %q; want an explicit default-disabled state", line)
		}
	}
	if cfg, _, err := selectCompaction("off", 4096, nil); err != nil || cfg != nil {
		t.Fatalf("selectCompaction(off with threshold) = (%+v,%v); want still disabled", cfg, err)
	}
}

// TestSelectCompactionRequiresPositiveThreshold pins that enabling compaction
// never invents a default threshold: the value must be configured explicitly.
func TestSelectCompactionRequiresPositiveThreshold(t *testing.T) {
	setCompleteRouterEnv(t)
	for _, mode := range []string{compaction.NameNoop, compaction.NameLLMSummaryV0} {
		for _, threshold := range []int64{0, -1} {
			cfg, line, err := selectCompaction(mode, threshold, nil)
			if err == nil || cfg != nil || line != "" {
				t.Fatalf("selectCompaction(%q,%d) = (%+v,%q,%v); want a startup error", mode, threshold, cfg, line, err)
			}
			if !strings.Contains(err.Error(), "--compaction-threshold-bytes") {
				t.Fatalf("threshold error = %q; want it to name --compaction-threshold-bytes", err)
			}
		}
	}
}

// TestSelectCompactionNoopIsSelectableWithoutRouter pins the replaceable
// assembly: the no-op component is chosen explicitly, needs no Router
// configuration, and declares that it derives no segment and makes no call.
func TestSelectCompactionNoopIsSelectableWithoutRouter(t *testing.T) {
	clearRouterEnv(t)
	cfg, line, err := selectCompaction(compaction.NameNoop, 4096, nil)
	if err != nil || cfg == nil {
		t.Fatalf("selectCompaction(noop) = (%+v,%v); want an enabled no-op config", cfg, err)
	}
	if _, ok := cfg.Compactor.(compaction.Noop); !ok {
		t.Fatalf("compactor = %T; want compaction.Noop", cfg.Compactor)
	}
	if cfg.ThresholdBytes != 4096 || cfg.GovernanceVersion == "" {
		t.Fatalf("compaction config = %+v; want the configured threshold and a governance version", cfg)
	}
	if !strings.Contains(line, "compactor=noop version=v0 env=dev-host derives_segment=false managed_model_call=false threshold_bytes=4096") {
		t.Fatalf("noop compaction log line = %q; want the descriptor name/version/capabilities and threshold recorded", line)
	}
}

// TestSelectCompactionLLMSummaryRequiresRouterConfiguration pins the
// fail-closed opt-in: selecting llm-summary-v0 without the Router environment
// is a startup error that names the missing variables and echoes no value.
func TestSelectCompactionLLMSummaryRequiresRouterConfiguration(t *testing.T) {
	clearRouterEnv(t)
	cfg, line, err := selectCompaction(compaction.NameLLMSummaryV0, 4096, nil)
	if err == nil || cfg != nil || line != "" {
		t.Fatalf("selectCompaction(llm-summary-v0 without Router) = (%+v,%q,%v); want a startup error", cfg, line, err)
	}
	for _, name := range []string{managedcall.EnvBaseURL, managedcall.EnvCredential, managedcall.EnvModel} {
		if !strings.Contains(err.Error(), name) {
			t.Fatalf("compaction error = %q; want it to name %s", err, name)
		}
	}
}

// TestSelectCompactionLLMSummaryUsesRouterWithoutLeakingValues pins that a
// complete Router configuration builds the default llm-summary-v0 component
// and that neither the URL nor the credential reaches the log line.
func TestSelectCompactionLLMSummaryUsesRouterWithoutLeakingValues(t *testing.T) {
	setCompleteRouterEnv(t)
	cfg, line, err := selectCompaction(compaction.NameLLMSummaryV0, 4096, nil)
	if err != nil || cfg == nil {
		t.Fatalf("selectCompaction(llm-summary-v0) = (%+v,%v); want an enabled config", cfg, err)
	}
	if _, ok := cfg.Compactor.(*compaction.LLMSummaryV0); !ok {
		t.Fatalf("compactor = %T; want *compaction.LLMSummaryV0", cfg.Compactor)
	}
	if cfg.ThresholdBytes != 4096 || cfg.GovernanceVersion == "" {
		t.Fatalf("compaction config = %+v; want the configured threshold and a governance version", cfg)
	}
	if strings.Contains(line, "do-not-log-this-credential") || strings.Contains(line, "http://127.0.0.1:1") {
		t.Fatalf("compaction log line leaked a configured value: %q", line)
	}
	if !strings.Contains(line, "compactor=llm-summary-v0 version=v0 env=dev-host derives_segment=true managed_model_call=true threshold_bytes=4096") {
		t.Fatalf("llm compaction log line = %q; want the descriptor name/version/capabilities and threshold recorded", line)
	}
}

// TestSelectCompactionRejectsUnknownMode pins the closed assembly vocabulary.
func TestSelectCompactionRejectsUnknownMode(t *testing.T) {
	clearRouterEnv(t)
	cfg, line, err := selectCompaction("external-plugin", 4096, nil)
	if err == nil || cfg != nil || line != "" {
		t.Fatalf("selectCompaction(unknown) = (%+v,%q,%v); want a startup error", cfg, line, err)
	}
	if _, _, err := selectCompaction("external-plugin", 0, nil); err == nil || !strings.Contains(err.Error(), "unknown compaction mode") {
		t.Fatalf("selectCompaction(unknown, 0) error = %v; want the unknown mode reported before threshold validation", err)
	}
}

// fakeDescribedCompactor supplies its own descriptor so the test proves the
// assembly log is generated from Descriptor() rather than hardcoded built-in
// constants.
type fakeDescribedCompactor struct {
	descriptor compaction.Descriptor
}

func (fakeDescribedCompactor) Compact(context.Context, runflow.ContextSnapshot) (*runflow.DerivedSegment, error) {
	return nil, nil
}

func (f fakeDescribedCompactor) Descriptor() compaction.Descriptor { return f.descriptor }

type fakeUndescribedCompactor struct{}

func (fakeUndescribedCompactor) Compact(context.Context, runflow.ContextSnapshot) (*runflow.DerivedSegment, error) {
	return nil, nil
}

// TestCompactionAssemblyLineUsesDescriptor proves STD-3's real wiring: the
// startup record is derived from the component's Descriptor (custom values
// appear verbatim), and an undescribed component is refused instead of logged
// with invented metadata.
func TestCompactionAssemblyLineUsesDescriptor(t *testing.T) {
	custom := fakeDescribedCompactor{descriptor: compaction.Descriptor{
		Name: "custom-summarizer", Version: "v9", DerivesSegment: true, ManagedModelCall: false,
	}}
	line, err := compactionAssemblyLine(&runflow.CompactionConfig{Compactor: custom, ThresholdBytes: 77})
	if err != nil {
		t.Fatalf("compactionAssemblyLine: %v", err)
	}
	for _, want := range []string{"compactor=custom-summarizer", "version=v9", "env=dev-host", "derives_segment=true", "managed_model_call=false", "threshold_bytes=77"} {
		if !strings.Contains(line, want) {
			t.Fatalf("assembly line = %q; missing descriptor-derived %q", line, want)
		}
	}
	if strings.Contains(line, compaction.NameLLMSummaryV0) || strings.Contains(line, compaction.NameNoop) {
		t.Fatalf("assembly line = %q; contains hardcoded built-in names", line)
	}
	if _, err := compactionAssemblyLine(&runflow.CompactionConfig{Compactor: fakeUndescribedCompactor{}, ThresholdBytes: 77}); err == nil {
		t.Fatal("compactionAssemblyLine accepted a compactor without a descriptor")
	}
}
