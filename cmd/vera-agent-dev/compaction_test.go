// SPDX-License-Identifier: Apache-2.0

package main

import (
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/components/compaction"
	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall"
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
	if !strings.Contains(line, "compactor=noop") || !strings.Contains(line, "threshold_bytes=4096") || !strings.Contains(line, "zero model calls") {
		t.Fatalf("noop compaction log line = %q; want mode/version/threshold/call declaration", line)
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
	if !strings.Contains(line, "compactor=llm-summary-v0") || !strings.Contains(line, "threshold_bytes=4096") {
		t.Fatalf("llm compaction log line = %q; want the selected component and threshold recorded", line)
	}
}

// TestSelectCompactionRejectsUnknownMode pins the closed assembly vocabulary.
func TestSelectCompactionRejectsUnknownMode(t *testing.T) {
	clearRouterEnv(t)
	cfg, line, err := selectCompaction("external-plugin", 4096, nil)
	if err == nil || cfg != nil || line != "" {
		t.Fatalf("selectCompaction(unknown) = (%+v,%q,%v); want a startup error", cfg, line, err)
	}
}
