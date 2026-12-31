// SPDX-License-Identifier: Apache-2.0

package skillasset_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/skillasset"
)

func quarantineRecord() skillasset.QuarantineRecord {
	return skillasset.QuarantineRecord{
		Digest:      skillasset.DigestOf([]byte("synthetic external pack")),
		Name:        "external-demo",
		Version:     "v1",
		SourceLevel: "external",
		RuleVersion: "skill-injection-v1",
		Reasons:     []string{"injection_high:authority_override"},
		RecordedAt:  fixedClock(),
	}
}

func TestQuarantineStoreRecordAndLoad(t *testing.T) {
	root := filepath.Join(t.TempDir(), "quarantine")
	store, err := skillasset.NewQuarantineStore(root)
	if err != nil {
		t.Fatalf("NewQuarantineStore: %v", err)
	}
	record := quarantineRecord()
	path, err := store.Record(record)
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if !strings.HasPrefix(path, root) {
		t.Fatalf("record path %q outside quarantine root", path)
	}
	loaded, found, err := store.Load(record.Digest)
	if err != nil || !found {
		t.Fatalf("Load = found %v err %v", found, err)
	}
	if loaded.RuleVersion != record.RuleVersion || loaded.SourceLevel != record.SourceLevel ||
		len(loaded.Reasons) != 1 || loaded.Reasons[0] != record.Reasons[0] {
		t.Fatalf("loaded record = %+v", loaded)
	}
	// Identical re-record is idempotent.
	if _, err := store.Record(record); err != nil {
		t.Fatalf("idempotent Record: %v", err)
	}
	// Different metadata for the same digest is a conflict.
	conflict := record
	conflict.Reasons = []string{"injection_high:credential_request"}
	if _, err := store.Record(conflict); !errors.Is(err, skillasset.ErrQuarantineConflict) {
		t.Fatalf("conflicting Record error = %v, want %v", err, skillasset.ErrQuarantineConflict)
	}
}

func TestQuarantineRecordIsMetadataOnly(t *testing.T) {
	root := filepath.Join(t.TempDir(), "quarantine")
	store, err := skillasset.NewQuarantineStore(root)
	if err != nil {
		t.Fatalf("NewQuarantineStore: %v", err)
	}
	record := quarantineRecord()
	path, err := store.Record(record)
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read record: %v", err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("record is not JSON: %v", err)
	}
	allowed := map[string]bool{
		"digest": true, "name": true, "version": true, "source_level": true,
		"rule_version": true, "reasons": true, "recorded_at": true,
	}
	for key := range raw {
		if !allowed[key] {
			t.Fatalf("quarantine record has unexpected field %q", key)
		}
	}
}

func TestQuarantineStoreRejectsInvalidInput(t *testing.T) {
	root := filepath.Join(t.TempDir(), "quarantine")
	store, err := skillasset.NewQuarantineStore(root)
	if err != nil {
		t.Fatalf("NewQuarantineStore: %v", err)
	}
	cases := []struct {
		name   string
		mutate func(*skillasset.QuarantineRecord)
	}{
		{"bad digest", func(r *skillasset.QuarantineRecord) { r.Digest = "sha256:xyz" }},
		{"missing rule version", func(r *skillasset.QuarantineRecord) { r.RuleVersion = " " }},
		{"missing source level", func(r *skillasset.QuarantineRecord) { r.SourceLevel = "" }},
		{"no reasons", func(r *skillasset.QuarantineRecord) { r.Reasons = nil }},
		{"blank reason", func(r *skillasset.QuarantineRecord) { r.Reasons = []string{" "} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			record := quarantineRecord()
			tc.mutate(&record)
			if _, err := store.Record(record); !errors.Is(err, skillasset.ErrQuarantineInvalid) {
				t.Fatalf("Record error = %v, want %v", err, skillasset.ErrQuarantineInvalid)
			}
		})
	}
	if _, err := skillasset.NewQuarantineStore("relative"); !errors.Is(err, skillasset.ErrSourceInvalid) {
		t.Fatalf("NewQuarantineStore(relative) error = %v", err)
	}
	if _, found, err := store.Load(skillasset.DigestOf([]byte("absent"))); err != nil || found {
		t.Fatalf("Load absent = found %v err %v, want false nil", found, err)
	}
}
