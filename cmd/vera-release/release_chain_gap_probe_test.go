// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/releaseartifact"
)

// TestReleaseChainGapProbeVerifiedCandidateWithoutBuildRecord is the opt-in
// baseline gap probe. It points at a verified self-source candidate manifest
// and its genuinely built artifact but injects a synthetic review fixture only,
// with no independent build record in the test authority. The release state
// machine must refuse: fixed verification and a produced binary are not by
// themselves release authority. No active pointer or slot may be created.
func TestReleaseChainGapProbeVerifiedCandidateWithoutBuildRecord(t *testing.T) {
	if os.Getenv("RELEASE_CHAIN_GAP_PROBE") != "1" {
		t.Skip("RELEASE_CHAIN_GAP_PROBE not set; baseline gap probe not requested")
	}
	manifestPath := os.Getenv("RELEASE_CHAIN_GAP_MANIFEST")
	artifactPath := os.Getenv("RELEASE_CHAIN_GAP_ARTIFACT")
	if manifestPath == "" || artifactPath == "" {
		t.Fatal("RELEASE_CHAIN_GAP_MANIFEST and RELEASE_CHAIN_GAP_ARTIFACT are required")
	}
	manifestRaw := releaseChainMustRead(t, manifestPath)
	if _, err := os.Stat(artifactPath); err != nil {
		t.Fatalf("probed artifact is missing: %v", err)
	}
	_, key := releaseChainManifestKey(t, manifestRaw)
	review := releaseChainMakeReview(t, manifestRaw, key, key.TaskID)
	authority := &releaseChainAuthority{
		reviews: map[string]releaseChainReview{key.ManifestSHA256: review},
		builds:  map[string]releaseartifact.BuildRecord{},
	}
	root := filepath.Join(t.TempDir(), "gap-release-root")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	store, err := releaseartifact.Open(root, authority, releaseChainScope)
	if err != nil {
		t.Fatalf("releaseartifact.Open(gap probe): %v", err)
	}
	_, stageErr := store.Stage(context.Background(), manifestPath, artifactPath)
	closeErr := store.Close()
	if closeErr != nil {
		t.Fatalf("close gap-probe store: %v", closeErr)
	}
	if stageErr == nil || !errors.Is(stageErr, releaseartifact.ErrBuildRecordInvalid) {
		t.Fatalf("Stage without independent build record = %v; want ErrBuildRecordInvalid refusal", stageErr)
	}
	state, err := releaseartifact.ReadState(root)
	if err != nil {
		t.Fatalf("ReadState after refusal: %v", err)
	}
	if state.Active != nil || state.Previous != nil {
		t.Fatalf("refused Stage changed release pointers: %+v", state)
	}
	slots, err := os.ReadDir(filepath.Join(root, releaseartifact.SlotsDirName))
	if err != nil && !os.IsNotExist(err) {
		t.Fatalf("read slots dir after refusal: %v", err)
	}
	if len(slots) != 0 {
		t.Fatalf("refused Stage created %d slot entries", len(slots))
	}
	t.Logf("GAP_PROBE_REFUSED_WITHOUT_BUILD_RECORD candidate=%s error=%v", key.ManifestSHA256, stageErr)
}
