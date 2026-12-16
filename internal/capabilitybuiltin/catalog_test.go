// SPDX-License-Identifier: Apache-2.0

package capabilitybuiltin

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/m3workspace"
	"github.com/VERA-Toolkit/VERA-Agent/internal/shelltool"
	"github.com/VERA-Toolkit/VERA-Agent/internal/tools"
	"github.com/VERA-Toolkit/VERA-Core/contracts"
)

// goldenManifests freezes the cardinally important projection of the seven
// compiled builtin tools: tool digest, release digest and display alias. Any
// change to a compiled declaration is expected to fail this test; that is the
// signal to bump ReleaseVersion/ImplementationBinding (new Release identity)
// rather than silently changing the definition under the same release.
var goldenManifests = map[string]struct {
	toolDigest    string
	releaseDigest string
	alias         string
}{
	"create_file": {"sha256:33439ebbd9aaf9e850c6960952310c3d8c13a9458ac40b4d83f80d9c0755eb76", "sha256:30d64e8dd29f7a315fe048ace9c90c27c0d77c3784baffab92a5438fedcd08ff", "Create workspace file"},
	"delete_file": {"sha256:e03f58c6303717526c363edb0c8d745c01ed26c1b7269c12c457d293cd4b30dd", "sha256:8476de7a0232ff2137408662a97600611a6053d6ed982f20b0b5c4bd9a8b5efd", "Delete workspace file"},
	"list_files":  {"sha256:e5752d2d4c4774b53ac0803691d4680d695501d02d0b8f25381da29c753dc0f7", "sha256:2c2ff62cf20a69a73ced14f7b1bb66c947bc5a1d581199486192281ba41b5826", "List workspace files"},
	"patch_file":  {"sha256:9d3725be0b93a3b45b0a3b7d45f2357f493054e3a45c31f8e222b52cbde3d3d8", "sha256:e2780b619803b5ecb052b3396bdd1baa855e1048a55347d2aea2a0e4d558ffe3", "Patch workspace file"},
	"read_file":   {"sha256:8201689a4876a8c2f9dd637cb18618a2fe9595c93c66248154a3543adca1bee0", "sha256:b9e0bcc8a7949ceeabeaf31ad4004e8b1fe82572b599423ef3a43e7c197d039d", "Read workspace file"},
	"search_text": {"sha256:9dcf18e40d043a7b390721df5e432fcdbb36b4e639893e0285c3ce3a52cf6db3", "sha256:3a4cda74d6e9bc283a0323b7b3e803cba70a30187084541f634a2c98b3acf151", "Search workspace text"},
	"shell":       {"sha256:89205aca74724adc00ea3a665f0006864456f42f703c0df577101a54b1d67dde", "sha256:1a5b5db1fae14dc901f1f31a6b7089d4b5d03c774e0f53136b83c9d7bbd395c0", "Run bounded sandbox command"},
}

func TestBuiltinCatalogParityAndGolden(t *testing.T) {
	catalog := Compiled()
	manifests := catalog.Manifests()
	if len(manifests) != 7 {
		t.Fatalf("compiled manifests = %d; want 7 (3 read + 3 write + shell)", len(manifests))
	}

	// The names projected from the three owner packages must be exactly the
	// catalog names, with no hand-copied definition drifting apart.
	var readNames, writeNames []string
	for _, info := range tools.CompiledTools() {
		readNames = append(readNames, info.Name)
	}
	for _, spec := range m3workspace.WriteToolSpecs() {
		writeNames = append(writeNames, spec.Name)
	}
	shell := shelltool.CompiledSpec()
	wantNames := append(append(append([]string(nil), readNames...), writeNames...), shell.Name)
	sort.Strings(wantNames)
	gotNames := make([]string, len(manifests))
	for index, manifest := range manifests {
		gotNames[index] = manifest.Ref.ToolName
	}
	if strings.Join(gotNames, ",") != strings.Join(wantNames, ",") {
		t.Fatalf("catalog names = %v; owner projections = %v", gotNames, wantNames)
	}
	if len(readNames) != 3 || len(writeNames) != 3 || shell.Name != "shell" {
		t.Fatalf("owner projection counts read=%d write=%d shell=%q", len(readNames), len(writeNames), shell.Name)
	}

	for _, manifest := range manifests {
		name := manifest.Ref.ToolName
		golden, ok := goldenManifests[name]
		if !ok {
			t.Fatalf("unexpected catalog tool %q", name)
		}
		if err := manifest.Ref.Validate(); err != nil {
			t.Fatalf("%s ref does not validate: %v", name, err)
		}
		if manifest.Ref.ServerID != "builtin" || manifest.Ref.Version != ReleaseVersion {
			t.Fatalf("%s identity = %+v; want server builtin version %s", name, manifest.Ref, ReleaseVersion)
		}
		if manifest.Ref.Digest != golden.toolDigest {
			t.Fatalf("%s tool digest = %s; golden %s", name, manifest.Ref.Digest, golden.toolDigest)
		}
		if manifest.ReleaseDigest != golden.releaseDigest {
			t.Fatalf("%s release digest = %s; golden %s", name, manifest.ReleaseDigest, golden.releaseDigest)
		}
		if manifest.DisplayAlias != golden.alias || len(manifest.DisplayAlias) > contracts.MaxCapabilityAliasBytes {
			t.Fatalf("%s alias = %q; golden %q", name, manifest.DisplayAlias, golden.alias)
		}
		if manifest.SubKey != "tool:"+name {
			t.Fatalf("%s sub_key = %q; want tool:%s", name, manifest.SubKey, name)
		}
		if manifest.CapabilityType != "tool" || manifest.CapabilityID != name ||
			manifest.SourceKind != "builtin" || manifest.Owner != "vera-agent" {
			t.Fatalf("%s manifest metadata = %+v", name, manifest)
		}
		if manifest.ReleaseID != contracts.ReleaseID("builtin:"+name+":"+ReleaseVersion) {
			t.Fatalf("%s release id = %q", name, manifest.ReleaseID)
		}
		ref, subKey, resolved := catalog.ResolveCapability(name)
		if !resolved || ref != manifest.Ref || subKey != manifest.SubKey {
			t.Fatalf("ResolveCapability(%s) = %+v,%q,%t; manifest %+v,%q", name, ref, subKey, resolved, manifest.Ref, manifest.SubKey)
		}
		// The alias is presentation only: it is not part of the ref/digest.
		if strings.Contains(ref.Digest, manifest.DisplayAlias) || ref.Version == manifest.DisplayAlias {
			t.Fatalf("%s alias leaked into the capability identity", name)
		}
	}
	if _, _, ok := catalog.ResolveCapability("git_commit"); ok {
		t.Fatal("ResolveCapability resolved an unknown tool")
	}
	if _, ok := catalog.Manifest(""); ok {
		t.Fatal("Manifest resolved an empty tool name")
	}

	// Resolver stability: a fresh catalog is byte-identical.
	again := Compiled()
	for index, manifest := range again.Manifests() {
		if manifest != manifests[index] {
			t.Fatalf("catalog not deterministic at %d: %+v vs %+v", index, manifest, manifests[index])
		}
	}
}

func TestBuiltinDigestCoverageAndSensitivity(t *testing.T) {
	base := compiledTool{
		name:        "read_file",
		version:     1,
		description: "Read workspace file",
		parameters:  json.RawMessage(`{"type":"object"}`),
		output:      json.RawMessage(`{"type":"object"}`),
		errors:      []string{"invalid_arguments", "not_found"},
	}
	baseManifest := buildManifest(base)
	if !strings.HasPrefix(baseManifest.Ref.Digest, "sha256:") || !strings.HasPrefix(baseManifest.ReleaseDigest, "sha256:") {
		t.Fatalf("digests are not sha256: %+v", baseManifest)
	}

	// Every documented coverage field changes the tool digest.
	changed := base
	changed.parameters = json.RawMessage(`{"type":"object","required":["path"]}`)
	if buildManifest(changed).Ref.Digest == baseManifest.Ref.Digest {
		t.Fatal("parameter schema change did not change the tool digest")
	}
	changed = base
	changed.output = json.RawMessage(`{"type":"array"}`)
	if buildManifest(changed).Ref.Digest == baseManifest.Ref.Digest {
		t.Fatal("output schema change did not change the tool digest")
	}
	changed = base
	changed.errors = []string{"invalid_arguments", "not_found", "read_failed"}
	if buildManifest(changed).Ref.Digest == baseManifest.Ref.Digest {
		t.Fatal("declared error set change did not change the tool digest")
	}
	changed = base
	changed.description = "Read workspace file (changed)"
	if buildManifest(changed).Ref.Digest == baseManifest.Ref.Digest {
		t.Fatal("description change did not change the tool digest")
	}
	changed = base
	changed.version = 2
	if buildManifest(changed).Ref.Digest == baseManifest.Ref.Digest {
		t.Fatal("legacy compiled version change did not change the tool digest")
	}

	// Error order and JSON whitespace/key order are normalised: the digest is
	// over the declaration content, not its spelling.
	changed = base
	changed.errors = []string{"not_found", "invalid_arguments", "not_found"}
	if buildManifest(changed).Ref.Digest != baseManifest.Ref.Digest {
		t.Fatal("error-set ordering/duplicates changed the tool digest")
	}
	changed = base
	changed.parameters = json.RawMessage(`{ "type": "object" }`)
	if buildManifest(changed).Ref.Digest != baseManifest.Ref.Digest {
		t.Fatal("JSON whitespace changed the tool digest")
	}

	// The alias belongs only to the Release content: changing it yields a new
	// release digest (a new Release) while the tool ref digest stays identical.
	otherRelease := releaseDigestOf(baseManifest.Ref, "Another alias")
	if otherRelease == baseManifest.ReleaseDigest {
		t.Fatal("alias change did not change the release digest")
	}
	if toolDigestOf(base) != baseManifest.Ref.Digest {
		t.Fatal("tool digest depends on the presentation alias")
	}
}

func TestBuiltinCatalogDoesNotImportAuthorityImplementation(t *testing.T) {
	root := moduleRoot(t)
	body, err := os.ReadFile(filepath.Join(root, "internal", "capabilitybuiltin", "catalog.go"))
	if err != nil {
		t.Fatalf("read catalog.go: %v", err)
	}
	text := string(body)
	for _, banned := range []string{
		`"reflect"`, `"unsafe"`, "github.com/VERA-Toolkit/VERA-Capability",
	} {
		if strings.Contains(text, banned) {
			t.Errorf("catalog.go contains forbidden %q; the static adapter must use exported owner projections only", banned)
		}
	}
	for _, required := range []string{
		"tools.CompiledTools()", "m3workspace.WriteToolSpecs()", "shelltool.CompiledSpec()",
	} {
		if !strings.Contains(text, required) {
			t.Errorf("catalog.go does not use the exported owner projection %q", required)
		}
	}
	for _, pf := range productionFiles(t) {
		if !strings.HasPrefix(pf.rel, "internal/capabilitybuiltin/") {
			continue
		}
		for _, imp := range pf.imports {
			if strings.HasPrefix(imp, "github.com/VERA-Toolkit/VERA-Capability") {
				t.Errorf("%s imports the authority implementation %q", pf.rel, imp)
			}
		}
	}
}
