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
	"create_file": {"sha256:3ab31b1aaeab80e8e74ac9b3c5467d774cd34c0fdb21a5eb8f100a960e0c0a51", "sha256:0aba4fe6d500463c8d83a16ac548368c05c13e0cf5f0bb60337dc4ad58962d02", "Create workspace file"},
	"delete_file": {"sha256:f995a0721cd09d865ac9545a778b478ad173dbdba90d52b02a446f8e912d0e14", "sha256:d179290d3d84278bf8740bcc3259eb792e5a00a70d378dc71c3875a69e3081a3", "Delete workspace file"},
	"list_files":  {"sha256:638c6e8d10f8a5a7d7d4d483b8420ce4f38821483f80c5d5a52da86a9491b73b", "sha256:0ed2c38b5992f9999f115dfb9d258c037fb9db1cc53cdfade79fe9bf83803df0", "List workspace files"},
	"patch_file":  {"sha256:3241060666682bfdc75f739106d23e0a563f0cb4a0f1f477e72d7d36f8f50fb9", "sha256:bef3dfc40242d9b6a758695621980ad37e9ff324c6a6cb26c05ff8eb5aec6fe5", "Patch workspace file"},
	"read_file":   {"sha256:521313666321167b81177c8f1f36bf0f37b0c09afb0f06c5e4845a5bbe9db0c0", "sha256:9cb837f7a32ebb9b41153e67e593cf17a447f4a64a6b703e0218f19fb31af424", "Read workspace file"},
	"search_text": {"sha256:fac1cfb7cc30c9458eb611aae152fd87ce4bd49b6406bbdfe8e62515f6c08564", "sha256:a5c928e265427bec00f62a48702937474a7d08b46b048b5b77facc0f7b44beba", "Search workspace text"},
	"shell":       {"sha256:95fef2866a3b0aa6cc12934d3d14a6c7581f7ec3a5657260d9b14632fd61e240", "sha256:156f95d87587d4666228c9c50dfdcb393c730b5d2a9b78172b86cb3c21cdea52", "Run bounded sandbox command"},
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
