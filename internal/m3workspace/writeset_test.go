// SPDX-License-Identifier: Apache-2.0

package m3workspace

import (
	"errors"
	"strings"
	"testing"
)

func TestWriteSetValidate(t *testing.T) {
	valid := []WriteSet{
		{Allow: []string{"docs/plan.md"}},
		{Allow: []string{"internal/", "cmd/*.go"}},
		{Allow: []string{"**"}},
		{Allow: []string{"a/**/b/*.go"}, Exclude: []string{"a/generated/"}},
	}
	for _, writeSet := range valid {
		if err := writeSet.Validate(); err != nil {
			t.Fatalf("Validate(%+v) = %v, want nil", writeSet, err)
		}
	}
	invalid := []WriteSet{
		{},
		{Allow: []string{""}},
		{Allow: []string{"/absolute"}},
		{Allow: []string{"C:/windows"}},
		{Allow: []string{"../escape"}},
		{Allow: []string{"a/[b"}},
		{Allow: []string{"docs/"}, Exclude: []string{"/exclude"}},
	}
	for _, writeSet := range invalid {
		err := writeSet.Validate()
		if !errors.Is(err, ErrWriteSetInvalid) {
			t.Fatalf("Validate(%+v) = %v, want ErrWriteSetInvalid", writeSet, err)
		}
	}
}

func TestWriteSetDenial(t *testing.T) {
	cases := []struct {
		name     string
		writeSet WriteSet
		rel      string
		want     ErrorCode
	}{
		{"exact allowed", WriteSet{Allow: []string{"docs/plan.md"}}, "docs/plan.md", ""},
		{"exact not allowed", WriteSet{Allow: []string{"docs/plan.md"}}, "docs/other.md", CodeWriteSetViolation},
		{"directory prefix allowed", WriteSet{Allow: []string{"internal/"}}, "internal/app/main.go", ""},
		{"directory prefix is a segment boundary", WriteSet{Allow: []string{"internal/"}}, "internals/app.go", CodeWriteSetViolation},
		{"single star does not cross segments", WriteSet{Allow: []string{"cmd/*.go"}}, "cmd/main.go", ""},
		{"single star deeper segment", WriteSet{Allow: []string{"cmd/*.go"}}, "cmd/pkg/main.go", CodeWriteSetViolation},
		{"double star crosses segments", WriteSet{Allow: []string{"internal/**/*.go"}}, "internal/app/deep/main.go", ""},
		{"double star zero segments", WriteSet{Allow: []string{"internal/**/*.go"}}, "internal/main.go", ""},
		{"manifest exclusion wins over allow", WriteSet{Allow: []string{"docs/"}, Exclude: []string{"docs/private/"}}, "docs/private/notes.md", CodeExcludedPath},
		{"default build exclusion", WriteSet{Allow: []string{"**"}}, "build/out.bin", CodeExcludedPath},
		{"default cache exclusion", WriteSet{Allow: []string{"**"}}, ".cache/state.json", CodeExcludedPath},
		{"default scratch exclusion", WriteSet{Allow: []string{"**"}}, ".scratch/notes.md", CodeExcludedPath},
		{"default node_modules exclusion", WriteSet{Allow: []string{"**"}}, "node_modules/pkg/index.js", CodeExcludedPath},
		{"exact allow overrides default exclusion", WriteSet{Allow: []string{"build/report.txt"}}, "build/report.txt", ""},
		{"broad allow does not override default exclusion", WriteSet{Allow: []string{"build/**"}}, "build/report.txt", CodeExcludedPath},
		{"secret never allowed", WriteSet{Allow: []string{"**"}}, ".env", CodeSecretPath},
		{"secret nested never allowed", WriteSet{Allow: []string{"**"}}, "config/id_rsa", CodeSecretPath},
		{"secret key suffix never allowed", WriteSet{Allow: []string{"**"}}, "certs/server.pem", CodeSecretPath},
		{"vcs metadata refused", WriteSet{Allow: []string{"**"}}, ".git/config", CodeExcludedPath},
	}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			code, message := testCase.writeSet.Denial(testCase.rel)
			if code != testCase.want {
				t.Fatalf("Denial(%q) = %q (%s), want %q", testCase.rel, code, message, testCase.want)
			}
			if allowed := testCase.writeSet.Allows(testCase.rel); allowed != (testCase.want == "") {
				t.Fatalf("Allows(%q) = %v, inconsistent with denial %q", testCase.rel, allowed, code)
			}
		})
	}
}

func TestWriteSetDigestBindsTheContract(t *testing.T) {
	base := WriteSet{Allow: []string{"docs/plan.md"}}
	if base.Digest() == "" || !strings.HasPrefix(base.Digest(), "sha256:") {
		t.Fatalf("digest = %q", base.Digest())
	}
	if base.Digest() != (WriteSet{Allow: []string{"docs/plan.md"}}).Digest() {
		t.Fatalf("equal write sets must share a digest")
	}
	changedAllow := WriteSet{Allow: []string{"docs/plan.md", "docs/other.md"}}
	changedExclude := WriteSet{Allow: []string{"docs/plan.md"}, Exclude: []string{"docs/plan.md"}}
	if base.Digest() == changedAllow.Digest() {
		t.Fatalf("different allow sets must not share a digest")
	}
	if base.Digest() == changedExclude.Digest() {
		t.Fatalf("different exclude sets must not share a digest")
	}
	if !strings.Contains(strings.Join(defaultExcludedRules, ","), "build/") {
		t.Fatalf("compiled defaults must include generated trees")
	}
}
