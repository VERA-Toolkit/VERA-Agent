// SPDX-License-Identifier: Apache-2.0

package docsync

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"

	"github.com/VERA-Toolkit/VERA-Agent/internal/pgstore"
)

// This file is the mechanical guard for the schema-version doc sync: when
// pgstore.SchemaVersion moves, the documents a reader is told to consult must
// move with it. It covers only the version number sync; whether a CHANGELOG
// entry describes the schema change completely is a judgement left to review.
// (It lives outside the schema package so this module-level invariant survives
// a rename or removal of that package.)
//
// The expected number is never hard-coded; it always comes from
// pgstore.SchemaVersion, the single source of truth.

// schemaVersionMention matches the common ways the documents state a version:
// "schema v8", "Schema version v8", "schema 到 v8" and "schema到v8".
var schemaVersionMention = regexp.MustCompile(`(?i)schema\s*(?:version\s*|版本\s*|到\s*)?v(\d+)`)

func TestReadmeDocumentsCurrentSchemaVersion(t *testing.T) {
	assertDocumentMentionsSchemaVersion(t, "../../README.md",
		"update the -migrate paragraph when the schema changes")
}

func TestChangelogDocumentsCurrentSchemaVersion(t *testing.T) {
	assertDocumentMentionsSchemaVersion(t, "../../CHANGELOG.md",
		"add a schema entry when the schema changes")
}

// assertDocumentMentionsSchemaVersion fails when the document at path never
// states the compiled SchemaVersion next to the word "schema".
func assertDocumentMentionsSchemaVersion(t *testing.T, path, remediation string) {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	for _, match := range schemaVersionMention.FindAllSubmatch(body, -1) {
		if string(match[1]) == strconv.Itoa(pgstore.SchemaVersion) {
			return
		}
	}
	t.Fatalf("%s does not mention the current PostgreSQL schema version v%d; %s",
		filepath.Base(path), pgstore.SchemaVersion, remediation)
}
