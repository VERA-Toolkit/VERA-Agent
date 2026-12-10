// SPDX-License-Identifier: Apache-2.0

package pgstore

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
)

// This file is the mechanical half of retro R43 (phase 3): when SchemaVersion
// moves, the documents a reader is told to consult must move with it. It covers
// only the version number sync. Whether a CHANGELOG entry describes the schema
// change completely is a judgement left to the two-axis review.

// schemaVersionMention matches "schema v8", "schema 到 v8" and "schema到v8".
var schemaVersionMention = regexp.MustCompile(`schema\s*(?:到\s*)?v(\d+)`)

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
		if string(match[1]) == strconv.Itoa(SchemaVersion) {
			return
		}
	}
	t.Fatalf("%s does not mention the current PostgreSQL schema version v%d; %s",
		filepath.Base(path), SchemaVersion, remediation)
}
