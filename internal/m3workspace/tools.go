// SPDX-License-Identifier: Apache-2.0

package m3workspace

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
)

// The M3 write tool table. It is compiled into this package and is deliberately
// separate from the M2 read-only table: the M2 table stays read-only, and no M3
// write tool exists in it. The table has exactly three entries, each with its
// own narrow parameter shape:
//
//   - create_file creates one new file (expected version must be "absent");
//   - patch_file replaces exactly one occurrence of an anchor text in an
//     existing file (expected version must be the current content token);
//   - delete_file removes one existing file (same version precondition).
//
// Every operation checks the write-set manifest and the task's live worktree
// before it touches the disk. A refusal — write-set violation, secret path,
// default-excluded generated path, stale object version, patch mismatch or a
// malformed argument — performs zero writes and is returned as a canonical tool
// error. A version refusal names the current content token, so a model can retry
// the same operation with a valid token instead of guessing a hash it cannot
// compute. There is no git, commit, push, deploy, shell or network-write tool in
// this table, and there is no registration API that could add one.

// Tool names of the compiled M3 write table.
const (
	// ToolCreateFile creates one new file inside the write set.
	ToolCreateFile = "create_file"
	// ToolPatchFile replaces exactly one anchor occurrence inside one file.
	ToolPatchFile = "patch_file"
	// ToolDeleteFile removes one existing file inside the write set.
	ToolDeleteFile = "delete_file"

	// writeToolVersion is the compiled table version carried on every known
	// tool result.
	writeToolVersion = 1
)

// Result is the canonical M3 write-tool result envelope: either a validated
// output value or one structured bounded error. Exactly one of Output and Error
// is present. It mirrors the M2 canonical result shape without extending the M2
// read-only table.
type Result struct {
	Tool        string          `json:"tool"`
	ToolVersion int             `json:"tool_version,omitempty"`
	OK          bool            `json:"ok"`
	Output      json.RawMessage `json:"output,omitempty"`
	Error       *ToolError      `json:"error,omitempty"`
}

// WriteTable is the compiled M3 write table bound to exactly one live task. It
// has no registration, loading or write-anywhere method.
type WriteTable struct {
	task *Task
}

// Names returns the compiled tool names in canonical order.
func (w *WriteTable) Names() []string {
	names := writeToolNames()
	out := make([]string, len(names))
	copy(out, names)
	return out
}

// writeToolNames is the one source of the compiled table order.
func writeToolNames() []string {
	return []string{ToolCreateFile, ToolDeleteFile, ToolPatchFile}
}

// Execute validates and runs exactly one M3 write tool call. A denied product
// capability, an unknown tool, malformed parameters and every policy refusal
// produce a structured error and never an output.
func (w *WriteTable) Execute(name string, params json.RawMessage) Result {
	if w == nil || w.task == nil {
		return Result{Tool: boundedMessage(name), OK: false, Error: newToolError(CodeUnknownTool, "no task workspace is bound to this tool table")}
	}
	if IsDeniedTool(name) {
		return failureResult(name, 0, newToolError(CodeDeniedTool, "tool %q is denied by the M3 product capability policy", boundedMessage(name)))
	}
	switch name {
	case ToolCreateFile:
		return w.executeCreate(params)
	case ToolPatchFile:
		return w.executePatch(params)
	case ToolDeleteFile:
		return w.executeDelete(params)
	default:
		return Result{Tool: boundedMessage(name), OK: false, Error: newToolError(CodeUnknownTool, "tool %q is not registered", boundedMessage(name))}
	}
}

// ValidateTool reports whether name is one of the compiled M3 write tools and
// params decode into its closed parameter object. It is the validate-only
// entrance of the write table for a lifecycle precheck: it runs no filesystem
// work, records no violation and never executes a write, so a proposal can be
// checked before its action admission point. Validation is deliberately limited
// to the decode shape the executor itself applies first; the write-set, secret,
// version and anchor policy stay in Execute and are reported there as a
// structured, zero-write refusal.
func ValidateTool(name string, params json.RawMessage) bool {
	switch name {
	case ToolCreateFile:
		var decoded createFileParams
		return decodeParams(params, &decoded) == nil
	case ToolPatchFile:
		var decoded patchFileParams
		return decodeParams(params, &decoded) == nil
	case ToolDeleteFile:
		var decoded deleteFileParams
		return decodeParams(params, &decoded) == nil
	default:
		return false
	}
}

// createFileParams is the compiled narrow parameter shape of create_file.
type createFileParams struct {
	Path            string  `json:"path"`
	Content         *string `json:"content"`
	ExpectedVersion string  `json:"expected_version"`
}

// createFileSchema is the model-visible parameter declaration of create_file. It
// is written next to createFileParams because the two are one specification: the
// struct is the closed object the executor decodes, and the schema is the same
// closed object promised to the model. A package test derives the property and
// required sets from the struct tags and fails when the two drift.
const createFileSchema = `{
  "type": "object",
  "properties": {
    "path": {"type": "string", "minLength": 1, "maxLength": 4096},
    "content": {"type": "string", "maxLength": 1048576},
    "expected_version": {"type": "string", "pattern": "^(absent|sha256:[0-9a-fA-F]{64})$"}
  },
  "required": ["path", "content", "expected_version"],
  "additionalProperties": false
}`

// patchFileParams is the compiled narrow parameter shape of patch_file. The
// anchor fields are named old/new exactly as the M3 delta compile table specifies;
// decodeParams refuses any other spelling (including the pre-fix old_text/new_text)
// as an unknown field, so a retry cannot silently guess a different parameter.
type patchFileParams struct {
	Path            string  `json:"path"`
	ExpectedVersion string  `json:"expected_version"`
	Old             *string `json:"old"`
	New             *string `json:"new"`
}

// patchFileSchema is the model-visible parameter declaration of patch_file; it is
// the same closed object patchFileParams decodes, with the anchor spelling fixed
// to old/new. Bounds mirror the compiled limits: a path, an anchor and a
// replacement are each bounded by their byte limits, and old must not be empty.
const patchFileSchema = `{
  "type": "object",
  "properties": {
    "path": {"type": "string", "minLength": 1, "maxLength": 4096},
    "expected_version": {"type": "string", "pattern": "^(absent|sha256:[0-9a-fA-F]{64})$"},
    "old": {"type": "string", "minLength": 1, "maxLength": 1048576},
    "new": {"type": "string", "maxLength": 1048576}
  },
  "required": ["path", "expected_version", "old", "new"],
  "additionalProperties": false
}`

// deleteFileParams is the compiled narrow parameter shape of delete_file.
type deleteFileParams struct {
	Path            string `json:"path"`
	ExpectedVersion string `json:"expected_version"`
}

// deleteFileSchema is the model-visible parameter declaration of delete_file; it
// is the same closed object deleteFileParams decodes.
const deleteFileSchema = `{
  "type": "object",
  "properties": {
    "path": {"type": "string", "minLength": 1, "maxLength": 4096},
    "expected_version": {"type": "string", "pattern": "^(absent|sha256:[0-9a-fA-F]{64})$"}
  },
  "required": ["path", "expected_version"],
  "additionalProperties": false
}`

// WriteToolSpec is the compiled, model-visible declaration of one M3 write tool.
// It is a read-only projection of the compiled table: the executor still owns
// validation and execution, and a declaration can only describe a tool the
// compiled table already exposes. There is no registration path.
type WriteToolSpec struct {
	// Name is the compiled tool name.
	Name string
	// Version is the compiled write-table version carried on every result.
	Version int
	// Description is the model-visible description of the tool.
	Description string
	// Parameters is the JSON Schema of the tool's closed parameter object. It is
	// declared next to the matching param struct; a package test derives the
	// expected property, required and type sets from the struct tags so the two
	// cannot drift into two sources of truth.
	Parameters json.RawMessage
	// Errors is the declared set of canonical error codes the tool can return.
	// It excludes the table-level unknown_tool/denied_tool refusals, which answer
	// a name that is not one of these three tools.
	Errors []ErrorCode
}

// WriteToolSpecs returns the compiled declarations of the M3 write tools in the
// canonical table order. The returned slice, its raw parameter schemas and its
// error-code slices are copies, so a caller cannot mutate the compiled
// specification. The function is pure and performs no reflection or I/O.
func WriteToolSpecs() []WriteToolSpec {
	specs := make([]WriteToolSpec, len(writeToolSpecs))
	for index, spec := range writeToolSpecs {
		specs[index] = WriteToolSpec{
			Name:        spec.Name,
			Version:     spec.Version,
			Description: spec.Description,
			Parameters:  append(json.RawMessage(nil), spec.Parameters...),
			Errors:      append([]ErrorCode(nil), spec.Errors...),
		}
	}
	return specs
}

// writeToolSpecs is the one compiled declaration table. Its order is the
// writeToolNames order (create_file, delete_file, patch_file); a package test
// pins the two lists together.
var writeToolSpecs = []WriteToolSpec{
	{
		Name:    ToolCreateFile,
		Version: writeToolVersion,
		Description: "Create one new file inside the task write set. The parent directory must already exist, " +
			"expected_version must be \"absent\", and content is bounded. A path that already exists is refused as stale " +
			"and the refusal names its current content token.",
		Parameters: json.RawMessage(createFileSchema),
		Errors: []ErrorCode{
			CodeInvalidArguments, CodePathOutsideRoot, CodeSymlinkEscape, CodeSecretPath,
			CodeExcludedPath, CodeWriteSetViolation, CodeStaleVersion, CodeWriteFailed,
			CodeOutputNotCanonical,
		},
	},
	{
		Name:    ToolDeleteFile,
		Version: writeToolVersion,
		Description: "Delete one existing regular file inside the task write set. expected_version must be the file's " +
			"current sha256 content token; a stale token deletes nothing and the refusal names the current token.",
		Parameters: json.RawMessage(deleteFileSchema),
		Errors: []ErrorCode{
			CodeInvalidArguments, CodePathOutsideRoot, CodeSymlinkEscape, CodeSecretPath,
			CodeExcludedPath, CodeWriteSetViolation, CodeStaleVersion, CodeNotFound,
			CodeNotAFile, CodeWriteFailed, CodeOutputNotCanonical,
		},
	},
	{
		Name:    ToolPatchFile,
		Version: writeToolVersion,
		Description: "Replace exactly one occurrence of old with new in an existing file inside the task write set. " +
			"Both old and new are required, old must be non-empty and must occur exactly once, and expected_version must " +
			"be the file's current sha256 content token; a mismatch refuses the patch and names the current token.",
		Parameters: json.RawMessage(patchFileSchema),
		Errors: []ErrorCode{
			CodeInvalidArguments, CodePathOutsideRoot, CodeSymlinkEscape, CodeSecretPath,
			CodeExcludedPath, CodeWriteSetViolation, CodeStaleVersion, CodeNotFound,
			CodeNotAFile, CodePatchMismatch, CodeWriteFailed, CodeOutputNotCanonical,
		},
	},
}

// fileOutput is the canonical output of a successful create, patch or delete.
type fileOutput struct {
	Path            string `json:"path"`
	Version         string `json:"version"`
	PreviousVersion string `json:"previous_version,omitempty"`
	Bytes           int    `json:"bytes"`
}

func (w *WriteTable) executeCreate(raw json.RawMessage) Result {
	var params createFileParams
	if terr := decodeParams(raw, &params); terr != nil {
		return failureResult(ToolCreateFile, writeToolVersion, terr)
	}
	if terr := w.precheck(ToolCreateFile, params.Path, params.ExpectedVersion); terr != nil {
		return failureResult(ToolCreateFile, writeToolVersion, terr)
	}
	if params.Content == nil {
		return failureResult(ToolCreateFile, writeToolVersion, newToolError(CodeInvalidArguments, "content is required"))
	}
	if len(*params.Content) > maxWriteBytes {
		return failureResult(ToolCreateFile, writeToolVersion, newToolError(CodeInvalidArguments, "content exceeds the compiled bound"))
	}
	if params.ExpectedVersion != versionTokenAbsent {
		return failureResult(ToolCreateFile, writeToolVersion, newToolError(CodeStaleVersion, "create_file requires expected_version \"absent\""))
	}
	if err := w.task.ensureOpen(); err != nil {
		return failureResult(ToolCreateFile, writeToolVersion, newToolError(CodeWriteFailed, "task workspace is closed"))
	}
	resolved, rel, terr := w.task.resolveWritePath(ToolCreateFile, params.Path)
	if terr != nil {
		return failureResult(ToolCreateFile, writeToolVersion, terr)
	}
	if _, err := os.Lstat(resolved); err == nil {
		// Name the existing content token so the caller can switch to patch_file
		// with a valid precondition instead of guessing a hash.
		existing, readErr := os.ReadFile(resolved)
		if readErr != nil {
			return failureResult(ToolCreateFile, writeToolVersion, newToolError(CodeStaleVersion, "path already exists; the object version is no longer absent"))
		}
		return failureResult(ToolCreateFile, writeToolVersion, newToolError(CodeStaleVersion,
			"path already exists; current version is %s; the path was not created", contentVersion(existing)))
	} else if !errors.Is(err, fs.ErrNotExist) {
		return failureResult(ToolCreateFile, writeToolVersion, newToolError(CodeWriteFailed, "path could not be inspected"))
	}
	file, err := os.OpenFile(resolved, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		if errors.Is(err, fs.ErrExist) {
			return failureResult(ToolCreateFile, writeToolVersion, newToolError(CodeStaleVersion, "path was created concurrently; the object version is no longer absent"))
		}
		return failureResult(ToolCreateFile, writeToolVersion, newToolError(CodeWriteFailed, "path could not be created"))
	}
	if _, err := file.WriteString(*params.Content); err != nil {
		file.Close()
		os.Remove(resolved)
		return failureResult(ToolCreateFile, writeToolVersion, newToolError(CodeWriteFailed, "content could not be written"))
	}
	if err := file.Close(); err != nil {
		return failureResult(ToolCreateFile, writeToolVersion, newToolError(CodeWriteFailed, "file could not be closed"))
	}
	return successResult(ToolCreateFile, fileOutput{Path: rel, Version: contentVersion([]byte(*params.Content)), Bytes: len(*params.Content)})
}

func (w *WriteTable) executePatch(raw json.RawMessage) Result {
	var params patchFileParams
	if terr := decodeParams(raw, &params); terr != nil {
		return failureResult(ToolPatchFile, writeToolVersion, terr)
	}
	if terr := w.precheck(ToolPatchFile, params.Path, params.ExpectedVersion); terr != nil {
		return failureResult(ToolPatchFile, writeToolVersion, terr)
	}
	if params.Old == nil || *params.Old == "" {
		return failureResult(ToolPatchFile, writeToolVersion, newToolError(CodeInvalidArguments, "old is required and must not be empty"))
	}
	if params.New == nil {
		return failureResult(ToolPatchFile, writeToolVersion, newToolError(CodeInvalidArguments, "new is required"))
	}
	if len(*params.Old) > maxWriteBytes || len(*params.New) > maxWriteBytes {
		return failureResult(ToolPatchFile, writeToolVersion, newToolError(CodeInvalidArguments, "patch text exceeds the compiled bound"))
	}
	if err := w.task.ensureOpen(); err != nil {
		return failureResult(ToolPatchFile, writeToolVersion, newToolError(CodeWriteFailed, "task workspace is closed"))
	}
	resolved, rel, terr := w.task.resolveWritePath(ToolPatchFile, params.Path)
	if terr != nil {
		return failureResult(ToolPatchFile, writeToolVersion, terr)
	}
	info, err := os.Lstat(resolved)
	if errors.Is(err, fs.ErrNotExist) {
		return failureResult(ToolPatchFile, writeToolVersion, newToolError(CodeNotFound, "path does not exist"))
	}
	if err != nil {
		return failureResult(ToolPatchFile, writeToolVersion, newToolError(CodeWriteFailed, "path could not be inspected"))
	}
	if !info.Mode().IsRegular() {
		return failureResult(ToolPatchFile, writeToolVersion, newToolError(CodeNotAFile, "path is not a regular file"))
	}
	content, err := os.ReadFile(resolved)
	if err != nil {
		return failureResult(ToolPatchFile, writeToolVersion, newToolError(CodeWriteFailed, "path could not be read"))
	}
	current := contentVersion(content)
	if params.ExpectedVersion != current {
		return failureResult(ToolPatchFile, writeToolVersion, staleVersionError(current, "the file was not modified"))
	}
	if occurrences := strings.Count(string(content), *params.Old); occurrences != 1 {
		return failureResult(ToolPatchFile, writeToolVersion, newToolError(CodePatchMismatch, "old must occur exactly once; the file was not modified"))
	}
	updated := strings.Replace(string(content), *params.Old, *params.New, 1)
	if len(updated) > maxWriteBytes {
		return failureResult(ToolPatchFile, writeToolVersion, newToolError(CodeInvalidArguments, "patched content exceeds the compiled bound; the file was not modified"))
	}
	if err := os.WriteFile(resolved, []byte(updated), info.Mode().Perm()); err != nil {
		return failureResult(ToolPatchFile, writeToolVersion, newToolError(CodeWriteFailed, "patched content could not be written"))
	}
	return successResult(ToolPatchFile, fileOutput{Path: rel, PreviousVersion: current, Version: contentVersion([]byte(updated)), Bytes: len(updated)})
}

func (w *WriteTable) executeDelete(raw json.RawMessage) Result {
	var params deleteFileParams
	if terr := decodeParams(raw, &params); terr != nil {
		return failureResult(ToolDeleteFile, writeToolVersion, terr)
	}
	if terr := w.precheck(ToolDeleteFile, params.Path, params.ExpectedVersion); terr != nil {
		return failureResult(ToolDeleteFile, writeToolVersion, terr)
	}
	if err := w.task.ensureOpen(); err != nil {
		return failureResult(ToolDeleteFile, writeToolVersion, newToolError(CodeWriteFailed, "task workspace is closed"))
	}
	resolved, rel, terr := w.task.resolveWritePath(ToolDeleteFile, params.Path)
	if terr != nil {
		return failureResult(ToolDeleteFile, writeToolVersion, terr)
	}
	info, err := os.Lstat(resolved)
	if errors.Is(err, fs.ErrNotExist) {
		return failureResult(ToolDeleteFile, writeToolVersion, newToolError(CodeNotFound, "path does not exist"))
	}
	if err != nil {
		return failureResult(ToolDeleteFile, writeToolVersion, newToolError(CodeWriteFailed, "path could not be inspected"))
	}
	if !info.Mode().IsRegular() {
		return failureResult(ToolDeleteFile, writeToolVersion, newToolError(CodeNotAFile, "path is not a regular file"))
	}
	content, err := os.ReadFile(resolved)
	if err != nil {
		return failureResult(ToolDeleteFile, writeToolVersion, newToolError(CodeWriteFailed, "path could not be read"))
	}
	current := contentVersion(content)
	if params.ExpectedVersion != current {
		return failureResult(ToolDeleteFile, writeToolVersion, staleVersionError(current, "the file was not deleted"))
	}
	if err := os.Remove(resolved); err != nil {
		return failureResult(ToolDeleteFile, writeToolVersion, newToolError(CodeWriteFailed, "path could not be deleted"))
	}
	return successResult(ToolDeleteFile, fileOutput{Path: rel, Version: versionTokenAbsent})
}

// precheck validates the common path and object-version precondition shape before
// any filesystem work.
func (w *WriteTable) precheck(operation, rawPath, rawVersion string) *ToolError {
	if _, err := normalizeRelativePath(rawPath); err != nil {
		return err
	}
	if _, err := normalizeVersionToken(rawVersion); err != nil {
		return err
	}
	return nil
}

// staleVersionError builds the version-precondition refusal. It names the current
// content token because the model-visible read tools do not expose it: a refusal
// that hides the token would leave a real model unable to retry, which made the
// write loop create-only in practice (#366).
func staleVersionError(current, effect string) *ToolError {
	return newToolError(CodeStaleVersion, "object version does not match; current version is %s; %s", current, effect)
}

// decodeParams decodes exactly one JSON object with unknown fields refused.
func decodeParams(raw json.RawMessage, target any) *ToolError {
	if len(bytes.TrimSpace(raw)) == 0 {
		return newToolError(CodeInvalidArguments, "parameters must be one JSON object")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return newToolError(CodeInvalidArguments, "parameters do not match the compiled tool schema")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		return newToolError(CodeInvalidArguments, "parameters must be exactly one JSON object")
	}
	return nil
}

// successResult encodes one canonical success result.
func successResult(tool string, output any) Result {
	raw, err := json.Marshal(output)
	if err != nil {
		return failureResult(tool, writeToolVersion, newToolError(CodeOutputNotCanonical, "tool output could not be encoded"))
	}
	return Result{Tool: tool, ToolVersion: writeToolVersion, OK: true, Output: raw}
}

// failureResult builds one canonical error result.
func failureResult(tool string, version int, terr *ToolError) Result {
	return Result{Tool: boundedMessage(tool), ToolVersion: version, OK: false, Error: terr}
}
