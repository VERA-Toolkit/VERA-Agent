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
// error. There is no git, commit, push, deploy, shell or network-write tool in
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

// createFileParams is the compiled narrow parameter shape of create_file.
type createFileParams struct {
	Path            string  `json:"path"`
	Content         *string `json:"content"`
	ExpectedVersion string  `json:"expected_version"`
}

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

// deleteFileParams is the compiled narrow parameter shape of delete_file.
type deleteFileParams struct {
	Path            string `json:"path"`
	ExpectedVersion string `json:"expected_version"`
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
		return failureResult(ToolCreateFile, writeToolVersion, newToolError(CodeStaleVersion, "path already exists; the object version is no longer absent"))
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
	if params.ExpectedVersion == versionTokenAbsent {
		return failureResult(ToolPatchFile, writeToolVersion, newToolError(CodeStaleVersion, "patch_file requires the current content token"))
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
		return failureResult(ToolPatchFile, writeToolVersion, newToolError(CodeStaleVersion, "object version does not match; the file was not modified"))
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
	if params.ExpectedVersion == versionTokenAbsent {
		return failureResult(ToolDeleteFile, writeToolVersion, newToolError(CodeStaleVersion, "delete_file requires the current content token"))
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
		return failureResult(ToolDeleteFile, writeToolVersion, newToolError(CodeStaleVersion, "object version does not match; the file was not deleted"))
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
