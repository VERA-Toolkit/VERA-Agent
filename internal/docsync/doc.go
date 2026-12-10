// SPDX-License-Identifier: Apache-2.0

// Package docsync holds the mechanical guards that keep this module's
// reader-facing documents in sync with the implementation they describe.
//
// The guards are test-only. The package carries no runtime code; it exists so
// that the document checks live in their own package instead of inside the
// package whose behavior they describe, and so `go build ./...` / `go vet ./...`
// still cover that package.
package docsync
