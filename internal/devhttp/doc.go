// SPDX-License-Identifier: Apache-2.0

// Package devhttp is a loopback-only, access-file-scoped development HTTP host
// for the session directory and session-input admission.
//
// It is not a production surface: it still has no isolation, no multi-user
// support and no transport security. It must only be enabled explicitly, must
// only listen on loopback, and must not be reused as a public API. The trusted
// access basis (subject/scope/expires_at) is read from an owner-injected local
// file on every request; the host never takes a scope from the request body or
// query string. The Agent process-instance identity is fixed at startup and
// every request except GET /health must present it.
//
// The host also assembles the M2 read-only tool seam from owner-injected
// workspace-root configuration (see BuildToolSeam) and binds the range permit to
// the trusted access scope. When that configuration is absent the seam stays
// disabled and the run service closes every tool proposal as unavailable, so the
// M1 text path is unchanged; a partial configuration is a startup error rather
// than a half-enabled seam.
package devhttp
