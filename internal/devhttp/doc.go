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
package devhttp
