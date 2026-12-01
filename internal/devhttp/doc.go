// SPDX-License-Identifier: Apache-2.0

// Package devhttp is a development-only, unauthenticated, unisolated HTTP host
// for the session directory and session-input admission.
//
// It is not a production surface: it has no authentication, no authorization
// lifecycle, no isolation and no transport security. It must only be enabled
// explicitly, must only listen on loopback, and must not be reused as a public
// API. The fixed subject/scope "dev:local" is a label, not a verified identity.
package devhttp
