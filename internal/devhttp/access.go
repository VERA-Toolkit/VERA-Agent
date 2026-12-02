// SPDX-License-Identifier: Apache-2.0

package devhttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/sessioninput"
)

// AccessGrant is the trusted access basis read from the owner-injected access
// file. Subject and scope are taken from the file only; a request can never
// supply or override them.
type AccessGrant struct {
	Subject string
	Scope   sessioninput.Scope
}

// AccessFileError classifies why the trusted access file did not yield an
// access basis. Every class is a denial, never a technical failure.
var (
	// ErrAccessMissing means the access file is absent, unreadable, malformed
	// or has an empty subject/scope/expires_at.
	ErrAccessMissing = errors.New("devhttp: trusted access file is missing or unusable")
	// ErrAccessExpired means the access file is readable but its expires_at is
	// not in the future.
	ErrAccessExpired = errors.New("devhttp: trusted access file is expired")
)

// AccessFile is the owner-injected local grant file:
//
//	{"subject":"dev:local","scope":"dev:local","expires_at":"2026-12-02T12:00:00Z"}
//
// It is re-read on every request: deleting or expiring the file takes effect on
// the next request without restarting the host.
type AccessFile struct {
	path string
	now  func() time.Time
}

// NewAccessFile returns a handle for path. It performs no I/O; the file is read
// on each Read.
func NewAccessFile(path string) *AccessFile {
	return &AccessFile{path: path, now: time.Now}
}

// LoadAccessFile reads path once and returns an error unless it yields a
// current access basis. Startup uses it to fail closed before serving; the
// handler still re-reads the file on every request.
func LoadAccessFile(path string) (*AccessFile, error) {
	f := NewAccessFile(path)
	if _, err := f.Read(); err != nil {
		return nil, err
	}
	return f, nil
}

// accessDocument is the on-disk access file shape. Unknown fields are rejected
// by Read so a typo cannot silently widen the grant.
type accessDocument struct {
	Subject   string `json:"subject"`
	Scope     string `json:"scope"`
	ExpiresAt string `json:"expires_at"`
}

// Read returns the current access basis. A missing/unreadable/malformed file or
// an empty subject/scope/expires_at is ErrAccessMissing; an expires_at that is
// not in the future is ErrAccessExpired.
func (f *AccessFile) Read() (AccessGrant, error) {
	if f == nil || f.path == "" {
		return AccessGrant{}, ErrAccessMissing
	}
	raw, err := os.ReadFile(f.path)
	if err != nil {
		return AccessGrant{}, ErrAccessMissing
	}
	var doc accessDocument
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return AccessGrant{}, ErrAccessMissing
	}
	if doc.Subject == "" || doc.Scope == "" || doc.ExpiresAt == "" {
		return AccessGrant{}, ErrAccessMissing
	}
	expiresAt, err := time.Parse(time.RFC3339Nano, doc.ExpiresAt)
	if err != nil {
		return AccessGrant{}, ErrAccessMissing
	}
	now := time.Now
	if f.now != nil {
		now = f.now
	}
	if !now().Before(expiresAt) {
		return AccessGrant{}, ErrAccessExpired
	}
	return AccessGrant{Subject: doc.Subject, Scope: sessioninput.Scope(doc.Scope)}, nil
}

// AccessBasisVerifier approves only the access basis the host read from the
// trusted file. It is not a supplier: it refuses an empty basis and any scope
// that the basis does not cover, so a scope that did not come from the file can
// never be authorized.
func AccessBasisVerifier(ctx context.Context, access sessioninput.Access, requested sessioninput.Scope) error {
	if access.GrantedScope == "" || requested == "" || access.GrantedScope != requested {
		return errors.New("devhttp: access basis does not cover the requested scope")
	}
	return nil
}
