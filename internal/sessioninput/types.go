// SPDX-License-Identifier: Apache-2.0

package sessioninput

import (
	"context"
	"fmt"
	"time"
)

// SupportedContractVersion is the only contract format version this package
// understands. OperationKindSessionInput is the dedicated session-input kind;
// OperationKindSessionCreate is the independent empty-session creation kind.
//
// These values are internal placeholders, not frozen wire encodings: the
// main-repo specs leave the precise values unfrozen. They exist so that this
// package can refuse unknown versions and kinds instead of silently accepting
// them.
const (
	SupportedContractVersion   ContractVersion = "agent-session-input-v1"
	OperationKindSessionInput  OperationKind   = "session-input"
	OperationKindSessionCreate OperationKind   = "session-create"
)

// DefaultSessionListLimit and MaxSessionListLimit bound one session directory
// page. They are Go-side limits, not frozen wire values. A zero requested limit
// means DefaultSessionListLimit; a limit above MaxSessionListLimit is refused.
const (
	DefaultSessionListLimit = 50
	MaxSessionListLimit     = 200
)

// DefaultSessionInputListLimit and MaxSessionInputListLimit bound one page of
// a session's admitted input history. They are Go-side limits, not frozen wire
// values, mirroring the session-directory limits: a zero requested limit means
// DefaultSessionInputListLimit, and a limit above MaxSessionInputListLimit is
// refused.
const (
	DefaultSessionInputListLimit = 50
	MaxSessionInputListLimit     = 200
)

// ContractVersion is the contract format version component of a logical
// identity.
type ContractVersion string

// Scope is a trusted scope. It must originate from a trusted source (see
// Access); it is never derived from caller self-reporting.
type Scope string

// OperationKind distinguishes the operation class of a logical identity.
type OperationKind string

// OperationID identifies one operation within its scope.
type OperationID string

// Identity is the logical identity of a session input operation. It is the
// four-part identity: contract format version, trusted scope, operation kind
// and operation ID. It is never reduced to a bare, scope-less operation ID.
type Identity struct {
	Version ContractVersion
	Scope   Scope
	Kind    OperationKind
	ID      OperationID
}

// String renders the four parts in a stable, human-readable order.
func (id Identity) String() string {
	return fmt.Sprintf("%s/%s/%s/%s", id.Version, id.Scope, id.Kind, id.ID)
}

// SessionRef identifies an existing session S1.
type SessionRef string

// SessionEntry is one bounded, read-only session directory entry. It carries
// only facts this package can verify from persistence; it is not a task,
// execution or delivery projection.
type SessionEntry struct {
	Session SessionRef
	// Title is the current session title. It is not necessarily the
	// server-generated "Session <hex>" form: the first-input path derives it
	// from the input text and a user rename can replace it.
	Title string
	// TitleSource is the component that last set Title (server, auto, llm or
	// user).
	TitleSource TitleSource
	// TitleVersion starts at 0 and increments by one on every title change.
	// It is the compare-and-swap key of a later optimistic writer.
	TitleVersion int
	// TitleUpdatedAt is when Title was last set. For a freshly created session
	// it equals CreatedAt.
	TitleUpdatedAt time.Time
	CreatedAt      time.Time
}

// SessionCursor is the unique sort key of a session directory page:
// (CreatedAt DESC, Session DESC). Both fields together are required so that
// entries created in the same microsecond do not drift between pages.
type SessionCursor struct {
	CreatedAt time.Time
	Session   SessionRef
}

// SessionListQuery asks for one bounded page of sessions in the access basis's
// scope. After is nil for the first page. Limit 0 means DefaultSessionListLimit;
// other values must be in [1, MaxSessionListLimit].
type SessionListQuery struct {
	Limit int
	After *SessionCursor
}

// SessionInputListQuery asks for one bounded page of the admitted inputs of one
// session in the access basis's scope. It carries no scope field: the scope is
// always the trusted access basis's scope. A zero limit means
// DefaultSessionInputListLimit; other values must be in
// [1, MaxSessionInputListLimit].
type SessionInputListQuery struct {
	Session SessionRef
	Limit   int
}

// RenameTitleQuery asks to replace one session's title with a user-authored
// value. ExpectedVersion is the optional compare-and-swap precondition: nil
// means "unconditional"; a non-nil value must equal the stored title_version or
// the update is refused as a version conflict and nothing is written.
type RenameTitleQuery struct {
	Title           string
	ExpectedVersion *int
}

// TitleUpdateResult reports the outcome of Store.SetSessionTitle. Found=false
// means no session owned by the requested scope has the reference (an unknown
// session and another scope's session are deliberately indistinguishable).
// VersionMismatch=true means the optional expected version did not match and
// nothing was written.
type TitleUpdateResult struct {
	Found           bool
	VersionMismatch bool
	Entry           SessionEntry
}

// Target is the caller's target intent for a session input: exactly one of a
// new session or an existing session S1. The two branches are mutually
// exclusive and are never selected by guessing from an empty value. The zero
// value is invalid.
type Target struct {
	// New is true for the new-session branch.
	New bool
	// Session is non-empty for the existing-session branch.
	Session SessionRef
}

// NewSessionTarget constructs the new-session target branch.
func NewSessionTarget() Target { return Target{New: true} }

// ExistingSessionTarget constructs the existing-session branch and rejects an
// empty session reference.
func ExistingSessionTarget(s SessionRef) (Target, error) {
	if s == "" {
		return Target{}, fmt.Errorf("sessioninput: existing session target requires a non-empty session reference")
	}
	return Target{Session: s}, nil
}

// valid reports whether exactly one branch is set.
func (t Target) valid() bool {
	return t.New != (t.Session != "")
}

// PremiseShape names the shape of a semantic premise.
//
// The numeric values are Go-side implementation placeholders, not frozen wire
// numbers: the main-repo specs leave the precise shape numbering unfrozen.
// The PostgreSQL adapter stores these same placeholder numbers and its
// agent.inputs CHECK accepts only the frozen-basis value (1). If a future
// freeze assigns frozen-basis a different number, a migration must re-map
// stored premise_shape values and update that CHECK; the number must not be
// treated as a frozen contract value.
type PremiseShape uint8

const (
	// PremiseShapeUnspecified is the zero value and is unsupported: it carries
	// no frozen basis.
	PremiseShapeUnspecified PremiseShape = iota
	// PremiseShapeFrozenBasis is the only supported shape: a reference to a
	// frozen basis that can be verified and versioned.
	PremiseShapeFrozenBasis
)

// BasisRef identifies a frozen basis.
type BasisRef string

// Premise is the semantic premise of a session input. It participates in
// content consistency and therefore must be verifiable, comparable and
// versionable. This package supports exactly one shape: a frozen basis. Any
// other shape is unsupported and is refused, never silently accepted; free
// text is never used as a premise.
type Premise struct {
	Shape PremiseShape
	Basis BasisRef
}

// FrozenBasisPremise constructs the only supported premise shape and rejects
// an empty basis reference.
func FrozenBasisPremise(ref BasisRef) (Premise, error) {
	if ref == "" {
		return Premise{}, fmt.Errorf("sessioninput: frozen basis premise requires a non-empty basis reference")
	}
	return Premise{Shape: PremiseShapeFrozenBasis, Basis: ref}, nil
}

// unsupported reports whether the premise uses a shape this package does not
// support (including the zero value).
func (p Premise) unsupported() bool {
	return p.Shape != PremiseShapeFrozenBasis
}

// valid reports whether the premise is a well-formed frozen-basis shape.
func (p Premise) valid() bool {
	return p.Shape == PremiseShapeFrozenBasis && p.Basis != ""
}

// ContentKind names the branch of a content value.
//
// The numeric values are Go-side implementation placeholders, not frozen wire
// numbers, mirroring PremiseShape. The PostgreSQL adapter stores these same
// numbers and its agent.inputs CHECK accepts 1 (body) and 2 (reference); a
// future freeze that renumbers them needs a migration.
type ContentKind uint8

const (
	// ContentKindUnspecified is the zero value and is invalid.
	ContentKindUnspecified ContentKind = iota
	// ContentKindBody is inline body text.
	ContentKindBody
	// ContentKindReference is a legal persistent content reference.
	ContentKindReference
)

// ContentRef identifies persistently stored content. It is a reference, not
// the content itself; availability is checked against a ReferenceResolver.
type ContentRef string

// Content is the body or a legal content reference of a session input.
// Exactly one branch is valid.
type Content struct {
	Kind ContentKind
	// Text is the inline body, valid only when Kind == ContentKindBody.
	Text string
	// Ref is the content reference, valid only when Kind == ContentKindReference.
	Ref ContentRef
}

// BodyContent constructs the inline body branch and rejects empty text.
func BodyContent(text string) (Content, error) {
	if text == "" {
		return Content{}, fmt.Errorf("sessioninput: body content requires non-empty text")
	}
	return Content{Kind: ContentKindBody, Text: text}, nil
}

// ReferenceContent constructs the content reference branch and rejects an
// empty reference.
func ReferenceContent(ref ContentRef) (Content, error) {
	if ref == "" {
		return Content{}, fmt.Errorf("sessioninput: content reference requires a non-empty reference")
	}
	return Content{Kind: ContentKindReference, Ref: ref}, nil
}

// valid reports whether exactly one content branch is set.
func (c Content) valid() bool { return c.Valid() }

// Valid reports whether exactly one content branch is set. It exposes the same
// structural rule the admission path enforces so a consumer that only carries
// the content value (for example the turn-start seam) can validate it without
// re-implementing the enum branch rule.
func (c Content) Valid() bool {
	return (c.Kind == ContentKindBody && c.Text != "") ||
		(c.Kind == ContentKindReference && c.Ref != "")
}

// ContentBinding is the content binding of a session input: target intent,
// semantic premise and body or legal content reference. It is compared by
// value for content consistency; Access, secrets and pure-wait deadlines are
// deliberately not part of it.
type ContentBinding struct {
	Target  Target
	Premise Premise
	Content Content
}

// Receipt is the dedicated admission receipt for a session input. It records
// the original identity, the content binding, the resulting session
// association and the acceptance time. It does not imply that a task exists,
// or that the input was applied, answered or started. The acceptance position
// domain is not yet represented (see the main-repo specs' unfrozen items).
//
// SessionTitle and SessionCreatedAt are read from the session row at the same
// time as the receipt so a read-back never has to guess or re-query them.
// ExpiredAt is the maintenance tombstone time; a non-zero value means the
// admission fact was marked expired (it is never deleted).
type Receipt struct {
	Identity         Identity
	Binding          ContentBinding
	Session          SessionRef
	SessionTitle     string
	SessionCreatedAt time.Time
	AcceptedAt       time.Time
	ExpiredAt        time.Time
}

// Expired reports whether maintenance marked this admission fact expired. An
// expired fact is still the authoritative original acceptance; it is not
// deleted and it does not authorize a new admission under the same identity.
func (r Receipt) Expired() bool { return !r.ExpiredAt.IsZero() }

// Access is the trusted current access basis required by Admit and Lookup. It
// is assembled by the host from a trusted authority and is never derived from
// caller input. The zero value grants nothing.
//
// This package does not verify where Access came from; the Gate only consumes
// the verdict of an injected AccessVerifier, so a self-reported scope is never
// an authorization.
type Access struct {
	// GrantedScope is the scope this access basis actually covers. A request
	// or query whose identity claims a different scope is refused without
	// revealing whether the target exists.
	GrantedScope Scope
}

// AccessVerifier reports whether access is a currently valid, trusted access
// basis covering scope. It returns nil when access authorizes scope, or a
// non-nil error when it does not. The Gate refuses a non-nil error with
// Refused{denied} and never touches the store, so a denied caller cannot
// learn whether a target exists.
type AccessVerifier func(ctx context.Context, access Access, scope Scope) error

// Request is a session input admission request.
type Request struct {
	Identity Identity
	Binding  ContentBinding
}

// Query is a lookup query. It carries the original identity captured before
// admission; it never requires a session, input or task ID and never requires
// the caller to resend the original body.
type Query struct {
	Identity Identity
}

// ReferenceResolver reports whether a content reference is currently
// recoverable. A nil return means available; a non-nil error means the
// reference is currently unavailable and explains why. Implementations must
// answer availability only; they must not leak the referenced content itself.
type ReferenceResolver func(ctx context.Context, ref ContentRef) error

// identityRefusal returns the structural refusal for an identity, if any. The
// order here is an implementation suggestion, not a frozen contract: empty
// fields are invalid before version/kind recognition is checked.
func identityRefusal(id Identity) (RefusalReason, bool) {
	if id.Version == "" || id.Scope == "" || id.Kind == "" || id.ID == "" {
		return RefusalInvalid, true
	}
	if id.Version != SupportedContractVersion {
		return RefusalUnsupported, true
	}
	if id.Kind != OperationKindSessionInput {
		return RefusalUnsupported, true
	}
	return 0, false
}

// creationIdentityRefusal returns the structural refusal for an independent
// empty-session creation identity. Creation uses its own operation kind; the
// session-input kind is not interchangeable with it.
func creationIdentityRefusal(id Identity) (RefusalReason, bool) {
	if id.Version == "" || id.Scope == "" || id.Kind == "" || id.ID == "" {
		return RefusalInvalid, true
	}
	if id.Version != SupportedContractVersion {
		return RefusalUnsupported, true
	}
	if id.Kind != OperationKindSessionCreate {
		return RefusalUnsupported, true
	}
	return 0, false
}

// refusalForStructure returns the structural refusal for a request, if any.
func (r Request) refusalForStructure() (RefusalReason, bool) {
	if reason, bad := identityRefusal(r.Identity); bad {
		return reason, true
	}
	if !r.Binding.Target.valid() {
		return RefusalInvalid, true
	}
	if r.Binding.Premise.unsupported() {
		return RefusalUnsupported, true
	}
	if !r.Binding.Premise.valid() {
		return RefusalInvalid, true
	}
	if !r.Binding.Content.valid() {
		return RefusalInvalid, true
	}
	return 0, false
}
