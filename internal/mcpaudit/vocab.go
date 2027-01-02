// SPDX-License-Identifier: Apache-2.0

package mcpaudit

// Closed Event.Status vocabulary registered in the SL2-c MCP format freeze
// (§7.1). It stays inside the frozen 9-event / 44-key audit boundary; adding
// or renaming a value is a guard change.
const (
	StatusStarted     = "started"
	StatusOK          = "ok"
	StatusError       = "error"
	StatusRefused     = "refused"
	StatusQuarantined = "quarantined"
	StatusUnknown     = "unknown"
	StatusDenied      = "denied"
	StatusCancelled   = "cancelled"
	StatusRevoked     = "revoked"
)

var statuses = [...]string{
	StatusStarted, StatusOK, StatusError, StatusRefused, StatusQuarantined,
	StatusUnknown, StatusDenied, StatusCancelled, StatusRevoked,
}

// Statuses returns the closed status vocabulary in its fixed order.
func Statuses() []string {
	return append([]string(nil), statuses[:]...)
}

// IsKnownStatus reports whether status is in the closed vocabulary.
func IsKnownStatus(status string) bool {
	for _, known := range statuses {
		if status == known {
			return true
		}
	}
	return false
}

// Closed Event.Decision vocabulary (authorization decision pairs of the
// capability gate; "allowed" is the permit half, "denied" the refusal half).
const (
	DecisionAllowed = "allowed"
	DecisionDenied  = "denied"
)

var decisions = [...]string{DecisionAllowed, DecisionDenied}

// Decisions returns the closed decision vocabulary in its fixed order.
func Decisions() []string {
	return append([]string(nil), decisions[:]...)
}

// IsKnownDecision reports whether decision is in the closed vocabulary.
func IsKnownDecision(decision string) bool {
	for _, known := range decisions {
		if decision == known {
			return true
		}
	}
	return false
}

// Closed Event.Reason vocabulary registered in the SL2-c MCP format freeze
// (§7.1). It unions four existing sources and adds no new event or payload
// key: catalog discovery/revoke reasons, executor/denied path reasons, gateway
// error-code passthrough (VERA-Core contracts.MCPErrorCode) and capability
// gate deny passthrough (VERA-Core contracts.AuthorizationReason, excluding
// the permit-only "allowed").
const (
	// Catalog discovery and mcp_revoke_effect reasons.
	ReasonReleaseUnknown      = "release_unknown"
	ReasonReleaseRevoked      = "release_revoked"
	ReasonReviewMissing       = "review_missing"
	ReasonReviewRejected      = "review_rejected"
	ReasonReviewExpired       = "review_expired"
	ReasonReviewMismatched    = "review_mismatched"
	ReasonReviewMalformed     = "review_malformed"
	ReasonDigestMismatch      = "digest_mismatch"
	ReasonNotDiscovered       = "not_discovered"
	ReasonInjectionQuarantine = "injection_quarantine"
	ReasonGatewayError        = "gateway_error"
	ReasonProtocolError       = "protocol_error"
	ReasonAuthorityError      = "authority_error"
	ReasonDescriptorInvalid   = "descriptor_invalid"
	ReasonIdentityInvalid     = "identity_invalid"
	ReasonDuplicateTool       = "duplicate_tool"

	// Executor and denied-path reasons.
	ReasonInvalidRequest    = "invalid_request"
	ReasonIsError           = "is_error"
	ReasonInjectionOrdinary = "injection_ordinary"
	ReasonCancelled         = "cancelled"

	// Gateway error-code passthrough (contracts.MCPErrorCode).
	ReasonModuleDisabled             = "module_disabled"
	ReasonServerUnknown              = "server_unknown"
	ReasonServerUnavailable          = "server_unavailable"
	ReasonCredentialMissing          = "credential_missing"
	ReasonEndpointNotApproved        = "endpoint_not_approved"
	ReasonTLSInvalid                 = "tls_invalid"
	ReasonAuthFailed                 = "auth_failed"
	ReasonUnsupportedProtocolVersion = "unsupported_protocol_version"
	ReasonUnsupportedCapability      = "unsupported_capability"
	ReasonResponseTooLarge           = "response_too_large"
	ReasonTooManyPages               = "too_many_pages"
	ReasonTooManyTools               = "too_many_tools"
	ReasonTimeout                    = "timeout"
	ReasonDisconnected               = "disconnected"

	// Capability gate deny passthrough (contracts.AuthorizationReason).
	ReasonCapabilityReleaseUnknown = "capability_release_unknown"
	ReasonCapabilityReleaseRevoked = "capability_release_revoked"
	ReasonCapabilityReviewMissing  = "capability_review_missing"
	ReasonCapabilityReviewRejected = "capability_review_rejected"
	ReasonCapabilityReviewExpired  = "capability_review_expired"
	ReasonCapabilityGrantMissing   = "capability_grant_missing"
	ReasonCapabilityGrantRevoked   = "capability_grant_revoked"
	ReasonCapabilityInputInvalid   = "capability_input_invalid"
)

var reasons = [...]string{
	// Catalog discovery and revoke reasons (freeze §7.1).
	ReasonReleaseUnknown, ReasonReleaseRevoked, ReasonReviewMissing,
	ReasonReviewRejected, ReasonReviewExpired, ReasonReviewMismatched,
	ReasonReviewMalformed, ReasonDigestMismatch, ReasonNotDiscovered,
	ReasonInjectionQuarantine, ReasonGatewayError, ReasonProtocolError,
	ReasonAuthorityError, ReasonDescriptorInvalid, ReasonIdentityInvalid,
	ReasonDuplicateTool,
	// Executor and denied-path reasons (freeze §7.1).
	ReasonInvalidRequest, ReasonIsError, ReasonInjectionOrdinary, ReasonCancelled,
	// Gateway error-code passthrough (contracts.MCPErrorCode).
	ReasonModuleDisabled, ReasonServerUnknown, ReasonServerUnavailable,
	ReasonCredentialMissing, ReasonEndpointNotApproved, ReasonTLSInvalid,
	ReasonAuthFailed, ReasonUnsupportedProtocolVersion,
	ReasonUnsupportedCapability, ReasonResponseTooLarge, ReasonTooManyPages,
	ReasonTooManyTools, ReasonTimeout, ReasonDisconnected,
	// Capability gate deny passthrough (contracts.AuthorizationReason).
	ReasonCapabilityReleaseUnknown, ReasonCapabilityReleaseRevoked,
	ReasonCapabilityReviewMissing, ReasonCapabilityReviewRejected,
	ReasonCapabilityReviewExpired, ReasonCapabilityGrantMissing,
	ReasonCapabilityGrantRevoked, ReasonCapabilityInputInvalid,
}

// Reasons returns the closed reason vocabulary in its fixed order.
func Reasons() []string {
	return append([]string(nil), reasons[:]...)
}

// IsKnownReason reports whether reason is in the closed vocabulary.
func IsKnownReason(reason string) bool {
	for _, known := range reasons {
		if reason == known {
			return true
		}
	}
	return false
}
