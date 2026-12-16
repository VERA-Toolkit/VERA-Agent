// SPDX-License-Identifier: Apache-2.0

package runflow

// UsageStatus tells what is known about the provider usage of one model round.
// It is persisted alongside the optional usage object so "unknown" and
// "unsettled" are never confused with a reported zero.
type UsageStatus string

const (
	// UsageStatusReported means the terminal event carried a usage object. Its
	// individual pointer fields may still be nil (that field was not reported).
	UsageStatusReported UsageStatus = "reported"
	// UsageStatusUnknown means the call ended without a usage object.
	UsageStatusUnknown UsageStatus = "unknown"
	// UsageStatusUnsettled means no confirmed terminal usage exists (failure,
	// interruption, stream loss or cancellation).
	UsageStatusUnsettled UsageStatus = "unsettled"
)

// TokenUsage is the provider-reported usage of one model round. Pointer
// fields distinguish an unreported value (nil) from a reported explicit zero:
// reasoning_tokens is a breakdown of completion_tokens and is never added to
// the completion or total count. The fields mirror the Router projection;
// cached_tokens lives under prompt_tokens_details, reasoning_tokens under
// completion_tokens_details.
type TokenUsage struct {
	PromptTokens          *int64 `json:"prompt_tokens,omitempty"`
	CompletionTokens      *int64 `json:"completion_tokens,omitempty"`
	TotalTokens           *int64 `json:"total_tokens,omitempty"`
	ReasoningTokens       *int64 `json:"reasoning_tokens,omitempty"`
	CachedTokens          *int64 `json:"cached_tokens,omitempty"`
	PromptCacheHitTokens  *int64 `json:"prompt_cache_hit_tokens,omitempty"`
	PromptCacheMissTokens *int64 `json:"prompt_cache_miss_tokens,omitempty"`
}

// cloneTokenUsage deep-copies usage so callers cannot mutate a stored value.
func cloneTokenUsage(in *TokenUsage) *TokenUsage {
	if in == nil {
		return nil
	}
	out := *in
	copyInt64 := func(v *int64) *int64 {
		if v == nil {
			return nil
		}
		copied := *v
		return &copied
	}
	out.PromptTokens = copyInt64(in.PromptTokens)
	out.CompletionTokens = copyInt64(in.CompletionTokens)
	out.TotalTokens = copyInt64(in.TotalTokens)
	out.ReasoningTokens = copyInt64(in.ReasoningTokens)
	out.CachedTokens = copyInt64(in.CachedTokens)
	out.PromptCacheHitTokens = copyInt64(in.PromptCacheHitTokens)
	out.PromptCacheMissTokens = copyInt64(in.PromptCacheMissTokens)
	return &out
}
