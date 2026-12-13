// SPDX-License-Identifier: Apache-2.0

package titlegen

import (
	"context"
	"errors"

	"github.com/VERA-Toolkit/VERA-Agent/internal/managedcall"
)

// titleCaller is the one managed-call operation the Router generator needs. It
// is an interface so the conversion can be unit-tested without a Router.
type titleCaller interface {
	GenerateTitle(ctx context.Context, req managedcall.TitleRequest) (managedcall.TitleResult, error)
}

// RouterGenerator is the production Generator: it runs a title call over the
// configured Router through the managed-call adapter. It reuses the same Router
// configuration (base URL, credential, model) as a normal turn and introduces no
// second provider credential.
type RouterGenerator struct {
	caller titleCaller
}

// NewRouterGenerator wraps a managed-call adapter as the production title
// generator. It performs no I/O.
func NewRouterGenerator(adapter *managedcall.Adapter) (*RouterGenerator, error) {
	if adapter == nil {
		return nil, errors.New("titlegen: managed-call adapter is required")
	}
	return newRouterGenerator(adapter), nil
}

// newRouterGenerator wraps any title caller; tests use it with a fake.
func newRouterGenerator(caller titleCaller) *RouterGenerator {
	return &RouterGenerator{caller: caller}
}

// GenerateTitle implements Generator.
func (g *RouterGenerator) GenerateTitle(ctx context.Context, req GeneratorRequest) (TitleCandidate, error) {
	result, err := g.caller.GenerateTitle(ctx, managedcall.TitleRequest{
		Session: string(req.Session),
		Scope:   string(req.Scope),
		CallID:  req.CallID,
		Text:    req.Text,
	})
	if err != nil {
		return TitleCandidate{}, err
	}
	return TitleCandidate{
		Title: result.Title,
		Model: result.Model,
		Usage: TokenUsage{
			PromptTokens:     result.Usage.PromptTokens,
			CompletionTokens: result.Usage.CompletionTokens,
			TotalTokens:      result.Usage.TotalTokens,
		},
	}, nil
}
