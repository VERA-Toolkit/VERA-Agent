// SPDX-License-Identifier: Apache-2.0

package managedcall

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Environment variables that inject the Router connection configuration. There
// is no credentials file, no in-repository default and no fallback to a fake
// model: a missing item makes the affected turn fail closed before any Router
// request is sent.
const (
	EnvBaseURL    = "VERA_AGENT_ROUTER_BASE_URL"
	EnvCredential = "VERA_AGENT_ROUTER_CREDENTIAL"
	EnvModel      = "VERA_AGENT_ROUTER_MODEL"
)

const (
	// DefaultTimeout bounds one managed turn: P1 admission plus the projected
	// dispatch stream. It is also the immutable call deadline sent to the
	// Router.
	DefaultTimeout = 2 * time.Minute

	// stopTimeout bounds one best-effort in-flight stop request. It is
	// independent of the turn deadline so a Stop can still be delivered while
	// the dispatch is being torn down.
	stopTimeout = 3 * time.Second
)

// ErrConfiguration reports that the Router connection configuration is absent
// or unusable. The affected turn fails before any Router request is sent.
var ErrConfiguration = errors.New("managedcall: configuration unavailable")

// ConfigError names the configuration items that are missing or invalid. It
// never contains a configured value, so a credential or URL cannot leak through
// an error, an HTTP response or a log line.
type ConfigError struct {
	Missing []string
	Invalid []string
}

// Error implements error. Only item names and their invalid state are reported.
func (e *ConfigError) Error() string {
	var parts []string
	if len(e.Missing) > 0 {
		parts = append(parts, "missing "+strings.Join(e.Missing, ", "))
	}
	if len(e.Invalid) > 0 {
		parts = append(parts, "invalid "+strings.Join(e.Invalid, ", "))
	}
	if len(parts) == 0 {
		return ErrConfiguration.Error()
	}
	return ErrConfiguration.Error() + ": " + strings.Join(parts, "; ")
}

// Unwrap makes errors.Is(err, ErrConfiguration) true.
func (e *ConfigError) Unwrap() error { return ErrConfiguration }

// Config is the fixed Router connection configuration one managed turn needs.
// Credential is confidential: it is sent on the controlled authentication
// channel and is never logged, echoed or persisted.
type Config struct {
	// BaseURL is the Router root, for example http://127.0.0.1:8080.
	BaseURL string
	// Credential is the credential identifier sent as the bearer value of the
	// controlled authentication channel. The #262 development entry point
	// authenticates a fixed development principal and ignores it, so the
	// adapter proves no real authentication.
	Credential string
	// Model is the fixed model id the Agent asks the provider for through the
	// Router. It must match the Router's fixed local model, which rejects a
	// mismatching original request before any provider send.
	Model string
	// Timeout bounds one managed turn. Zero means DefaultTimeout.
	Timeout time.Duration
	// HTTPClient is injectable for tests. A nil client gets a no-redirect
	// default: the credential is sent only to the configured endpoint.
	HTTPClient *http.Client
}

// LoadConfig reads the fixed Router connection configuration through getenv
// (normally os.Getenv). It returns a fully usable configuration or an error that
// names only the missing/invalid variables; it never returns a partially usable
// configuration and never includes a configured value.
func LoadConfig(getenv func(string) string) (Config, error) {
	if getenv == nil {
		return Config{}, &ConfigError{Missing: []string{EnvBaseURL, EnvCredential, EnvModel}}
	}
	return Config{
		BaseURL:    getenv(EnvBaseURL),
		Credential: getenv(EnvCredential),
		Model:      getenv(EnvModel),
		Timeout:    DefaultTimeout,
	}.normalized()
}

// normalized validates the configuration and fills the default timeout and HTTP
// client. It is the single validation point shared by LoadConfig and
// NewAdapter, so a programmatically built configuration cannot skip the gate.
func (c Config) normalized() (Config, error) {
	var missing, invalid []string

	baseURL := strings.TrimSpace(c.BaseURL)
	if baseURL == "" {
		missing = append(missing, EnvBaseURL)
	} else if err := validateBaseURL(baseURL); err != nil {
		invalid = append(invalid, EnvBaseURL)
	}
	credential := strings.TrimSpace(c.Credential)
	if credential == "" {
		missing = append(missing, EnvCredential)
	}
	model := strings.TrimSpace(c.Model)
	if model == "" {
		missing = append(missing, EnvModel)
	}
	if len(missing) > 0 || len(invalid) > 0 {
		return Config{}, &ConfigError{Missing: missing, Invalid: invalid}
	}

	timeout := c.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	client := c.HTTPClient
	if client == nil {
		// A redirect is not followed: the credential is sent only to the
		// configured endpoint, never to a redirect target.
		client = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}
	}
	return Config{
		BaseURL:    strings.TrimRight(baseURL, "/"),
		Credential: credential,
		Model:      model,
		Timeout:    timeout,
		HTTPClient: client,
	}, nil
}

// validateBaseURL accepts an absolute HTTP(S) Router root without userinfo,
// query or fragment. A path prefix is allowed; the fixed managed-call paths are
// appended to it.
func validateBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("base URL scheme must be http or https")
	}
	if u.Host == "" {
		return fmt.Errorf("base URL has no host")
	}
	if u.User != nil {
		return fmt.Errorf("base URL must not carry userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("base URL must not carry a query or fragment")
	}
	return nil
}
