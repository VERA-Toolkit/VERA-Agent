// SPDX-License-Identifier: Apache-2.0

package managedcall

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/VERA-Toolkit/VERA-Agent/internal/runflow"
)

func TestLoadConfigFailsClosedAndNeverEchoesValues(t *testing.T) {
	const credentialValue = "credential-value-that-must-not-leak"
	for _, tc := range []struct {
		name string
		env  map[string]string
		want []string
	}{
		{"all missing", map[string]string{}, []string{EnvBaseURL, EnvCredential, EnvModel}},
		{"only credential", map[string]string{EnvCredential: credentialValue}, []string{EnvBaseURL, EnvModel}},
		{"bad scheme", map[string]string{EnvBaseURL: "ftp://router", EnvCredential: credentialValue, EnvModel: "m"}, []string{EnvBaseURL}},
		{"userinfo", map[string]string{EnvBaseURL: "http://user:pw@127.0.0.1:1", EnvCredential: credentialValue, EnvModel: "m"}, []string{EnvBaseURL}},
		{"query", map[string]string{EnvBaseURL: "http://127.0.0.1:1/?a=1", EnvCredential: credentialValue, EnvModel: "m"}, []string{EnvBaseURL}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			getenv := func(k string) string { return tc.env[k] }
			_, err := LoadConfig(getenv)
			if !errors.Is(err, ErrConfiguration) {
				t.Fatalf("LoadConfig = %v; want ErrConfiguration", err)
			}
			msg := err.Error()
			if strings.Contains(msg, credentialValue) || strings.Contains(msg, "user:pw") {
				t.Fatalf("configuration error echoed a configured value: %q", msg)
			}
			for _, want := range tc.want {
				if !strings.Contains(msg, want) {
					t.Fatalf("configuration error %q does not name %s", msg, want)
				}
			}
		})
	}
}

func TestLoadConfigNormalizesCompleteConfiguration(t *testing.T) {
	getenv := func(k string) string {
		switch k {
		case EnvBaseURL:
			return "http://127.0.0.1:8080/"
		case EnvCredential:
			return "credential-1"
		case EnvModel:
			return "deepseek-flash"
		default:
			return ""
		}
	}
	cfg, err := LoadConfig(getenv)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.BaseURL != "http://127.0.0.1:8080" {
		t.Fatalf("BaseURL = %q; want the trailing slash trimmed", cfg.BaseURL)
	}
	if cfg.Timeout != DefaultTimeout {
		t.Fatalf("Timeout = %v; want default %v", cfg.Timeout, DefaultTimeout)
	}
	if cfg.HTTPClient == nil {
		t.Fatal("normalized configuration has no HTTP client")
	}
}

func TestNewAdapterRejectsIncompleteConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  Config
	}{
		{"no base url", Config{Credential: "c", Model: "m"}},
		{"no credential", Config{BaseURL: "http://127.0.0.1:1", Model: "m"}},
		{"no model", Config{BaseURL: "http://127.0.0.1:1", Credential: "c"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewAdapter(tc.cfg); !errors.Is(err, ErrConfiguration) {
				t.Fatalf("NewAdapter = %v; want ErrConfiguration", err)
			}
		})
	}
}

func TestNewAdapterKeepsTimeoutAndNoRedirectClient(t *testing.T) {
	a, err := NewAdapter(Config{BaseURL: "http://127.0.0.1:1", Credential: "c", Model: "m", Timeout: time.Second})
	if err != nil {
		t.Fatalf("NewAdapter: %v", err)
	}
	if a.cfg.Timeout != time.Second {
		t.Fatalf("Timeout = %v; want 1s", a.cfg.Timeout)
	}
	if a.cfg.HTTPClient.CheckRedirect == nil {
		t.Fatal("default HTTP client must not follow redirects with a credential attached")
	}
}

func TestUnavailableFailsClosed(t *testing.T) {
	u := NewUnavailable(errors.New("missing configuration"))
	_, err := u.Generate(context.Background(), testGenerateRequest("run-1", "hello"), nil)
	if !errors.Is(err, runflow.ErrModelFailure) {
		t.Fatalf("Generate = %v; want ErrModelFailure", err)
	}
	if got := runflow.ModelErrorReason(err); got != reasonModelUnavailable {
		t.Fatalf("reason = %q; want %q", got, reasonModelUnavailable)
	}
}
