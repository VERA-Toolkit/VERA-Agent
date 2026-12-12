// SPDX-License-Identifier: Apache-2.0

package sandbox

import (
	"fmt"
	"strings"
)

// This file is the env axis of the seam (ADR-064): the child container inherits
// nothing from the host, only a host-declared list of variable names is
// forwarded, values travel through the podman client env (never through argv),
// and the SL1-b shell tool keeps an empty credential surface by refusing every
// credential-shaped declaration. A name declared but absent from the host env
// is a host configuration error, not an empty variable.

// credentialEnvSuffixes are variable-name suffixes that would open a credential
// surface. SL1-b deliberately has none: a later ticket may relax this only with
// an ADR-064 review, not by adding a name here.
var credentialEnvSuffixes = []string{
	"_TOKEN", "_SECRET", "_SECRETS", "_PASSWORD", "_PASSWD", "_KEY",
	"_CREDENTIAL", "_CREDENTIALS", "_DSN", "_PRIVATE", "_AUTH",
}

// credentialEnvExact are exact names of known credential/DSN carriers.
var credentialEnvExact = map[string]bool{
	"AWS_ACCESS_KEY_ID":            true,
	"AWS_SECRET_ACCESS_KEY":        true,
	"AWS_SESSION_TOKEN":            true,
	"DATABASE_URL":                 true,
	"VERA_AGENT_PG_DSN":            true,
	"VERA_AGENT_ROUTER_CREDENTIAL": true,
	"VERA_TEST_PG_DSN":             true,
	"VERA_TEST_PG_APP_DSN":         true,
	"GITHUB_TOKEN":                 true,
	"GH_TOKEN":                     true,
	"OPENAI_API_KEY":               true,
	"DEEPSEEK_API_KEY":             true,
	"AUTH":                         true,
	"SSH_AUTH_SOCK":                true,
	"PGPASSWORD":                   true,
	"PGPASSFILE":                   true,
}

// ValidateEnvDeclared refuses a malformed, duplicated or credential-shaped
// declared env name. The list is host configuration; a request or the model can
// never supply it.
func ValidateEnvDeclared(names []string) error {
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		if !envNamePattern.MatchString(name) {
			return fmt.Errorf("%w: declared env name %q is malformed", ErrSpecInvalid, name)
		}
		if seen[name] {
			return fmt.Errorf("%w: declared env name %q is duplicated", ErrSpecInvalid, name)
		}
		seen[name] = true
		if credentialEnvName(name) {
			return fmt.Errorf("%w: declared env name %q is credential-shaped; SL1-b keeps an empty credential surface", ErrSpecInvalid, name)
		}
	}
	return nil
}

func credentialEnvName(name string) bool {
	upper := strings.ToUpper(name)
	if credentialEnvExact[upper] {
		return true
	}
	for _, suffix := range credentialEnvSuffixes {
		if strings.HasSuffix(upper, suffix) {
			return true
		}
	}
	return false
}

// ResolveEnvDeclared returns the declared names that are present in the
// governance process env. Names only: the values stay in the process env and
// podman reads them by name, so no value enters the argv. A declared name that
// is missing is refused (fail-closed) instead of becoming an empty variable.
func ResolveEnvDeclared(names []string, lookup func(string) (string, bool)) ([]string, error) {
	if err := ValidateEnvDeclared(names); err != nil {
		return nil, err
	}
	for _, name := range names {
		if _, present := lookup(name); !present {
			return nil, fmt.Errorf("%w: declared env name %q is not present in the governance process env", ErrSpecInvalid, name)
		}
	}
	return append([]string(nil), names...), nil
}
