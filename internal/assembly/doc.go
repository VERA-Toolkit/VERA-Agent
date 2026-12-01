// SPDX-License-Identifier: Apache-2.0

// Package assembly implements the local consumption of assembly criteria: a
// host-injected trusted source binding, the current criterion, and the source /
// principal / object / version / reference judgment that must pass before a
// controlled action is invoked.
//
// It deliberately contains no PostgreSQL, Router, model, tool, HTTP, secret, or
// hook-bus code. The package produces a local assembly result; it does not
// grant any production execution permission, and a non-nil error or a Refused
// result never authorizes the protected action.
//
// The protected (controlled) action is not part of this package. The caller
// wires it and must invoke it only on an Allowed result. The offline tests use
// a deterministic counting action as an acceptance double; that double does not
// represent the production model/tool path.
package assembly
