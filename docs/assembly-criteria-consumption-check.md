# Assembly-criteria consumption: call-site verification

Date: 2026-11-30
Checked commit: `9491922e285f43f5169893ade0c938055e6d25de` (branch `ch1bug/wp-a01`, base `develop`)

## Purpose

Before implementing local consumption of assembly criteria (source / principal /
object / version / reference, plus the current criterion), verify whether this
module has any real call site that would consume them.

The governing spec is explicit that an interface must not be pre-built for a
future seam that has no actual caller. The correct deliverable when no real
consumer exists is this verification report plus a conclusion, not a skeleton.

## What was checked

The full tracked tree at the checked commit. Commands and their real outputs are
recorded below.

```text
$ git rev-parse HEAD
9491922e285f43f5169893ade0c938055e6d25de

$ git status --short
(empty; working tree clean)

$ git ls-files '*.go'
doc.go
group/doc.go
runtime/doc.go

$ find . -name '*.go' -not -path './.git/*'
./doc.go
./group/doc.go
./runtime/doc.go
```

Declarations and call sites:

```text
$ grep -rn '^func ' --include='*.go' .
(no matches; count = 0)

$ grep -rn '^func (.*) ' --include='*.go' .
(no matches; count = 0)

$ grep -rn 'interface' --include='*.go' .
./group/doc.go:3:// Package group reserves an approved package area; no interfaces are declared.
./runtime/doc.go:3:// Package runtime reserves an approved package area; no interfaces are declared.
(count = 2; both are comment text, not declarations)

$ grep -rn '^package ' --include='*.go' .
./doc.go:4:package agent
./group/doc.go:4:package group
./runtime/doc.go:4:package runtime
```

A tree-wide search for `func`, `type ... interface`, `type ... struct`, and
consumer-shaped symbols (Submit/Execute/source/subject/object/version/reference)
found no declarations outside `.git`.

## Findings

- The module contains exactly three Go files, all package documentation files
  (`doc.go`, `group/doc.go`, `runtime/doc.go`).
- There are no function declarations, no methods, no interfaces, and no structs.
- There is no submission, execution, model, tool, or other call path that would
  consume assembly criteria.
- There is therefore no protected call path to gate: the protected-call count is
  zero by construction because the protected call site does not exist yet.

## Conclusion

**No real consumer exists in this module, so assembly-criteria consumption is not
pre-built.** No interface, validator, hook, or empty shell was added for a future
seam without an actual caller.

This is a structural absence finding, not a behavioral counterexample. It does
not demonstrate rejection behavior, does not prove any trusted delivery, and is
not feature acceptance.

## Evidence boundary

- This report proves only the absence of real call sites in this module at the
  checked commit.
- It does not prove that a future consumer will be correctly rejected; that must
  be verified at the actual seam when one appears.
- It does not imply any criterion was evaluated, accepted, or rejected.

## Next step

When a real consumer lands (for example an actual submission or execution entry
that reads assembly criteria), implement the criterion consumption and the
zero-call counterexamples at that seam. At that point add the production
validation path and the corresponding tests; do not import this report as proof
of behavior.

## Checks

```text
$ bash scripts/check.sh
?       github.com/VERA-Toolkit/VERA-Agent [no test files]
?       github.com/VERA-Toolkit/VERA-Agent/group [no test files]
?       github.com/VERA-Toolkit/VERA-Agent/runtime [no test files]
CHECKS_PASS (bootstrap only; no business tests or service behavior)
```

Exit status: `0`. The `[no test files]` lines are expected for this bootstrap
state and are not business acceptance.
