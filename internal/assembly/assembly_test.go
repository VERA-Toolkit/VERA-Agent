// SPDX-License-Identifier: Apache-2.0

package assembly

import (
	"context"
	"errors"
	"testing"
)

// fakeReader is a deterministic CriterionReader double for tests.
type fakeReader struct {
	criterion Criterion
	err       error
}

func (f fakeReader) Read(ctx context.Context, source Source) (Criterion, error) {
	return f.criterion, f.err
}

// sequenceReader returns each criterion in order, advancing on every read. It
// returns the zero criterion (no current authorization) once exhausted.
type sequenceReader struct {
	criteria []Criterion
	pos      int
}

func (s *sequenceReader) Read(ctx context.Context, source Source) (Criterion, error) {
	if s.pos >= len(s.criteria) {
		return Criterion{}, nil
	}
	c := s.criteria[s.pos]
	s.pos++
	return c, nil
}

// countingAction is the deterministic protected-action double used to prove
// "judge-then-call". It counts invocations. It is an acceptance double only:
// it does not represent the production model/tool path.
type countingAction struct {
	calls int
}

func (a *countingAction) run() { a.calls++ }

// run wires Judge to the protected action the way the host composition root
// will: the action runs only on an Allowed result and a nil error.
func run(ctx context.Context, bound BoundSource, material Material, reader CriterionReader, action *countingAction) (Result, error) {
	res, err := Judge(ctx, bound, material, reader)
	if err == nil {
		if _, ok := res.(Allowed); ok {
			action.run()
		}
	}
	return res, err
}

func validBound() BoundSource {
	return BoundSource{Source: "trusted-source", Principal: "user-1"}
}

func validMaterial() Material {
	return Material{Object: "work-1", Version: "v3", Reference: "basis-1"}
}

func validCriterion() Criterion {
	return Criterion{Source: "trusted-source", Object: "work-1", Version: "v3", Reference: "basis-1"}
}

// Every deterministic refusal must keep the protected-action count at zero.
func TestJudgeRefusedDoesNotInvokeProtectedAction(t *testing.T) {
	cases := []struct {
		name     string
		bound    BoundSource
		material Material
		reader   CriterionReader
		want     Reason
	}{
		{
			name:     "missing source binding",
			bound:    BoundSource{},
			material: validMaterial(),
			reader:   fakeReader{criterion: validCriterion()},
			want:     ReasonBindingMissing,
		},
		{
			name:     "missing principal binding",
			bound:    BoundSource{Source: "trusted-source"},
			material: validMaterial(),
			reader:   fakeReader{criterion: validCriterion()},
			want:     ReasonBindingMissing,
		},
		{
			name:     "missing material object",
			bound:    validBound(),
			material: Material{Version: "v3", Reference: "basis-1"},
			reader:   fakeReader{criterion: validCriterion()},
			want:     ReasonMaterialMissing,
		},
		{
			name:     "missing criterion",
			bound:    validBound(),
			material: validMaterial(),
			reader:   fakeReader{criterion: Criterion{}},
			want:     ReasonCriterionMissing,
		},
		{
			name:     "wrong source",
			bound:    validBound(),
			material: validMaterial(),
			reader: fakeReader{criterion: Criterion{
				Source: "other-source", Object: "work-1", Version: "v3", Reference: "basis-1",
			}},
			want: ReasonSourceMismatch,
		},
		{
			name:     "wrong object",
			bound:    validBound(),
			material: validMaterial(),
			reader: fakeReader{criterion: Criterion{
				Source: "trusted-source", Object: "work-2", Version: "v3", Reference: "basis-1",
			}},
			want: ReasonObjectMismatch,
		},
		{
			name:     "wrong version",
			bound:    validBound(),
			material: validMaterial(),
			reader: fakeReader{criterion: Criterion{
				Source: "trusted-source", Object: "work-1", Version: "v2", Reference: "basis-1",
			}},
			want: ReasonVersionMismatch,
		},
		{
			name:     "wrong reference",
			bound:    validBound(),
			material: validMaterial(),
			reader: fakeReader{criterion: Criterion{
				Source: "trusted-source", Object: "work-1", Version: "v3", Reference: "basis-2",
			}},
			want: ReasonReferenceMismatch,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			action := &countingAction{}
			res, err := run(context.Background(), tc.bound, tc.material, tc.reader, action)
			if err != nil {
				t.Fatalf("Judge error = %v; want Refused{%s}", err, tc.want)
			}
			refused, ok := res.(Refused)
			if !ok {
				t.Fatalf("Judge = %T; want Refused", res)
			}
			if refused.Reason != tc.want {
				t.Fatalf("Refused.Reason = %v; want %v", refused.Reason, tc.want)
			}
			if action.calls != 0 {
				t.Fatalf("protected action calls = %d; want 0", action.calls)
			}
		})
	}
}

// A valid assembly consumes the current criterion and invokes the protected
// action exactly once; it grants no production execution permission beyond the
// local result.
func TestJudgeAllowedInvokesProtectedActionOnce(t *testing.T) {
	action := &countingAction{}
	res, err := run(context.Background(), validBound(), validMaterial(), fakeReader{criterion: validCriterion()}, action)
	if err != nil {
		t.Fatalf("Judge error = %v; want nil", err)
	}
	allowed, ok := res.(Allowed)
	if !ok {
		t.Fatalf("Judge = %T; want Allowed", res)
	}
	if allowed.Criterion != validCriterion() {
		t.Fatalf("Allowed.Criterion = %+v; want %+v", allowed.Criterion, validCriterion())
	}
	if action.calls != 1 {
		t.Fatalf("protected action calls = %d; want 1", action.calls)
	}
}

// A criterion read failure is a technical error, not a Refused result, and it
// still keeps the protected-action count at zero.
func TestJudgeCriterionReadFailureIsTechnicalError(t *testing.T) {
	action := &countingAction{}
	readErr := errors.New("storage unavailable")
	res, err := run(context.Background(), validBound(), validMaterial(), fakeReader{err: readErr}, action)
	if res != nil {
		t.Fatalf("Judge result = %+v; want nil on read failure", res)
	}
	if err == nil {
		t.Fatal("Judge error = nil; want technical error")
	}
	if !errors.Is(err, ErrCriterionReadFailed) {
		t.Fatalf("errors.Is(err, ErrCriterionReadFailed) = false for %v", err)
	}
	if !errors.Is(err, readErr) {
		t.Fatalf("errors.Is(err, readErr) = false; underlying cause not preserved: %v", err)
	}
	if action.calls != 0 {
		t.Fatalf("protected action calls = %d; want 0", action.calls)
	}
}

// A missing criterion reader is a configuration error, distinct from a Refused
// result and from a read failure, and it keeps the protected-action count at
// zero.
func TestJudgeMissingReaderIsTechnicalError(t *testing.T) {
	action := &countingAction{}
	res, err := run(context.Background(), validBound(), validMaterial(), nil, action)
	if res != nil {
		t.Fatalf("Judge result = %+v; want nil with missing reader", res)
	}
	if err == nil {
		t.Fatal("Judge error = nil; want technical error")
	}
	if !errors.Is(err, ErrCriterionReaderMissing) {
		t.Fatalf("errors.Is(err, ErrCriterionReaderMissing) = false for %v", err)
	}
	if action.calls != 0 {
		t.Fatalf("protected action calls = %d; want 0", action.calls)
	}
}

// The current criterion is re-read on every judgment: after the governing
// criterion is revoked (modelled here as the current criterion becoming
// absent), the next judgment refuses and does not invoke the protected action.
func TestJudgeRejudgesAfterRevocation(t *testing.T) {
	reader := &sequenceReader{criteria: []Criterion{
		validCriterion(),
		{}, // revoked: no current authorization
	}}

	first := &countingAction{}
	res, err := run(context.Background(), validBound(), validMaterial(), reader, first)
	if err != nil {
		t.Fatalf("first Judge error = %v; want nil", err)
	}
	if _, ok := res.(Allowed); !ok {
		t.Fatalf("first Judge = %T; want Allowed", res)
	}
	if first.calls != 1 {
		t.Fatalf("first protected action calls = %d; want 1", first.calls)
	}

	second := &countingAction{}
	res, err = run(context.Background(), validBound(), validMaterial(), reader, second)
	if err != nil {
		t.Fatalf("second Judge error = %v; want nil", err)
	}
	if res != (Refused{Reason: ReasonCriterionMissing}) {
		t.Fatalf("second Judge = %+v; want Refused{CriterionMissing}", res)
	}
	if second.calls != 0 {
		t.Fatalf("second protected action calls = %d; want 0", second.calls)
	}
}
