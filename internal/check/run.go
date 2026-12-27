package check

import (
	"context"
	"fmt"
	"time"
)

// Outcome is a case and what it found.
type Outcome struct {
	Case   Case
	Result Result
}

// Run runs each case in order. A panic or a case that outlives its time
// limit is an error, never a pass.
func Run(ctx context.Context, cases []Case, t *Target, limit time.Duration, progress func(Outcome)) []Outcome {
	out := make([]Outcome, 0, len(cases))
	for _, c := range cases {
		o := Outcome{Case: c, Result: runOne(ctx, c, t, limit)}
		if o.Result.Status == "" {
			o.Result.Status = Error
			o.Result.Detail = "case returned no status"
		}
		if c.Undecided != "" && (o.Result.Status == Pass || o.Result.Status == Fail) {
			o.Result.Detail = fmt.Sprintf("not asserted (undecided: %s); would %s: %s", c.Undecided, o.Result.Status, o.Result.Detail)
			o.Result.Status = Skip
		}
		out = append(out, o)
		if progress != nil {
			progress(o)
		}
	}
	return out
}

func runOne(ctx context.Context, c Case, t *Target, limit time.Duration) (res Result) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	done := make(chan Result, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- Result{Status: Error, Detail: fmt.Sprintf("case panicked: %v", r)}
			}
		}()
		done <- c.Run(ctx, t)
	}()
	select {
	case res = <-done:
		return res
	case <-ctx.Done():
		// Give the case a moment to stop, so it cannot change shared state
		// (the hostile server's scenario) under the next one.
		select {
		case <-done:
		case <-time.After(10 * time.Second):
		}
		return Result{Status: Error, Detail: fmt.Sprintf("case did not finish within %s", limit)}
	}
}

// Ran reports whether any case at level min or stronger came to a pass or a
// fail. A run in which all of them were skipped vouches for nothing.
func Ran(outs []Outcome, min Level) bool {
	for _, o := range outs {
		if o.Case.Undecided == "" && o.Case.Level.Rank() >= min.Rank() && (o.Result.Status == Pass || o.Result.Status == Fail) {
			return true
		}
	}
	return false
}

// Tripped reports whether outcomes trip --fail-on at level min: a fail, or
// an error that leaves the case unchecked, at that level or stronger. An
// undecided case trips nothing, not even when it is an error: it vouches for
// nothing in the first place.
func Tripped(outs []Outcome, min Level) (failed, unchecked int) {
	for _, o := range outs {
		if o.Case.Undecided != "" || o.Case.Level.Rank() < min.Rank() {
			continue
		}
		switch o.Result.Status {
		case Fail:
			failed++
		case Error:
			unchecked++
		}
	}
	return failed, unchecked
}
