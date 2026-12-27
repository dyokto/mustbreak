package check

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// A case that overruns is an error, and the runner waits for it to stop
// before starting the next one.
func TestRunWaitsForTimedOutCase(t *testing.T) {
	var running atomic.Int32
	slow := Case{ID: "slow", Run: func(ctx context.Context, _ *Target) Result {
		running.Add(1)
		defer running.Add(-1)
		<-ctx.Done()
		time.Sleep(100 * time.Millisecond)
		return Result{Status: Pass}
	}}
	next := Case{ID: "next", Run: func(context.Context, *Target) Result {
		if running.Load() != 0 {
			return Result{Status: Fail, Detail: "previous case still running"}
		}
		return Result{Status: Pass}
	}}
	panics := Case{ID: "panics", Run: func(context.Context, *Target) Result { panic("boom") }}
	empty := Case{ID: "empty", Run: func(context.Context, *Target) Result { return Result{} }}
	outs := Run(context.Background(), []Case{slow, next, panics, empty}, &Target{}, 50*time.Millisecond, nil)
	want := []Status{Error, Pass, Error, Error}
	for i, o := range outs {
		if o.Result.Status != want[i] {
			t.Errorf("%s: %s (%s), want %s", o.Case.ID, o.Result.Status, o.Result.Detail, want[i])
		}
	}
}

func TestTripped(t *testing.T) {
	outs := []Outcome{
		{Case{Level: MAY}, Result{Status: Fail}},
		{Case{Level: SHOULD}, Result{Status: Error}},
		{Case{Level: MUSTNOT}, Result{Status: Pass}},
	}
	if f, u := Tripped(outs, MUST); f != 0 || u != 0 {
		t.Fatalf("must: %d %d", f, u)
	}
	if f, u := Tripped(outs, SHOULD); f != 0 || u != 1 {
		t.Fatalf("should: %d %d", f, u)
	}
	if f, u := Tripped(outs, MAY); f != 1 || u != 1 {
		t.Fatalf("any: %d %d", f, u)
	}
}

func TestRunDoesNotAssertUndecided(t *testing.T) {
	var cases []Case
	for _, s := range []Status{Pass, Fail, Error, Skip} {
		cases = append(cases, Case{ID: string(s), Level: MUST, Undecided: "example/spec#1", Run: func(context.Context, *Target) Result {
			return Result{Status: s, Detail: "seen", Evidence: []string{"line"}}
		}})
	}
	outs := Run(context.Background(), cases, &Target{}, time.Second, nil)
	for i, want := range []Status{Skip, Skip, Error, Skip} {
		if outs[i].Result.Status != want {
			t.Errorf("%s: got %s, want %s", cases[i].ID, outs[i].Result.Status, want)
		}
	}
	if d := outs[1].Result.Detail; d != "not asserted (undecided: example/spec#1); would fail: seen" {
		t.Errorf("detail %q", d)
	}
	if failed, unchecked := Tripped(outs, MAY); failed+unchecked != 0 {
		t.Error("an undecided case tripped --fail-on")
	}
}

func TestRan(t *testing.T) {
	out := func(l Level, s Status) Outcome { return Outcome{Case: Case{Level: l}, Result: Result{Status: s}} }
	for _, tt := range []struct {
		name string
		outs []Outcome
		min  Level
		want bool
	}{
		{"all skipped", []Outcome{out(MUST, Skip), out(SHOULD, Skip)}, SHOULD, false},
		{"MUST ran, should asked", []Outcome{out(MUST, Pass), out(SHOULD, Skip)}, SHOULD, true},
		{"only SHOULD ran, must asked", []Outcome{out(MUST, Skip), out(SHOULD, Pass)}, MUST, false},
	} {
		if got := Ran(tt.outs, tt.min); got != tt.want {
			t.Errorf("%s: %v", tt.name, got)
		}
	}
}
