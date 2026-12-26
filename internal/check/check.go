// Package check holds the types every case shares: what a case is, what it
// reports, and the target it runs against.
package check

import (
	"context"
	"fmt"
	"strings"
)

type Role string

const (
	RoleAS     Role = "as"
	RoleRS     Role = "rs"
	RoleClient Role = "client"
	RolePDP    Role = "pdp"
)

// Level is the strongest keyword the cited text uses for the expected
// behaviour. MUST NOT ranks with MUST.
type Level int

const (
	MAY Level = iota
	SHOULD
	MUST
	MUSTNOT
)

func (l Level) String() string {
	switch l {
	case MUSTNOT:
		return "MUST NOT"
	case MUST:
		return "MUST"
	case SHOULD:
		return "SHOULD"
	default:
		return "MAY"
	}
}

// Rank folds MUST NOT into MUST for --fail-on.
func (l Level) Rank() int {
	if l == MUSTNOT {
		return int(MUST)
	}
	return int(l)
}

// ParseFailOn maps a --fail-on value to the lowest level that trips it.
func ParseFailOn(s string) (Level, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "must":
		return MUST, nil
	case "should":
		return SHOULD, nil
	case "any":
		return MAY, nil
	}
	return 0, fmt.Errorf("--fail-on: want must, should or any, got %q", s)
}

type Status string

const (
	Pass  Status = "pass"
	Fail  Status = "fail"
	Skip  Status = "skip"
	Error Status = "error"
)

// Result is what one case found. Evidence lists what was sent and what came
// back, so a fail can be checked by hand.
type Result struct {
	Status   Status   `json:"status"`
	Detail   string   `json:"detail"`
	Evidence []string `json:"evidence,omitempty"`
}

// Case is one independent negative test.
type Case struct {
	ID    string
	Role  Role
	Title string // the attack, in a few words
	Spec  string // spec and section, as in the docs/cases.md table
	Level Level
	// Undecided names the open question the expected refusal waits on, for a
	// case ahead of its spec. Such a case runs and says what it saw, but Run
	// (run.go) reports it as a skip: it is not asserted.
	Undecided string
	Run       func(ctx context.Context, t *Target) Result
}

// Recorder collects evidence while a case runs.
type Recorder struct{ lines []string }

func (r *Recorder) Add(format string, args ...any) {
	r.lines = append(r.lines, fmt.Sprintf(format, args...))
}

func (r *Recorder) Result(s Status, format string, args ...any) Result {
	return Result{Status: s, Detail: fmt.Sprintf(format, args...), Evidence: r.lines}
}

func (r *Recorder) Pass(format string, args ...any) Result { return r.Result(Pass, format, args...) }
func (r *Recorder) Fail(format string, args ...any) Result { return r.Result(Fail, format, args...) }
func (r *Recorder) Skip(format string, args ...any) Result { return r.Result(Skip, format, args...) }
func (r *Recorder) Error(format string, args ...any) Result {
	return r.Result(Error, format, args...)
}
