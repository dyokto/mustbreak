// Package report prints outcomes as text or JSON. The JSON shape is an API.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/dyokto/mustbreak/internal/check"
)

// Schema names the JSON shape; bump it on a breaking change.
const Schema = "mustbreak.results/v1"

type Report struct {
	Schema  string         `json:"schema"`
	Version string         `json:"version"`
	Role    check.Role     `json:"role"`
	Target  string         `json:"target"`
	Results []JSONResult   `json:"results"`
	Summary map[string]int `json:"summary"`
}

type JSONResult struct {
	ID       string       `json:"id"`
	Role     check.Role   `json:"role"`
	Spec     string       `json:"spec"`
	Level    string       `json:"level"`
	Title    string       `json:"title"`
	Status   check.Status `json:"status"`
	Detail   string       `json:"detail"`
	Evidence []string     `json:"evidence,omitempty"`
	// Undecided is the open spec question of a case that is not asserted.
	Undecided string `json:"undecided,omitempty"`
}

func New(version string, role check.Role, target string, outs []check.Outcome) Report {
	r := Report{
		Schema: Schema, Version: version, Role: role, Target: target,
		Summary: map[string]int{"pass": 0, "fail": 0, "skip": 0, "error": 0},
		Results: []JSONResult{},
	}
	for _, o := range outs {
		r.Summary[string(o.Result.Status)]++
		r.Results = append(r.Results, JSONResult{
			ID: o.Case.ID, Role: o.Case.Role, Spec: o.Case.Spec, Level: o.Case.Level.String(),
			Title: o.Case.Title, Status: o.Result.Status, Detail: o.Result.Detail, Evidence: o.Result.Evidence,
			Undecided: o.Case.Undecided,
		})
	}
	return r
}

func JSON(w io.Writer, r Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// level is the case's level as text. No keyword covers an undecided case yet.
func level(c check.Case) string {
	if c.Undecided != "" {
		return "-"
	}
	return c.Level.String()
}

// Line is one outcome as a text line, printed as each case finishes.
func Line(w io.Writer, o check.Outcome, verbose bool) {
	fmt.Fprintf(w, "%-5s  %s  %-8s  %s\n", strings.ToUpper(string(o.Result.Status)), o.Case.ID, level(o.Case), o.Case.Title)
	fmt.Fprintf(w, "              %s\n", o.Result.Detail)
	if verbose || o.Result.Status == check.Fail || o.Result.Status == check.Error {
		for _, e := range o.Result.Evidence {
			fmt.Fprintf(w, "              - %s\n", e)
		}
	}
}

// Lines prints outcomes as Line does, and says once what several cases in a
// row could not run for.
func Lines(w io.Writer, verbose bool) func(check.Outcome) {
	var prev check.Outcome
	return func(o check.Outcome) {
		same := o.Result.Status == check.Error && prev.Result.Status == check.Error &&
			o.Result.Detail == prev.Result.Detail && len(o.Result.Evidence) == 0
		if same {
			short := o
			short.Result.Detail = "same as " + prev.Case.ID
			Line(w, short, verbose)
			return
		}
		prev = o
		Line(w, o, verbose)
	}
}

// Summary is the closing line of the text report.
func Summary(w io.Writer, r Report) {
	fmt.Fprintf(w, "\n%s: %d pass, %d fail, %d skip, %d error\n",
		count(len(r.Results)), r.Summary["pass"], r.Summary["fail"], r.Summary["skip"], r.Summary["error"])
}

// List prints the case table.
func List(w io.Writer, cases []check.Case) {
	for _, c := range cases {
		fmt.Fprintf(w, "%s  %-6s  %-8s  %s\n       %s\n", c.ID, c.Role, level(c), c.Title, c.Spec)
		if c.Undecided != "" {
			fmt.Fprintf(w, "       not asserted, undecided: %s\n", c.Undecided)
		}
	}
}

type ListEntry struct {
	ID    string     `json:"id"`
	Role  check.Role `json:"role"`
	Spec  string     `json:"spec"`
	Level string     `json:"level"`
	Title string     `json:"title"`
	// Undecided is the open spec question of a case that is not asserted.
	Undecided string `json:"undecided,omitempty"`
}

func ListJSON(w io.Writer, cases []check.Case) error {
	out := make([]ListEntry, 0, len(cases))
	for _, c := range cases {
		out = append(out, ListEntry{ID: c.ID, Role: c.Role, Spec: c.Spec, Level: c.Level.String(), Title: c.Title, Undecided: c.Undecided})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func count(n int) string {
	if n == 1 {
		return "1 case"
	}
	return fmt.Sprintf("%d cases", n)
}
