package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/kanywst/mustbreak/internal/fixture"
)

func execute(args ...string) (string, error) {
	root := NewRootCmd()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	err := root.Execute()
	return out.String(), err
}

func TestListJSON(t *testing.T) {
	out, err := execute("list", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []map[string]string
	if err := json.Unmarshal([]byte(out), &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) != 20 || cases[0]["id"] != "MB-01" || cases[19]["id"] != "MB-20" {
		t.Fatalf("got %d cases: %v", len(cases), cases)
	}
}

func TestUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"as"},
		{"rs"},
		{"pdp"},
		{"pdp", "--url", "http://127.0.0.1:1", "--case", "MB-05"},
		{"pdp", "--url", "http://127.0.0.1:1", "--case", "MB-99"},
		{"pdp", "--url", "http://127.0.0.1:1", "--fail-on", "high"},
	} {
		if _, err := execute(args...); err == nil || errors.Is(err, errThreshold) {
			t.Errorf("%v: got %v, want a usage error", args, err)
		}
	}
}

func TestFailOn(t *testing.T) {
	bad := fixture.NewPDP(fixture.PDPVuln{EvaluateIncomplete: true})
	defer bad.Close()
	good := fixture.NewPDP(fixture.PDPVuln{})
	defer good.Close()

	out, err := execute("pdp", "--url", bad.URL(), "--json", "--fail-on", "must")
	if !errors.Is(err, errThreshold) {
		t.Fatalf("vulnerable PDP: got %v, want the threshold", err)
	}
	var r struct {
		Schema  string         `json:"schema"`
		Summary map[string]int `json:"summary"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil || r.Schema != "mustbreak.results/v1" || r.Summary["fail"] != 1 {
		t.Fatalf("json: %v %+v", err, r)
	}
	if _, err := execute("pdp", "--url", bad.URL()); err != nil {
		t.Fatalf("without --fail-on a fail is not an error: %v", err)
	}
	if out, err := execute("pdp", "--url", good.URL(), "--fail-on", "must", "--case", "mb-20"); err != nil || !strings.Contains(out, "PASS") {
		t.Fatalf("compliant PDP: %v\n%s", err, out)
	}
	// An unreachable target cannot be vouched for.
	if _, err := execute("pdp", "--url", "http://127.0.0.1:1", "--fail-on", "must"); !errors.Is(err, errThreshold) {
		t.Fatalf("unreachable PDP: got %v, want the threshold", err)
	}
}
