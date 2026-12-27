package cmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dyokto/mustbreak/internal/fixture"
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
	if len(cases) != 43 || cases[0]["id"] != "MB-01" || cases[42]["id"] != "MB-43" {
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
		{"as", "--issuer", "foo"},
		{"as", "--issuer", "127.0.0.1:5556"},
		{"rs", "--resource", "ftp://127.0.0.1/mcp"},
		{"pdp", "--url", "http://"},
		{"pdp", "--url", "http://127.0.0.1:1", "--report", "/nonexistent/dir/r.md"},
		{"client", "--run", "true", "--login-url", "http://127.0.0.1:1"},
		{"list", "--role", "proxy"},
		{"list", "--case", "MB-99"},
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

// A run in which every case was skipped must not look like a clean one.
func TestFailOnNothingRan(t *testing.T) {
	rs := fixture.NewRS(fixture.NewTokenAS(), fixture.RSVuln{})
	defer rs.Close()
	defer rs.AS.Close()
	args := []string{"rs", "--resource", rs.Resource(), "--case", "MB-03,MB-18"}
	if out, err := execute(args...); err != nil || !strings.Contains(out, "2 skip") {
		t.Fatalf("%v\n%s", err, out)
	}
	if out, err := execute(append(args, "--fail-on", "must")...); !errors.Is(err, errThreshold) || !strings.Contains(out, "was skipped") {
		t.Fatalf("got %v, want the threshold\n%s", err, out)
	}
}

func TestListRole(t *testing.T) {
	out, err := execute("list", "--role", "pdp")
	if err != nil || !strings.HasPrefix(out, "MB-20") || strings.Contains(out, "MB-01") {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestReportFile(t *testing.T) {
	bad := fixture.NewPDP(fixture.PDPVuln{EvaluateIncomplete: true})
	defer bad.Close()
	file := filepath.Join(t.TempDir(), "report.md")
	// Written also when --fail-on trips: that is when it is needed.
	if _, err := execute("pdp", "--url", bad.URL(), "--report", file, "--fail-on", "must"); !errors.Is(err, errThreshold) {
		t.Fatal(err)
	}
	b, err := os.ReadFile(file)
	if err != nil || !strings.Contains(string(b), "#### MB-20") {
		t.Fatalf("%v\n%s", err, b)
	}
}

func TestClientCommandFailureIsShown(t *testing.T) {
	out, err := execute("client", "--listen", "127.0.0.1:0", "--wait", "1ms", "--case", "MB-01", "--run", "echo no such option >&2; exit 3")
	if err != nil || !strings.Contains(out, "exit status 3: no such option") {
		t.Fatalf("%v\n%s", err, out)
	}
}

// A run that never starts leaves the last report alone.
func TestReportKeptOnUsageError(t *testing.T) {
	file := filepath.Join(t.TempDir(), "report.md")
	if err := os.WriteFile(file, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := execute("as", "--report", file); err == nil {
		t.Fatal("no error without an issuer")
	}
	if b, err := os.ReadFile(file); err != nil || string(b) != "old" {
		t.Fatalf("got %q, %v", b, err)
	}
}

// The flag .goreleaser.yml passes must reach the binary.
func TestReleaseVersion(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "mustbreak")
	if out, err := exec.Command("go", "build", "-ldflags", "-X github.com/dyokto/mustbreak/cmd.version=1.2.3", "-o", bin, "..").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	out, err := exec.Command(bin, "--version").CombinedOutput()
	if err != nil || !strings.Contains(string(out), "version 1.2.3") {
		t.Fatalf("got %q, %v", out, err)
	}
}
