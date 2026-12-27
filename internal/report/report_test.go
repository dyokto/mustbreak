package report

import (
	"bytes"
	"strings"
	"testing"

	"github.com/dyokto/mustbreak/internal/check"
)

func outcome(id string, s check.Status, detail string, evidence ...string) check.Outcome {
	return check.Outcome{Case: check.Case{ID: id, Title: "t", Level: check.MUST, Spec: "RFC 0 §1"}, Result: check.Result{Status: s, Detail: detail, Evidence: evidence}}
}

func TestMarkdown(t *testing.T) {
	md := Markdown(New("1.2.3", check.RoleAS, "https://as.example", []check.Outcome{
		outcome("MB-01", check.Fail, "got <img src=x> | @someone &commat;other", "body: ```\n# not a heading"),
		outcome("MB-02", check.Pass, "fine", "not shown"),
		outcome("MB-03", check.Error, "no answer"),
	}))
	for _, want := range []string{
		"## mustbreak 1.2.3: as `https://as.example`", "3 cases: 1 pass, 1 fail, 0 skip, 1 error",
		"### Failed\n\n#### MB-01 t\n\nRFC 0 §1, MUST.", "### Could not be checked\n\n#### MB-03 t",
		"````text\nbody: ```\n# not a heading\n````", "| pass | MUST | t | fine |",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("missing %q in:\n%s", want, md)
		}
	}
	for _, bad := range []string{"<img", "@someone", "&commat;", "not shown"} {
		if strings.Contains(md, bad) {
			t.Errorf("%q in:\n%s", bad, md)
		}
	}
}

func TestLinesFoldsRepeatedErrors(t *testing.T) {
	var b bytes.Buffer
	p := Lines(&b, false)
	p(outcome("MB-01", check.Error, "connection refused"))
	p(outcome("MB-02", check.Error, "connection refused"))
	p(outcome("MB-03", check.Error, "connection refused", "evidence"))
	if out := b.String(); strings.Count(out, "connection refused") != 2 || !strings.Contains(out, "same as MB-01") {
		t.Fatalf("got:\n%s", out)
	}
}
