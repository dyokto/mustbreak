package profile

import (
	"os"
	"regexp"
	"testing"
)

// The profile in the README must parse; KnownFields catches a renamed key.
func TestREADMEProfileParses(t *testing.T) {
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile("(?s)### Profile.*?```yaml\n(.*?)```").FindSubmatch(b)
	if m == nil {
		t.Fatal("no profile example in the README")
	}
	p, err := Parse(m[1])
	if err != nil {
		t.Fatal(err)
	}
	if p.Issuer == "" || p.RS.Upstream == nil || p.PDP.URL == "" {
		t.Fatalf("example parsed to %+v", p)
	}
}

func TestEmptyProfile(t *testing.T) {
	if _, err := Parse(nil); err != nil {
		t.Fatal(err)
	}
	if _, err := Parse([]byte("isuer: x\n")); err == nil {
		t.Fatal("a misspelt key must be an error")
	}
}
