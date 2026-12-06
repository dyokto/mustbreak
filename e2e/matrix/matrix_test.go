package main

import (
	"os"
	"path/filepath"
	"testing"
)

// The SVGs in docs/img must be what the expect files draw: a changed expect
// file needs `go run ./e2e/matrix` in the same change.
func TestSVGsMatchExpectFiles(t *testing.T) {
	root := filepath.Join("..", "..")
	files, err := generate(filepath.Join(root, "e2e", "expect"), filepath.Join(root, "docs", "img"))
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range files {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%v; run go run ./e2e/matrix", err)
		}
		if string(got) != want {
			t.Errorf("%s is out of date; run go run ./e2e/matrix", path)
		}
	}
}
