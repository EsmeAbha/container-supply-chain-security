package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckUses(t *testing.T) {
	sha := "3d3c42e5aac5ba805825da76410c181273ba90b1"
	good := []string{
		"actions/checkout@" + sha,
		"github/codeql-action/init@" + sha, // an action in a subdirectory of a repo
		"octo-org/shared/.github/workflows/build.yml@" + sha,
		"./.github/actions/local",
		"docker://alpine@sha256:" + strings.Repeat("a", 64),
	}
	bad := []string{
		"actions/checkout@v7",                      // a tag: can be moved
		"actions/checkout@v7.0.1",                  // still a tag
		"actions/checkout@main",                    // a branch: moves on every push
		"actions/checkout@" + sha[:7],              // a short SHA: not unique, and GitHub resolves it like a ref
		"actions/checkout@" + strings.ToUpper(sha), // not how git prints SHAs; keep one canonical form
		"actions/checkout",                         // no ref at all
		"docker://alpine:3.22",                     // a docker tag
		"docker://alpine",
	}
	for _, u := range good {
		if err := checkUses(u); err != nil {
			t.Errorf("checkUses(%q) = %v, want nil", u, err)
		}
	}
	for _, u := range bad {
		if err := checkUses(u); err == nil {
			t.Errorf("checkUses(%q) = nil, want an error", u)
		}
	}
}

// The checker must find unpinned actions in steps and in reusable-workflow jobs.
func TestCheckFileFindsUnpinnedActions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "wf.yml")
	wf := `
on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - run: echo hi
      - name: tagged
        uses: docker/login-action@v4
  reuse:
    uses: octo-org/shared/.github/workflows/build.yml@main
`
	if err := os.WriteFile(path, []byte(wf), 0o600); err != nil {
		t.Fatal(err)
	}
	problems, err := checkFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) != 2 {
		t.Fatalf("got %d problems, want 2: %v", len(problems), problems)
	}
	joined := strings.Join(problems, "\n")
	for _, want := range []string{"docker/login-action@v4", "build.yml@main"} {
		if !strings.Contains(joined, want) {
			t.Errorf("problems don't mention %s:\n%s", want, joined)
		}
	}
}

// This repo's own workflows must pass. CI also runs the binary, but this keeps
// `go test ./...` honest on its own.
func TestRepoWorkflowsArePinned(t *testing.T) {
	files, _ := filepath.Glob("../../.github/workflows/*.yml")
	if len(files) == 0 {
		t.Fatal("no workflow files found")
	}
	for _, f := range files {
		problems, err := checkFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range problems {
			t.Error(p)
		}
	}
}
