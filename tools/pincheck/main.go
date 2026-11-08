// Command pincheck fails if any GitHub Actions workflow uses an action that isn't pinned
// to a full commit SHA.
//
// Why: "uses: some/action@v4" runs whatever commit the v4 tag points to *today*. Tags can
// be moved. In March 2026 an attacker force-pushed 76 of 77 tags of aquasecurity/trivy-action
// to a credential stealer (CVE-2026-33634), and every workflow pinned to a tag ran it. A
// 40-character commit SHA can't be moved: changing the code changes the SHA.
//
// Usage: go run ./tools/pincheck .github/workflows
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

// owner/repo, optionally /path/inside/repo, then @ and exactly 40 lowercase hex characters.
var shaPinned = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(/[^@]+)?@[0-9a-f]{40}$`)

// docker://image@sha256:<64 hex>
var digestPinned = regexp.MustCompile(`^docker://[^@]+@sha256:[0-9a-f]{64}$`)

// checkUses returns an error if one `uses:` value isn't pinned.
func checkUses(uses string) error {
	switch {
	case strings.HasPrefix(uses, "./"):
		return nil // an action or workflow in this repo: reviewed with the commit itself
	case strings.HasPrefix(uses, "docker://"):
		if digestPinned.MatchString(uses) {
			return nil
		}
		return fmt.Errorf("docker action %q is not pinned by @sha256 digest", uses)
	case shaPinned.MatchString(uses):
		return nil
	default:
		return fmt.Errorf("%q is not pinned to a full 40-character commit SHA", uses)
	}
}

// The parts of a workflow file that can contain `uses:`.
type workflow struct {
	Jobs map[string]struct {
		Uses  string `yaml:"uses"` // a reusable workflow called as a whole job
		Steps []struct {
			Name string `yaml:"name"`
			Uses string `yaml:"uses"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

// checkFile returns one message per unpinned `uses:` in a workflow file.
func checkFile(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var wf workflow
	if err := yaml.Unmarshal(data, &wf); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(wf.Jobs) == 0 {
		return nil, fmt.Errorf("%s: no jobs found; is this a workflow file?", path)
	}
	var problems []string
	for jobName, job := range wf.Jobs {
		if job.Uses != "" {
			if err := checkUses(job.Uses); err != nil {
				problems = append(problems, fmt.Sprintf("%s: job %s: %v", path, jobName, err))
			}
		}
		for i, step := range job.Steps {
			if step.Uses == "" {
				continue // a `run:` step
			}
			if err := checkUses(step.Uses); err != nil {
				problems = append(problems, fmt.Sprintf("%s: job %s, step %d (%s): %v", path, jobName, i+1, step.Name, err))
			}
		}
	}
	sort.Strings(problems) // map order is random; keep the output stable
	return problems, nil
}

func main() {
	dirs := os.Args[1:]
	if len(dirs) == 0 {
		dirs = []string{".github/workflows"}
	}
	var files []string
	for _, dir := range dirs {
		for _, pattern := range []string{"*.yml", "*.yaml"} {
			matches, _ := filepath.Glob(filepath.Join(dir, pattern))
			files = append(files, matches...)
		}
	}
	if len(files) == 0 {
		fmt.Fprintln(os.Stderr, "pincheck: no workflow files found in", dirs)
		os.Exit(2)
	}
	var all []string
	for _, f := range files {
		problems, err := checkFile(f)
		if err != nil {
			fmt.Fprintln(os.Stderr, "pincheck:", err)
			os.Exit(2)
		}
		all = append(all, problems...)
	}
	if len(all) > 0 {
		for _, p := range all {
			fmt.Println("UNPINNED", p)
		}
		fmt.Printf("pincheck: %d unpinned action(s) in %d file(s)\n", len(all), len(files))
		os.Exit(1)
	}
	fmt.Printf("pincheck: every action in %d workflow file(s) is pinned to a commit SHA\n", len(files))
}
