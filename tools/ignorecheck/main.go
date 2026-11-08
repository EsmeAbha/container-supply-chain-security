// Command ignorecheck validates security/trivyignore.yaml, the list of vulnerabilities we
// have accepted for now.
//
// An ignore file is where a scanner gate quietly dies: someone adds a CVE "for now", and two
// years later nobody knows why it's there. So every entry must have:
//   - an owner (a person or team who answers for it)
//   - a statement (why it's acceptable: not reachable, no fix yet, mitigated by...)
//   - an expiry date, at most 90 days ahead
//
// An expired entry fails the build. Someone has to look at it again and either fix the
// vulnerability, or extend the entry with a new reason.
//
// The file is in Trivy's YAML ignore format (`trivy image --ignorefile`). Unknown fields are
// errors: a typo like `expires_at` instead of `expired_at` would make Trivy ignore the
// CVE forever, because Trivy skips fields it doesn't know.
//
// Usage: go run ./tools/ignorecheck [-today 2026-11-08] security/trivyignore.yaml
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// maxLifetime is how far ahead an entry may expire. Short enough that entries get re-read.
const maxLifetime = 90 * 24 * time.Hour

type entry struct {
	ID        string   `yaml:"id"`
	Paths     []string `yaml:"paths"`
	PURLs     []string `yaml:"purls"`
	Statement string   `yaml:"statement"`
	ExpiredAt string   `yaml:"expired_at"` // Trivy's name for the expiry date (YYYY-MM-DD)
	Owner     string   `yaml:"owner"`      // ours; Trivy ignores it
}

// The four sections Trivy's YAML ignore file can have.
type ignoreFile struct {
	Vulnerabilities   []entry `yaml:"vulnerabilities"`
	Misconfigurations []entry `yaml:"misconfigurations"`
	Secrets           []entry `yaml:"secrets"`
	Licenses          []entry `yaml:"licenses"`
}

// check returns every problem in the file, given today's date.
func check(data []byte, today time.Time) ([]string, error) {
	var f ignoreFile
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true) // unknown fields are errors (see the package comment)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parsing: %w", err)
	}
	today = today.Truncate(24 * time.Hour)

	var problems []string
	sections := map[string][]entry{
		"vulnerabilities":   f.Vulnerabilities,
		"misconfigurations": f.Misconfigurations,
		"secrets":           f.Secrets,
		"licenses":          f.Licenses,
	}
	for _, name := range []string{"vulnerabilities", "misconfigurations", "secrets", "licenses"} {
		for i, e := range sections[name] {
			where := fmt.Sprintf("%s[%d] %s", name, i, e.ID)
			if e.ID == "" {
				problems = append(problems, where+": missing id")
			}
			if strings.TrimSpace(e.Owner) == "" {
				problems = append(problems, where+": missing owner (who answers for this?)")
			}
			if len(strings.TrimSpace(e.Statement)) < 20 {
				problems = append(problems, where+": statement missing or too short; explain why this is acceptable")
			}
			if e.ExpiredAt == "" {
				problems = append(problems, where+": missing expired_at (every accepted risk expires)")
				continue
			}
			exp, err := time.Parse("2006-01-02", e.ExpiredAt)
			if err != nil {
				problems = append(problems, where+": expired_at must be YYYY-MM-DD, got "+e.ExpiredAt)
				continue
			}
			if exp.Before(today) {
				problems = append(problems, fmt.Sprintf("%s: EXPIRED on %s; fix it, or re-review and extend it", where, e.ExpiredAt))
			}
			if exp.Sub(today) > maxLifetime {
				problems = append(problems, fmt.Sprintf("%s: expired_at %s is more than 90 days ahead", where, e.ExpiredAt))
			}
		}
	}
	return problems, nil
}

func main() {
	todayFlag := flag.String("today", "", "date to check against, YYYY-MM-DD (default: today, UTC)")
	flag.Parse()
	path := "security/trivyignore.yaml"
	if flag.NArg() > 0 {
		path = flag.Arg(0)
	}
	today := time.Now().UTC()
	if *todayFlag != "" {
		t, err := time.Parse("2006-01-02", *todayFlag)
		if err != nil {
			fmt.Fprintln(os.Stderr, "ignorecheck: bad -today:", err)
			os.Exit(2)
		}
		today = t
	}
	data, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ignorecheck:", err)
		os.Exit(2)
	}
	problems, err := check(data, today)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ignorecheck: %s: %v\n", path, err)
		os.Exit(1)
	}
	for _, p := range problems {
		fmt.Println("PROBLEM", p)
	}
	if len(problems) > 0 {
		fmt.Printf("ignorecheck: %d problem(s) in %s\n", len(problems), path)
		os.Exit(1)
	}
	fmt.Printf("ignorecheck: %s is valid (every entry has an owner, a reason and a future expiry)\n", path)
}
