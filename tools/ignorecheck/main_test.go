package main

import (
	"os"
	"strings"
	"testing"
	"time"
)

var today = time.Date(2026, 11, 8, 0, 0, 0, 0, time.UTC)

func TestValidEntryPasses(t *testing.T) {
	file := `
vulnerabilities:
  - id: CVE-2026-0001
    owner: esme
    statement: only reachable through the XML parser, which this service never calls
    expired_at: 2026-12-31
`
	problems, err := check([]byte(file), today)
	if err != nil || len(problems) != 0 {
		t.Fatalf("got problems %v, err %v; want none", problems, err)
	}
}

func TestEmptyFilePasses(t *testing.T) {
	for _, file := range []string{"", "# nothing accepted\n", "vulnerabilities: []\n"} {
		problems, err := check([]byte(file), today)
		if err != nil || len(problems) != 0 {
			t.Errorf("%q: got problems %v, err %v; want none", file, problems, err)
		}
	}
}

func TestBadEntriesFail(t *testing.T) {
	cases := map[string]struct{ file, want string }{
		"expired yesterday": {`
vulnerabilities:
  - id: CVE-2026-0002
    owner: esme
    statement: waiting for the upstream fix in the next release
    expired_at: 2026-11-07
`, "EXPIRED on 2026-11-07"},
		"no expiry": {`
vulnerabilities:
  - id: CVE-2026-0003
    owner: esme
    statement: waiting for the upstream fix in the next release
`, "missing expired_at"},
		"expiry too far ahead": {`
vulnerabilities:
  - id: CVE-2026-0004
    owner: esme
    statement: waiting for the upstream fix in the next release
    expired_at: 2027-06-01
`, "more than 90 days ahead"},
		"no reason": {`
vulnerabilities:
  - id: CVE-2026-0005
    owner: esme
    expired_at: 2026-12-01
`, "statement missing or too short"},
		"lazy reason": {`
vulnerabilities:
  - id: CVE-2026-0006
    owner: esme
    statement: false positive
    expired_at: 2026-12-01
`, "statement missing or too short"},
		"no owner": {`
vulnerabilities:
  - id: CVE-2026-0007
    statement: waiting for the upstream fix in the next release
    expired_at: 2026-12-01
`, "missing owner"},
		"bad date": {`
vulnerabilities:
  - id: CVE-2026-0008
    owner: esme
    statement: waiting for the upstream fix in the next release
    expired_at: 12/01/2026
`, "must be YYYY-MM-DD"},
		"secrets section is checked too": {`
secrets:
  - id: generic-api-key
    owner: esme
    statement: a test fixture, not a real key
`, "missing expired_at"},
	}
	for name, c := range cases {
		problems, err := check([]byte(c.file), today)
		if err != nil {
			t.Errorf("%s: unexpected parse error %v", name, err)
			continue
		}
		if !strings.Contains(strings.Join(problems, "\n"), c.want) {
			t.Errorf("%s: problems %v, want one containing %q", name, problems, c.want)
		}
	}
}

// A typo in a field name must be an error. Trivy would skip the unknown field, so
// "expires_at" would silently become "never expires".
func TestTypoInFieldNameIsAnError(t *testing.T) {
	file := `
vulnerabilities:
  - id: CVE-2026-0009
    owner: esme
    statement: waiting for the upstream fix in the next release
    expires_at: 2026-12-01
`
	if _, err := check([]byte(file), today); err == nil || !strings.Contains(err.Error(), "expires_at") {
		t.Fatalf("got err %v, want an error naming expires_at", err)
	}
}

// The file the pipeline actually uses must be valid today. This is the test that fails the
// build when an accepted risk expires.
func TestRepoIgnoreFileIsValidToday(t *testing.T) {
	data, err := os.ReadFile("../../security/trivyignore.yaml")
	if err != nil {
		t.Fatal(err)
	}
	problems, err := check(data, time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range problems {
		t.Error(p)
	}
}
