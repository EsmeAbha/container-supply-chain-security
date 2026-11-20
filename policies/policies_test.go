// Package policies holds the Kyverno admission policies. This test file checks what
// `kyverno test` can't check offline: the signer identity in verify-image.yaml and the
// structure that makes the policies safe to rely on.
//
// The identity regex is tested with Go's regexp package because Kyverno and cosign match
// subjectRegExp with Go's regexp too, so the results here are the results in the cluster.
package policies

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// load parses a single-document YAML file into a generic map.
func load(t *testing.T, path string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return doc
}

// get walks a path of map keys and list indexes, failing the test if any step is missing.
func get(t *testing.T, v any, path ...any) any {
	t.Helper()
	for _, p := range path {
		switch k := p.(type) {
		case string:
			m, ok := v.(map[string]any)
			if !ok || m[k] == nil {
				t.Fatalf("missing field %v", path)
			}
			v = m[k]
		case int:
			l, ok := v.([]any)
			if !ok || k >= len(l) {
				t.Fatalf("missing index %v", path)
			}
			v = l[k]
		}
	}
	return v
}

func str(t *testing.T, v any, path ...any) string {
	t.Helper()
	s, ok := get(t, v, path...).(string)
	if !ok {
		t.Fatalf("%v is not a string", path)
	}
	return s
}

func list(t *testing.T, v any, path ...any) []any {
	t.Helper()
	l, ok := get(t, v, path...).([]any)
	if !ok {
		t.Fatalf("%v is not a list", path)
	}
	return l
}

// expressions returns the CEL expression of every validation, in order.
func expressions(t *testing.T, policy map[string]any) []string {
	t.Helper()
	var out []string
	for _, v := range list(t, policy, "spec", "validations") {
		out = append(out, str(t, v, "expression"))
	}
	return out
}

var policyFiles = []string{"restrict-image-source.yaml", "pod-hardening.yaml", "verify-image.yaml"}

// Every policy blocks (not just reports), fails closed, explains itself, and covers
// every way a container can be added to a pod.
func TestEveryPolicyEnforcesAndFailsClosed(t *testing.T) {
	for _, f := range policyFiles {
		t.Run(f, func(t *testing.T) {
			raw, _ := os.ReadFile(f)
			if !strings.Contains(string(raw), "WHAT IT STOPS") {
				t.Error("missing the 'WHAT IT STOPS' comment")
			}
			p := load(t, f)
			if a := list(t, p, "spec", "validationActions"); len(a) != 1 || a[0] != "Deny" {
				t.Errorf("validationActions = %v, want [Deny]", a)
			}
			if fp := str(t, p, "spec", "failurePolicy"); fp != "Fail" {
				t.Errorf("failurePolicy = %s, want Fail", fp)
			}
			rules := list(t, p, "spec", "matchConstraints", "resourceRules", 0, "resources")
			for _, want := range []string{"pods", "pods/ephemeralcontainers"} {
				if !slices.Contains(rules, any(want)) {
					t.Errorf("resources %v don't include %s", rules, want)
				}
			}
			// The only namespaces exempted are the cluster's own; adding one must be a deliberate
			// change to this test, not a quiet edit to a policy.
			ns := list(t, p, "spec", "matchConstraints", "namespaceSelector", "matchExpressions")
			if len(ns) != 1 || str(t, ns[0], "operator") != "NotIn" ||
				!slices.Equal(list(t, ns[0], "values"), []any{"kube-system", "kyverno"}) {
				t.Errorf("namespaceSelector = %v, want only NotIn [kube-system, kyverno]", ns)
			}
			ops := list(t, p, "spec", "matchConstraints", "resourceRules", 0, "operations")
			for _, want := range []string{"CREATE", "UPDATE"} {
				if !slices.Contains(ops, any(want)) {
					t.Errorf("operations %v don't include %s", ops, want)
				}
			}
		})
	}
}

// The heart of keyless signing: whose signature counts. Only the release workflow of this
// repo, running on main, with GitHub Actions as the OIDC issuer.
func TestSignerIdentity(t *testing.T) {
	p := load(t, "verify-image.yaml")
	attestors := list(t, p, "spec", "attestors")
	if len(attestors) != 1 {
		t.Fatalf("got %d attestors, want exactly 1 (more would mean more ways to be trusted)", len(attestors))
	}
	identities := list(t, attestors[0], "cosign", "keyless", "identities")
	if len(identities) != 1 {
		t.Fatalf("got %d identities, want exactly 1", len(identities))
	}
	id := identities[0].(map[string]any)
	if id["issuer"] != "https://token.actions.githubusercontent.com" {
		t.Errorf("issuer = %v, want exactly https://token.actions.githubusercontent.com", id["issuer"])
	}
	for _, loose := range []string{"issuerRegExp", "subject", "subjectExpression"} {
		if _, ok := id[loose]; ok {
			t.Errorf("identity sets %s; only issuer + subjectRegExp are expected", loose)
		}
	}

	pattern := str(t, id, "subjectRegExp")
	if !strings.HasPrefix(pattern, "^") || !strings.HasSuffix(pattern, "$") {
		t.Fatalf("subjectRegExp %q must be anchored with ^ and $; regexp matching finds substrings", pattern)
	}
	re := regexp.MustCompile(pattern)

	// The certificate subject GitHub's OIDC token produces for a run of release.yml on main.
	good := "https://github.com/EsmeAbha/container-supply-chain-security/.github/workflows/release.yml@refs/heads/main"
	if !re.MatchString(good) {
		t.Errorf("subjectRegExp doesn't match our own release workflow on main: %s", good)
	}
	bad := map[string]string{
		"another repo's workflow":             "https://github.com/someone/supply-chain-guard/.github/workflows/release.yml@refs/heads/main",
		"a fork":                              "https://github.com/wshuv-o/container-supply-chain-security/.github/workflows/release.yml@refs/heads/main",
		"a repo whose name extends ours":      "https://github.com/EsmeAbha/supply-chain-guard-fork/.github/workflows/release.yml@refs/heads/main",
		"another workflow in our repo":        "https://github.com/EsmeAbha/container-supply-chain-security/.github/workflows/ci.yml@refs/heads/main",
		"a pull request ref":                  "https://github.com/EsmeAbha/container-supply-chain-security/.github/workflows/release.yml@refs/pull/7/merge",
		"a feature branch":                    "https://github.com/EsmeAbha/container-supply-chain-security/.github/workflows/release.yml@refs/heads/feature",
		"a branch named main-something":       "https://github.com/EsmeAbha/container-supply-chain-security/.github/workflows/release.yml@refs/heads/main-evil",
		"a tag":                               "https://github.com/EsmeAbha/container-supply-chain-security/.github/workflows/release.yml@refs/tags/v1.0.0",
		"an unescaped dot":                    "https://github.com/EsmeAbha/container-supply-chain-security/.github/workflows/releaseXyml@refs/heads/main",
		"our subject inside another":          "https://evil.example/?u=https://github.com/EsmeAbha/container-supply-chain-security/.github/workflows/release.yml@refs/heads/main",
		"a reusable workflow in another repo": "https://github.com/someone/tools/.github/workflows/release.yml@refs/heads/main",
		"a lower-case owner":                  "https://github.com/esmeabha/container-supply-chain-security/.github/workflows/release.yml@refs/heads/main",
	}
	for why, subject := range bad {
		if re.MatchString(subject) {
			t.Errorf("subjectRegExp accepts %s: %s", why, subject)
		}
	}

	// The transparency log must be checked. These switches exist for air-gapped installs.
	ctlog := get(t, attestors[0], "cosign", "ctlog").(map[string]any)
	if ctlog["url"] != "https://rekor.sigstore.dev" {
		t.Errorf("ctlog.url = %v, want https://rekor.sigstore.dev", ctlog["url"])
	}
	for _, off := range []string{"insecureIgnoreTlog", "insecureIgnoreSCT"} {
		if ctlog[off] == true {
			t.Errorf("ctlog.%s is true: signatures would be accepted without the transparency log", off)
		}
	}
}

// verify-image only checks images matching its glob; everything else passes it. So the
// glob must be exactly the prefix restrict-image-source allows, or images would slip
// between the two.
func TestVerifyImageCoversEverythingRestrictAllows(t *testing.T) {
	vi := load(t, "verify-image.yaml")
	refs := list(t, vi, "spec", "matchImageReferences")
	if len(refs) != 1 || str(t, refs[0], "glob") != "ghcr.io/esmeabha/*" {
		t.Errorf("matchImageReferences = %v, want exactly [glob: ghcr.io/esmeabha/*]", refs)
	}
	rs := load(t, "restrict-image-source.yaml")
	found := false
	for _, v := range list(t, rs, "spec", "variables") {
		if strings.Contains(str(t, v, "expression"), "startsWith('ghcr.io/esmeabha/')") {
			found = true
		}
	}
	if !found {
		t.Error("restrict-image-source no longer checks startsWith('ghcr.io/esmeabha/'); keep it in step with verify-image's glob")
	}
	// Every container type must be checked for signatures, not just .containers.
	for _, v := range list(t, vi, "spec", "variables") {
		if str(t, v, "name") == "ours" {
			e := str(t, v, "expression")
			for _, k := range []string{"images.containers", "images.initContainers", "images.ephemeralContainers"} {
				if !strings.Contains(e, k) {
					t.Errorf("variables.ours doesn't include %s", k)
				}
			}
		}
	}
}

func TestVerifyImageSettings(t *testing.T) {
	p := load(t, "verify-image.yaml")
	vc := get(t, p, "spec", "validationConfigurations").(map[string]any)
	if vc["required"] != true || vc["verifyDigest"] != true {
		t.Errorf("validationConfigurations = %v, want required and verifyDigest true", vc)
	}
	exprs := strings.Join(expressions(t, p), "\n")
	if !strings.Contains(exprs, "verifyImageSignatures(image, [attestors.releaseWorkflowOnMain])") {
		t.Error("no validation checks the image signature")
	}
	// Each attestation's signature must be verified before its payload is read; otherwise
	// we'd be trusting an unsigned document. (Kyverno also refuses, but don't rely on it.)
	for _, a := range list(t, p, "spec", "attestations") {
		name := str(t, a, "name")
		verify := strings.Index(exprs, "verifyAttestationSignatures(image, attestations."+name+", [attestors.releaseWorkflowOnMain])")
		read := strings.Index(exprs, "extractPayload(image, attestations."+name+")")
		if verify < 0 {
			t.Errorf("attestation %s is never signature-checked", name)
		}
		if read >= 0 && read < verify {
			t.Errorf("attestation %s is read before its signature is checked", name)
		}
	}
	types := map[string]string{}
	for _, a := range list(t, p, "spec", "attestations") {
		types[str(t, a, "name")] = str(t, a, "intoto", "type")
	}
	if types["sbom"] != "https://spdx.dev/Document" || types["vulns"] != "https://cosign.sigstore.dev/attestation/vuln/v1" {
		t.Errorf("attestation types = %v", types)
	}
}

// The freshness and no-critical checks run offline in tests/vuln-attestation against
// sample payloads. That only proves anything if the offline copy is the same CEL.
func TestVulnChecksMatchTheOfflineCopy(t *testing.T) {
	body := regexp.MustCompile(`\.all\(p, (.*)\)$`)
	bodies := func(path string, mustContain string) []string {
		var out []string
		for _, e := range expressions(t, load(t, path)) {
			if !strings.Contains(e, mustContain) {
				continue
			}
			m := body.FindStringSubmatch(e)
			if m == nil {
				t.Fatalf("%s: expression doesn't end in .all(p, ...): %s", path, e)
			}
			out = append(out, m[1])
		}
		return out
	}
	inCluster := bodies("verify-image.yaml", "extractPayload(image, attestations.vulns)")
	offline := bodies("../tests/vuln-attestation/policy.yaml", "[object]")
	if len(inCluster) != 2 {
		t.Fatalf("found %d vulnerability checks in verify-image.yaml, want 2", len(inCluster))
	}
	if !slices.Equal(inCluster, offline) {
		t.Errorf("tests/vuln-attestation/policy.yaml has drifted from verify-image.yaml\n cluster: %q\n offline: %q", inCluster, offline)
	}
}

// Exceptions are the way around every control here, so they get the strictest test.
func TestPolicyExceptionsAreNarrow(t *testing.T) {
	files, _ := filepath.Glob("exceptions/*.yaml")
	if len(files) == 0 {
		t.Skip("no exceptions")
	}
	now := time.Now().UTC()
	for _, f := range files {
		t.Run(f, func(t *testing.T) {
			e := load(t, f)
			if e["kind"] != "PolicyException" {
				t.Fatalf("kind = %v", e["kind"])
			}
			if ns := str(t, e, "metadata", "namespace"); ns != "policy-exceptions" {
				t.Errorf("namespace = %s, want policy-exceptions (the only namespace Kyverno reads exceptions from)", ns)
			}
			for _, ref := range list(t, e, "spec", "policyRefs") {
				if name := str(t, ref, "name"); name != "pod-hardening" {
					t.Errorf("excepts %s; only pod-hardening may have exceptions, never image source or signature checks", name)
				}
			}
			for _, k := range []string{"owner", "reason", "ticket"} {
				if strings.TrimSpace(str(t, e, "spec", "properties", k)) == "" {
					t.Errorf("properties.%s is empty", k)
				}
			}
			exp, err := time.Parse(time.RFC3339, str(t, e, "spec", "expiresAt"))
			if err != nil {
				t.Fatalf("expiresAt: %v", err)
			}
			if exp.Before(now) {
				t.Errorf("expired on %s: remove it, or re-review it and set a new date", exp.Format(time.DateOnly))
			}
			if exp.Sub(now) > 90*24*time.Hour {
				t.Errorf("expiresAt %s is more than 90 days ahead", exp.Format(time.DateOnly))
			}
			conds := list(t, e, "spec", "matchConditions")
			joined := ""
			for _, c := range conds {
				joined += str(t, c, "expression")
			}
			if !strings.Contains(joined, "object.metadata.namespace ==") {
				t.Error("matchConditions don't pin a namespace; an exception must not apply cluster-wide")
			}
			// Waive specific values, not the whole policy.
			if len(list(t, e, "spec", "allowedValues")) == 0 {
				t.Error("no allowedValues: without them the exception skips every hardening rule")
			}
		})
	}
}
