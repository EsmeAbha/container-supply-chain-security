#!/usr/bin/env bash
# Proves the tests can fail. A policy test that passes no matter what the policy says is
# worse than none, because it looks like protection.
#
# For each case: copy the policies and tests to a scratch directory, weaken ONE thing,
# check the edit really changed the file, run the suite, and require it to FAIL. The script
# fails if any weakened copy still passes, or if the unmodified suite doesn't pass first.
#
#   hack/tests-can-fail.sh          (needs bin/kyverno and Go; fetches Go modules, then runs offline)
set -uo pipefail
cd "$(dirname "$0")/.."
KYVERNO=${KYVERNO:-bin/kyverno}
ROOT=$PWD
problems=0
PY=python3
"$PY" -c '' 2>/dev/null || PY=python # Windows often only has "python"
# Fetch the Go test's module dependencies first (a no-op when the module cache is warm, as on
# a dev machine; on a fresh CI runner it is not). This is build setup, not part of the suites.
go mod download || { echo "SETUP ERROR: go mod download failed"; exit 1; }
# Then point any network access at a closed port: the suites themselves must not depend on
# the network.
export HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9

fresh_copy() {
  work=$(mktemp -d)
  cp -r "$ROOT/policies" "$ROOT/tests" "$ROOT/go.mod" "$ROOT/go.sum" "$work/"
  (cd "$work" && bash tests/vuln-attestation/make-payloads.sh >/dev/null)
}

# weaken <file> <exact text> <replacement>: edit the copy, and fail loudly if nothing changed
# (a sed that matches nothing would make the case pass for the wrong reason).
weaken() {
  local file=$work/$1
  cp "$file" "$file.orig"
  "$PY" -c '
import sys
path, old, new = sys.argv[1:4]
s = open(path, newline="").read()
open(path, "w", newline="").write(s.replace(old, new, 1))
' "$file" "$2" "$3"
  if cmp -s "$file" "$file.orig"; then
    echo "SETUP ERROR: weakening $1 changed nothing (text not found)"
    problems=$((problems + 1))
    return 1
  fi
  rm "$file.orig"
}

# must_fail <description> <command...>: run the command inside the copy, require non-zero exit
must_fail() {
  local what=$1
  shift
  if (cd "$work" && "$@" >"$work/out.txt" 2>&1); then
    echo "NOT CAUGHT  $what  (the suite still passed)"
    problems=$((problems + 1))
  else
    summary=$(grep -m1 -E 'Test Summary|^--- FAIL' "$work/out.txt" || echo "(failed)")
    echo "caught      $what  ->  $summary"
  fi
  rm -rf "$work"
}

ky() { "$ROOT/$KYVERNO" test tests/ --remove-color; }
gotest() { go test -count=1 ./policies/; }

echo "== baseline: the unmodified suites must pass"
fresh_copy
if (cd "$work" && ky >"$work/out.txt" 2>&1 && gotest >>"$work/out.txt" 2>&1); then
  echo "pass        unmodified policies"
else
  echo "BASELINE FAILED; nothing below would mean anything"; cat "$work/out.txt"; exit 1
fi
rm -rf "$work"

echo "== weaken one thing at a time; each must make a suite fail"
fresh_copy
weaken policies/restrict-image-source.yaml "expression: size(variables.notByDigest) == 0" "expression: 'true'" &&
  must_fail "restrict-image-source no longer requires a digest" ky

fresh_copy
weaken policies/restrict-image-source.yaml "!i.startsWith('ghcr.io/esmeabha/')" "!i.startsWith('ghcr.io/esmeabha')" &&
  must_fail "registry prefix loses its trailing slash (lets in ghcr.io/esmeabhaa)" ky

fresh_copy
weaken policies/pod-hardening.yaml "c.sc.?readOnlyRootFilesystem.orValue(false) == true" "true" &&
  must_fail "pod-hardening no longer requires a read-only root filesystem" ky

fresh_copy
weaken policies/restrict-image-source.yaml "+ object.spec.?initContainers.orValue([]).map(c, c.image)" "" &&
  must_fail "restrict-image-source stops looking at init containers" ky

fresh_copy
weaken policies/exceptions/node-log-agent.yaml "object.metadata.namespace == 'node-logging' &&" "" &&
  must_fail "the PolicyException applies in every namespace" ky

fresh_copy
weaken tests/vuln-attestation/policy.yaml "duration('168h')" "duration('720h')" &&
  must_fail "vulnerability scans may be 30 days old (offline copy)" ky

fresh_copy
weaken policies/verify-image.yaml "refs/heads/main\$'" "refs/heads/main'" &&
  must_fail "signer identity regex loses its \$ anchor" gotest

fresh_copy
weaken policies/verify-image.yaml "duration('168h')" "duration('720h')" &&
  must_fail "verify-image's freshness check drifts from the tested copy" gotest

echo
if [ "$problems" -gt 0 ]; then
  echo "tests-can-fail: $problems problem(s)"
  exit 1
fi
echo "tests-can-fail: every weakened policy was caught"
