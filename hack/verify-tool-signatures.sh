#!/usr/bin/env bash
# Where do the hashes in get-tools.sh come from, and why trust them?
#
# For each tool this downloads the release's checksums file and its Sigstore bundle, checks
# the bundle with `cosign verify-blob` against the identity that should have signed it
# (the project's own release workflow), and then checks that the hash pinned in
# get-tools.sh is the one listed in that signed file.
#
# It is the same keyless check the cluster does for our images, applied to our tools.
# Needs network and bin/cosign (hack/get-tools.sh cosign).
#
# cosign itself is the exception: its checksums are signed by the Sigstore project's
# Google identity, and verifying cosign with cosign is circular. The pinned hash for
# cosign is the real check.
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS2_ARG_CONV_EXCL='*' # Git Bash: don't rewrite the regex backslashes as paths

COSIGN=bin/cosign
GH_ISSUER=https://token.actions.githubusercontent.com
gh=https://github.com
# A relative path: with path conversion off, Windows tools can't see /tmp.
tmp=bin/verify-tmp.$$
mkdir -p "$tmp"
trap 'rm -rf "$tmp"' EXIT
failed=0

# check <name> <checksums url> <oidc issuer> <expected signer identity> <case-label:file name>...
check() {
  local name=$1 url=$2 issuer=$3 identity=$4
  shift 4
  curl -sSfL --retry 3 -o "$tmp/$name.txt" "$url"
  curl -sSfL --retry 3 -o "$tmp/$name.bundle" "$url.sigstore.json"
  if "$COSIGN" verify-blob "$tmp/$name.txt" --bundle "$tmp/$name.bundle" \
      --certificate-oidc-issuer "$issuer" --certificate-identity "$identity" >/dev/null 2>&1; then
    echo "OK   $name: checksums file signed by $identity"
  else
    echo "FAIL $name: signature on the checksums file doesn't verify for $identity"
    failed=1
    return
  fi
  for pair in "$@"; do
    local label=${pair%%:*} f=${pair#*:} pinned
    # the hash on get-tools.sh's line for this case label, e.g. "kyverno-linux)"
    pinned=$(grep -E "^ +$label\)" hack/get-tools.sh | grep -oE '[0-9a-f]{64}')
    if grep -q "^$pinned  $f\$" "$tmp/$name.txt"; then
      echo "OK   $name: pinned hash for $f is in the signed file"
    else
      echo "FAIL $name: pinned hash for $f is not in the signed file"
      failed=1
    fi
  done
}

check kyverno "$gh/kyverno/kyverno/releases/download/v1.19.2/checksums.txt" "$GH_ISSUER" \
  "https://github.com/kyverno/kyverno/.github/workflows/release.yaml@refs/tags/v1.19.2" \
  kyverno-linux:kyverno-cli_v1.19.2_linux_x86_64.tar.gz kyverno-windows:kyverno-cli_v1.19.2_windows_x86_64.zip
check trivy "$gh/aquasecurity/trivy/releases/download/v0.76.1/trivy_0.76.1_checksums.txt" "$GH_ISSUER" \
  "https://github.com/aquasecurity/trivy/.github/workflows/reusable-release.yaml@refs/tags/v0.76.1" \
  trivy-linux:trivy_0.76.1_Linux-64bit.tar.gz trivy-windows:trivy_0.76.1_windows-64bit.zip
check syft "$gh/anchore/syft/releases/download/v1.55.0/syft_1.55.0_checksums.txt" "$GH_ISSUER" \
  "https://github.com/anchore/syft/.github/workflows/release.yaml@refs/heads/main" \
  syft-linux:syft_1.55.0_linux_amd64.tar.gz syft-windows:syft_1.55.0_windows_amd64.zip
check cosign "$gh/sigstore/cosign/releases/download/v3.1.4/cosign_checksums.txt" https://accounts.google.com \
  keyless@projectsigstore.iam.gserviceaccount.com \
  cosign-linux:cosign-linux-amd64 cosign-windows:cosign-windows-amd64.exe
# actionlint publishes a checksums file but doesn't sign it, so only the pinned hash protects it.
echo "--   actionlint: checksums file is not signed upstream; relying on the pinned hash"

exit $failed
