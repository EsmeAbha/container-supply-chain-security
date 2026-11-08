#!/usr/bin/env bash
# Downloads pinned versions of the CLI tools into ./bin (gitignored) and refuses to install
# anything whose SHA-256 doesn't match the value written below.
#
#   hack/get-tools.sh                      # all tools
#   hack/get-tools.sh kyverno actionlint   # just these
#
# Where the hashes come from: each project's published checksums file for that release.
# Those checksum files are themselves signed with Sigstore; `hack/verify-tool-signatures.sh`
# re-checks those signatures. Pinning the hash here means a release asset that is replaced
# later (as Trivy's v0.69.4 binary was in March 2026) fails to install instead of running.
#
# Works on Linux x86_64 (CI) and Windows x86_64 under Git Bash (local development).
set -euo pipefail
cd "$(dirname "$0")/.."

KYVERNO_VERSION=1.19.2
COSIGN_VERSION=3.1.4
ACTIONLINT_VERSION=1.7.12
TRIVY_VERSION=0.76.1
SYFT_VERSION=1.55.0

case "$(uname -s)" in
  Linux*) os=linux ;;
  MINGW* | MSYS* | CYGWIN*) os=windows ;;
  *) echo "unsupported OS: $(uname -s)" >&2; exit 1 ;;
esac
[ "$(uname -m)" = x86_64 ] || { echo "unsupported CPU: $(uname -m)" >&2; exit 1; }

# url, sha256 and the binary's name inside the archive, per tool and OS.
asset() {
  local gh=https://github.com
  case "$1-$os" in
    kyverno-linux)      echo "$gh/kyverno/kyverno/releases/download/v$KYVERNO_VERSION/kyverno-cli_v${KYVERNO_VERSION}_linux_x86_64.tar.gz 357eaf1df8bc24ddd5a73979fadeaae6a032e8710f11af264229756e4956bf4a kyverno" ;;
    kyverno-windows)    echo "$gh/kyverno/kyverno/releases/download/v$KYVERNO_VERSION/kyverno-cli_v${KYVERNO_VERSION}_windows_x86_64.zip c787cd56d2c2571e5470b1d070fff851c05d104513fcf5cb1652021bb187a1f6 kyverno.exe" ;;
    cosign-linux)       echo "$gh/sigstore/cosign/releases/download/v$COSIGN_VERSION/cosign-linux-amd64 424e2c97d0b45fd7a6b608a87f090f35633f4c23ece5f092d48bba11aaf4bbfa -" ;;
    cosign-windows)     echo "$gh/sigstore/cosign/releases/download/v$COSIGN_VERSION/cosign-windows-amd64.exe cbe953787074611f1334cbf37dc1cf953995bb8c45398eb4fc7bb781d29c1f2a -" ;;
    actionlint-linux)   echo "$gh/rhysd/actionlint/releases/download/v$ACTIONLINT_VERSION/actionlint_${ACTIONLINT_VERSION}_linux_amd64.tar.gz 8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8 actionlint" ;;
    actionlint-windows) echo "$gh/rhysd/actionlint/releases/download/v$ACTIONLINT_VERSION/actionlint_${ACTIONLINT_VERSION}_windows_amd64.zip 6e7241b51e6817ea6a047693d8e6fed13b31819c9a0dd6c5a726e1592d22f6e9 actionlint.exe" ;;
    trivy-linux)        echo "$gh/aquasecurity/trivy/releases/download/v$TRIVY_VERSION/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz c7cbe3137fb8a48a17574bede3dd6beb16742d1e9772929940fc90082c39d9c0 trivy" ;;
    trivy-windows)      echo "$gh/aquasecurity/trivy/releases/download/v$TRIVY_VERSION/trivy_${TRIVY_VERSION}_windows-64bit.zip 1051f49cb22d5284f43425f72aad9cda63ca12ceb92e7caa06903490c82dc9bf trivy.exe" ;;
    syft-linux)         echo "$gh/anchore/syft/releases/download/v$SYFT_VERSION/syft_${SYFT_VERSION}_linux_amd64.tar.gz bb65249542db5fedeeb4d3f9b018b75e7264dbfbbb10486f044581a92f90490d syft" ;;
    syft-windows)       echo "$gh/anchore/syft/releases/download/v$SYFT_VERSION/syft_${SYFT_VERSION}_windows_amd64.zip ada4c9b93af575f479ce80fce6629897272a2d41f300a14bc49bace020767ca2 syft.exe" ;;
    *) echo "unknown tool: $1" >&2; return 1 ;;
  esac
}

install_tool() {
  local tool=$1 url sha inner
  read -r url sha inner < <(asset "$tool")
  local exe=bin/$tool
  [ "$os" = windows ] && exe=bin/$tool.exe

  # Download into a fresh, empty directory: nothing from the archive lands next to our code.
  local tmp
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' RETURN
  echo "downloading $url"
  curl -sSfL --retry 3 --max-time 600 -o "$tmp/download" "$url"

  # The check that matters. sha256sum -c exits non-zero on any mismatch.
  echo "$sha  $tmp/download" | sha256sum -c --quiet - || {
    echo "CHECKSUM MISMATCH for $tool: refusing to install" >&2
    exit 1
  }

  mkdir -p bin "$tmp/x"
  case "$url" in
    *.tar.gz) tar -xzf "$tmp/download" -C "$tmp/x" "$inner"; mv "$tmp/x/$inner" "$exe" ;;
    *.zip)    unzip -q -o "$tmp/download" "$inner" -d "$tmp/x"; mv "$tmp/x/$inner" "$exe" ;;
    *)        mv "$tmp/download" "$exe" ;; # a bare binary (cosign)
  esac
  chmod +x "$exe"
  echo "installed $exe (sha256 verified)"
}

tools=("$@")
[ ${#tools[@]} -eq 0 ] && tools=(kyverno cosign actionlint trivy syft)
for t in "${tools[@]}"; do install_tool "$t"; done
