#!/usr/bin/env bash
# Keyless verification on a real, publicly signed image, since our own image can't be built
# or signed locally. It shows the two halves of what verify-image.yaml does:
#
#   1. distroless, checked against the identity that really signs it  -> verified
#   2. the same image, checked against OUR release-workflow identity    -> rejected
#      ("signed by someone, just not by us" must fail)
#   3. the same image, with the right subject but GitHub as the issuer  -> rejected
#      (the issuer is part of the identity, not decoration)
#
# Needs network (the registry and Sigstore's public-good instance) and bin/cosign.
set -uo pipefail
cd "$(dirname "$0")/.."
export MSYS2_ARG_CONV_EXCL='*' # Git Bash: keep regex backslashes as they are

COSIGN=bin/cosign
# Pinned by digest: the same bytes our Dockerfile uses as its base image.
IMAGE=gcr.io/distroless/static-debian13@sha256:25ac8f0c3b2334a9eb05452266bd4697864a8c8ef0ef71e5e6480d7f92868329
OUR_SUBJECT='^https://github\.com/EsmeAbha/container-supply-chain-security/\.github/workflows/release\.yml@refs/heads/main$'
failed=0

# expect <ok|reject> <description> <cosign verify flags...>
expect() {
  local want=$1 what=$2
  shift 2
  local out
  if out=$("$COSIGN" verify "$IMAGE" "$@" 2>&1 >/dev/null); then got=ok; else got=reject; fi
  if [ "$got" = "$want" ]; then
    echo "PASS  $what -> $got"
  else
    echo "FAIL  $what -> $got, wanted $want"
    failed=1
  fi
  [ "$got" = reject ] && echo "      cosign: $(echo "$out" | grep -m1 -i error)"
}

expect ok "distroless, its real signer (Google, keyless@distroless)" \
  --certificate-oidc-issuer https://accounts.google.com \
  --certificate-identity keyless@distroless.iam.gserviceaccount.com
expect reject "distroless, our release workflow's identity" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp "$OUR_SUBJECT"
expect reject "distroless, right subject, wrong issuer" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity keyless@distroless.iam.gserviceaccount.com
exit $failed
