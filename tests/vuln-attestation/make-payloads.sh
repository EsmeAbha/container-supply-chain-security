#!/usr/bin/env bash
# Writes one sample vulnerability attestation per test case, timestamped relative to now
# (a fixed date would turn "fresh" into "too old" a week after it was committed).
#
# The shape is what `trivy image --format cosign-vuln` produces, wrapped in the in-toto
# statement that `cosign attest --type vuln` signs. That statement is what Kyverno's
# extractPayload() returns.
set -euo pipefail
cd "$(dirname "$0")"

# ts <relative time>  ->  timestamp in Trivy's format, e.g. ts '-1 day'   (GNU date)
# Trivy writes local time with an offset and 7 fractional digits:
# 2026-11-08T17:41:39.5757454+06:00. Using the same format checks that CEL parses it.
ts() { date -d "$1" +%Y-%m-%dT%H:%M:%S.%7N%:z; }

# write <case dir> <scanFinishedOn> <vulnerabilities JSON array>
write() {
  mkdir -p "$1"
  cat > "$1/payload.json" <<JSON
{
  "_type": "https://in-toto.io/Statement/v0.1",
  "predicateType": "https://cosign.sigstore.dev/attestation/vuln/v1",
  "subject": [{"name": "ghcr.io/esmeabha/container-supply-chain-security",
               "digest": {"sha256": "4f0e8b6c2a9d1e7f3b5c8a0d2e4f6a8b1c3d5e7f9a0b2c4d6e8f0a1b3c5d7e9f"}}],
  "predicate": {
    "invocation": {"parameters": null, "uri": "", "event_id": "", "builder.id": ""},
    "scanner": {
      "uri": "pkg:github/aquasecurity/trivy@0.76.1",
      "version": "0.76.1",
      "db": {"uri": "", "version": ""},
      "result": {
        "SchemaVersion": 2,
        "ArtifactName": "ghcr.io/esmeabha/container-supply-chain-security@sha256:4f0e8b6c2a9d1e7f3b5c8a0d2e4f6a8b1c3d5e7f9a0b2c4d6e8f0a1b3c5d7e9f",
        "ArtifactType": "container_image",
        "Results": [
          {"Target": "ghcr.io/esmeabha/container-supply-chain-security (debian 13.1)", "Class": "os-pkgs", "Type": "debian"},
          {"Target": "hello", "Class": "lang-pkgs", "Type": "gobinary", "Vulnerabilities": $3}
        ]
      }
    },
    "metadata": {"scanStartedOn": "$2", "scanFinishedOn": "$2"}
  }
}
JSON
}

HIGH='[{"VulnerabilityID": "CVE-2026-1111", "PkgName": "stdlib", "InstalledVersion": "v1.27.3", "Severity": "HIGH"}]'
CRIT='[{"VulnerabilityID": "CVE-2026-2222", "PkgName": "stdlib", "InstalledVersion": "v1.27.3", "FixedVersion": "1.27.4", "Severity": "CRITICAL"}]'

write fresh-clean      "$(ts '-1 day')"            '[]'
write fresh-high-only  "$(ts '-1 day')"            "$HIGH"   # HIGH doesn't block admission (the CI gate handles fixable HIGHs)
write six-days-old     "$(ts '-6 days -23 hours')" '[]'
write too-old          "$(ts '-8 days')"           '[]'
write has-critical     "$(ts '-1 hour')"           "$CRIT"
write dated-in-future  "$(ts '+1 day')"            '[]'      # would otherwise stay "fresh" until then
echo "wrote 6 sample attestations"
