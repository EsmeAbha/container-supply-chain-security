# container-supply-chain-security

**Only images we built, from this repo, from a reviewed commit, with no critical CVEs, should be able to run in the cluster.** Most clusters assume this without checking it. Anyone with a registry push token, a `kubectl run` permission or a moved Git tag can get other code running. This repo enforces the rule with machines at both ends. The CI pipeline signs what it builds and records what it scanned. Kyverno admission policies refuse any pod whose image can't prove both.

The pieces are a tiny Go service, a GitHub Actions pipeline (Buildx → Syft SBOM → Trivy gate → cosign keyless signing and attestations → SLSA provenance), and four Kyverno 1.19 policies with offline tests. There are also checks that every action is SHA-pinned, that every accepted vulnerability expires, and that the tests themselves can fail.

**Status:** the policies and checks are tested locally (results below). The release pipeline has **not run in GitHub Actions yet**, so no image has been signed by it. See [Limits](#limits).

## From commit to pod

```text
 reviewed PR merged to main
        │
        ▼
 ┌─ release.yml ──────────────────────────────────────────────────────────────────────────┐
 │ build   (packages: write, NO id-token)                                                 │
 │   verify distroless base signature ─► docker buildx build ─► push to GHCR ─► digest    │
 │                                                                              │         │
 │ scan    (packages: read only)                                               ▼          │
 │   ignore file valid? ─► Syft: SPDX SBOM ─► Trivy gate: fixable CRITICAL/HIGH = fail    │
 │                                          ─► Trivy record (cosign-vuln JSON)            │
 │                                                                              │         │
 │ sign    (id-token: write)                                                   ▼          │
 │   GitHub OIDC token ─► Fulcio: 10-minute cert naming release.yml@refs/heads/main       │
 │   cosign sign digest │ attest SBOM │ attest scan │ SLSA provenance ─► all in Rekor     │
 │   cosign verify ... as the cluster will                                                │
 └──────────────────────────────────────────────────────────────────────┬─────────────────┘
                                                                        ▼
                ghcr.io/esmeabha/container-supply-chain-security@sha256:…  + signature + 3 attestations
                                                                        │
 kubectl apply / Deployment ─► API server ─► Kyverno admission webhook  │
   restrict-image-source   name is ghcr.io/esmeabha/… and @sha256:…?    │
   verify-image            signature + SBOM + scan, all by release.yml on main?  ◄─┘
                           scan < 7 days old, no CRITICAL?
   pod-hardening           non-root, read-only fs, no caps, no host access?
        │ all yes                                     │ any no
        ▼                                             ▼
       pod runs                                 request denied, with the reason

 daily (schedule): rescan the image on :main ─► new scan attestation if still clean
```

## What it guarantees

| Guarantee | Enforced by | Tested by |
|---|---|---|
| Only images from `ghcr.io/esmeabha/` run, in every container type (containers, init containers, `kubectl debug` ephemeral containers) | `policies/restrict-image-source.yaml` | `tests/admission`: Docker Hub image (what `kubectl run` makes), Docker Hub by digest, look-alike owners `esmeabhaa` and `esmeabha-tools`, bad init container, bad ephemeral container |
| Images are referenced by digest, never by a tag | `restrict-image-source` | `tests/admission`: `tag-instead-of-digest` |
| The image is signed by **this repo's `release.yml` on `main`**, with GitHub Actions as the OIDC issuer | `policies/verify-image.yaml` | `TestSignerIdentity`: one good subject, 12 bad ones (other repo, fork, other workflow, PR ref, branch `main-evil`, tag, unescaped dot, case...). Real signature checks run only in CI and in the cluster (see Limits) |
| The image has a signed SPDX SBOM and a signed scan that is < 7 days old with no CRITICAL | `verify-image` | `tests/vuln-attestation`: 6 sample attestations (fresh, HIGH only, 6 d 23 h, 8 days old, CRITICAL, dated in the future) run through the **same CEL** in Kyverno's engine. `TestVulnChecksMatchTheOfflineCopy` keeps the two copies identical |
| Attestations are signature-checked before their content is read | `verify-image` | `TestVerifyImageSettings` |
| Images outside the glob can't slip between the two image policies | glob `ghcr.io/esmeabha/*` = prefix `ghcr.io/esmeabha/` | `TestVerifyImageCoversEverythingRestrictAllows`. A Docker Hub pod *passes* verify-image (`tests/admission`) and is stopped by restrict-image-source |
| Pods are hardened: runAsNonRoot, no privileged, no privilege escalation, read-only root fs, drop ALL + add none, no hostNetwork / hostPID / hostIPC / hostPath | `policies/pod-hardening.yaml` | `tests/admission`: 8 bad pods, one per rule |
| Policies block and fail closed, for CREATE and UPDATE, and only `kube-system` and `kyverno` are exempt | every policy | `TestEveryPolicyEnforcesAndFailsClosed`; `kube-proxy-in-kube-system` is skipped |
| Exceptions are narrow: one namespace, one app, specific values only, owner + reason + ticket, expire within 90 days, never for image source or signature | `policies/exceptions/`, `deploy/kyverno-values.yaml` | `TestPolicyExceptionsAreNarrow`; `tests/admission`: the excepted pod passes, the same pod privileged / with `/` / in another namespace fails |
| Fixable CRITICAL/HIGH vulnerabilities fail the build, on PRs and on main | `ci.yml` image-scan, `release.yml` scan gate | Runs in Actions only (no Docker locally) |
| Every accepted risk has an owner, a reason and an expiry ≤ 90 days; an expired one fails the build, even with no pushes (daily CI) | `tools/ignorecheck`, `security/trivyignore.yaml` | `tools/ignorecheck/main_test.go`: expired, no expiry, too far ahead, no owner, no reason, bad date, typo `expires_at` |
| Every action is pinned to a full commit SHA | `tools/pincheck` (CI job) | `tools/pincheck/main_test.go`; `TestRepoWorkflowsArePinned` |
| Tool binaries are exactly the published ones | `hack/get-tools.sh` (pinned SHA-256) | A tampered hash is refused (below); `hack/verify-tool-signatures.sh` checks the published checksum files' Sigstore signatures |
| The tests can fail | `hack/tests-can-fail.sh` (CI) | 8 weakened copies, all caught (below) |

## Measured results

Windows 11, Git Bash, Go 1.25.4, Kyverno CLI 1.19.2, cosign 3.1.4, actionlint 1.7.12. Measured 2026-11-08.

**Policy tests, offline.** Network access was pointed at a closed port (`HTTPS_PROXY=http://127.0.0.1:9`) to prove they don't need it:

```text
$ bash tests/vuln-attestation/make-payloads.sh && bin/kyverno test tests/
Loading test  ( tests\admission\kyverno-test.yaml ) ...
Loading test  ( tests\vuln-attestation\dated-in-future\kyverno-test.yaml ) ...
  ... 5 more vuln-attestation cases ...
Test Summary: 30 tests passed and 0 tests failed          (2.4 s)
```

That is 24 admission results (9 for restrict-image-source including the kube-system skip, 9 for pod-hardening, 5 for the exception, 1 for verify-image) and 6 attestation samples.

**The tests can fail:**

```text
$ bash hack/tests-can-fail.sh
== baseline: the unmodified suites must pass
pass        unmodified policies
== weaken one thing at a time; each must make a suite fail
caught      restrict-image-source no longer requires a digest  ->  Test Summary: 29 tests passed and 1 tests failed
caught      registry prefix loses its trailing slash (lets in ghcr.io/esmeabhaa)  ->  Test Summary: 28 tests passed and 2 tests failed
caught      pod-hardening no longer requires a read-only root filesystem  ->  Test Summary: 29 tests passed and 1 tests failed
caught      restrict-image-source stops looking at init containers  ->  Test Summary: 29 tests passed and 1 tests failed
caught      the PolicyException applies in every namespace  ->  Test Summary: 29 tests passed and 1 tests failed
caught      vulnerability scans may be 30 days old (offline copy)  ->  Test Summary: 29 tests passed and 1 tests failed
caught      signer identity regex loses its $ anchor  ->  --- FAIL: TestSignerIdentity (0.00s)
caught      verify-image's freshness check drifts from the tested copy  ->  --- FAIL: TestVulnChecksMatchTheOfflineCopy (0.00s)
tests-can-fail: every weakened policy was caught                                  (41 s)
```

Each edit is checked to have actually changed the file. Otherwise a typo in the script would "pass" for the wrong reason.

**Go tests:** `go test ./...` passes 15 tests (app, both checkers, the policy structure and identity tests).

**Workflow checks:** `actionlint` reports nothing on the 3 workflows. `pincheck` passes on them. Run on the original, unpinned `secret-scan.yml` it fails, as it should:

```text
UNPINNED .../secret-scan.yml: job gitleaks, step 1 (): "actions/checkout@v4" is not pinned to a full 40-character commit SHA
```

**Keyless verification on a real image** (`hack/verify-public-image.sh`). Our image doesn't exist yet, so this uses the distroless base image:

```text
PASS  distroless, its real signer (Google, keyless@distroless) -> ok
PASS  distroless, our release workflow's identity -> reject
      cosign: Error: no matching signatures: none of the expected identities matched what was in the certificate, got subjects [keyless@distroless.iam.gserviceaccount.com] with issuer https://accounts.google.com
PASS  distroless, right subject, wrong issuer -> reject
```

**Tool downloads.** Every binary in `bin/` matched the SHA-256 in its project's published checksums file. With one hex digit changed, `get-tools.sh` refuses (`CHECKSUM MISMATCH for actionlint: refusing to install`). `hack/verify-tool-signatures.sh` verified the Sigstore signatures on the checksum files of Kyverno, Trivy, Syft and cosign. Each was signed by that project's own release identity, and all 8 pinned hashes appear in the signed files. actionlint doesn't sign its checksums, so only the pinned hash protects it.

## Threats, and what stops each one

| Threat | What happens | Stopped by |
|---|---|---|
| Someone runs `kubectl run x --image=nginx` (or any image from anywhere) | Denied: not `ghcr.io/esmeabha/`, not by digest | restrict-image-source |
| **A GHCR push token is stolen** and a backdoored image is pushed as `ghcr.io/esmeabha/container-supply-chain-security` | The image exists but has no signature from `release.yml@refs/heads/main`. A registry token can't produce one: signing needs a GitHub OIDC token from a workflow run on main | verify-image |
| The tag `:v1` or `:main` is moved to other content after review | Deployments use digests; the tag is never trusted | restrict-image-source (digest), verify-image (`verifyDigest`) |
| A look-alike owner: `ghcr.io/esmeabhaa/…`, `ghcr.io/esmeabha-tools/…` | Prefix check includes the slash | restrict-image-source; the "trailing slash" can-fail case |
| A typosquatted or swapped **base image** | The Dockerfile pins distroless by digest, and the build job checks that digest is signed by `keyless@distroless.iam.gserviceaccount.com` before building | release.yml `build` |
| **An action's tag is moved to malicious code**, as happened to 76 of 77 `aquasecurity/trivy-action` tags in March 2026 (CVE-2026-33634) | Actions are pinned to commit SHAs. The scanners are downloaded binaries with pinned hashes, not actions | `pincheck`, `get-tools.sh`, Dependabot with a 7-day cooldown |
| A pull request or fork edits `release.yml` to sign its own image | PRs run `ci.yml` with a read-only token and no `id-token`. A run on any branch other than main gets a certificate saying `refs/heads/<branch>`, which the policy rejects. Forks can't get this repo's identity | `on: push: branches: [main]`, the subject regex |
| A compromised build dependency or Dockerfile step tries to sign something | The build job has no `id-token` permission, so it can push but can't sign | Per-job `permissions` |
| An image with a known, fixable CRITICAL/HIGH CVE | Fails the PR (`ci.yml`) and the release before anything is signed | Trivy gate |
| A new CVE is published after deployment | The daily rescan fails, no fresh attestation is made, and after 7 days new pods of that image are refused | release.yml `schedule`, verify-image freshness |
| An "accepted risk" that nobody revisits | Fails the build on its expiry date, even with no pushes | `ignorecheck`, daily CI |
| A container breakout from a hijacked process | Non-root, no capabilities, read-only root fs, no host namespaces or paths | pod-hardening |
| Someone writes a PolicyException to get around it all | Kyverno only reads exceptions from `policy-exceptions` (RBAC: platform admins). The test only allows `pod-hardening` to be excepted, and only with specific values and an expiry | `deploy/kyverno-values.yaml`, `TestPolicyExceptionsAreNarrow` |
| Kyverno is down or can't reach GHCR | `failurePolicy: Fail`: pods are refused, not waved through | every policy (availability cost: see Limits) |

## Design decisions

**Kyverno's CEL policy types, not `ClusterPolicy`.** `ClusterPolicy` (and its `verifyImages` rule) is deprecated in Kyverno 1.19 and scheduled for removal in 1.20. This repo uses `ValidatingPolicy`, `ImageValidatingPolicy` and `PolicyException` from `policies.kyverno.io/v1`. The expressions are CEL, the same language as Kubernetes ValidatingAdmissionPolicy.

**Two image policies, deliberately overlapping.** An `ImageValidatingPolicy` only checks images that match its glob, so on its own it waves through every image from anywhere else. `restrict-image-source` closes that gap, and a test keeps the glob and the prefix identical.

**Keyless signing.** There is no private key to store, rotate or leak. The signer's identity *is* the workflow: Fulcio puts `https://github.com/EsmeAbha/container-supply-chain-security/.github/workflows/release.yml@refs/heads/main` into a 10-minute certificate, and Rekor records the signature publicly. The policy pins the issuer exactly and the subject with an anchored regex. Without `^…$`, Go's `regexp` finds substrings, so `…@refs/heads/main-evil` would match. That is why `TestSignerIdentity` exists.

**SLSA provenance via `actions/attest-build-provenance`, not `slsa-github-generator`.** The generator's container workflow is a reusable workflow that must be referenced by a version tag, not a commit SHA, because it checks its own ref. That would need an exception to the "every action SHA-pinned" rule. `attest-build-provenance` is one SHA-pinned step and uses the same Sigstore keyless flow. It pushes the provenance next to the image and to GitHub's attestation store (`gh attestation verify oci://ghcr.io/esmeabha/container-supply-chain-security@sha256:… --owner EsmeAbha`). The trade-off: generated in the same workflow as the build, this is SLSA Build L2, not L3. L3 needs the build isolated in a reusable workflow the calling workflow can't influence.

**The scan record is signed, and the policy checks its age.** A scan result is only true on the day it was made. The admission check is "scanned clean by our pipeline within the last 7 days", so an image that stops being rescanned stops being deployable. A scan dated in the future is also rejected. Otherwise a forged date of 2099 would stay "fresh" forever.

**HIGH blocks the build, CRITICAL blocks admission.** The CI gate fails on any CRITICAL or HIGH that has a fix. Admission re-checks only for CRITICAL. The attestation records unfixed HIGHs, and blocking every pod on a HIGH with no available fix would just teach people to add exceptions.

**Exceptions waive values, not policies.** A Kyverno `PolicyException` normally skips the whole policy for matching pods. This one sets `allowedValues: [hostPath:/var/log]`, which the hostPath rule reads, so the log agent still has to be non-root, unprivileged and read-only. The tests show it. `spec.expiresAt` makes Kyverno stop honouring it on its own. Images can never be excepted.

**Tools as checksum-pinned binaries, not marketplace actions.** Trivy, Syft, cosign, Kyverno and actionlint are downloaded by `hack/get-tools.sh`, the same way in CI and on a laptop. That means fewer third-party actions with access to the job's token, and a hash that can't be moved the way the Trivy action tags were.

## Run it

```bash
bash hack/get-tools.sh                       # kyverno, cosign, actionlint, trivy, syft -> ./bin (gitignored), SHA-256 checked
go test ./...                                # app, pincheck, ignorecheck, policy structure + signer identity
bash tests/vuln-attestation/make-payloads.sh # sample attestations, timestamped relative to now
bin/kyverno test tests/                      # 30 offline admission + attestation tests
bash hack/tests-can-fail.sh                  # weaken each control, require a failure
go run ./tools/pincheck .github/workflows
go run ./tools/ignorecheck security/trivyignore.yaml
bin/actionlint

# need network:
bash hack/verify-public-image.sh             # keyless verify of a real signed image, good and bad identity
bash hack/verify-tool-signatures.sh          # Sigstore signatures on the tools' checksum files
```

To use it on a cluster (not done yet): install Kyverno with `deploy/kyverno-values.yaml`, create the `policy-exceptions` namespace, then `kubectl apply -f policies/ -f policies/exceptions/`. Deploy the service by digest.

**Settings the code can't enforce.** The identity check means "built from main". It only means "reviewed" if main is protected. That needs: a pull request with an approving review for every change, required status checks (`ci`), no force pushes, and no bypass for admins. It also needs `create` on `policyexceptions` in `policy-exceptions` limited to platform admins.

## Repository layout

| Path | |
|---|---|
| `app/` | The sample Go HTTP service (stdlib only) and its test |
| `Dockerfile` | Static build on `golang:1.27.3` → `distroless/static-debian13:nonroot`, both pinned by digest |
| `.github/workflows/release.yml` | Build → SBOM → scan gate → sign → attest → provenance → self-verify; daily rescan |
| `.github/workflows/ci.yml` | Go tests, kyverno tests, can-fail, pin check, ignore-file check, actionlint, PR image scan |
| `.github/workflows/secret-scan.yml` | gitleaks over the whole history (copied from doc-extraction-evals, then SHA-pinned) |
| `.github/dependabot.yml` | Actions, Go modules and Docker base images, weekly, 7-day cooldown |
| `policies/` | The three policies, the exception, and `policies_test.go` |
| `tests/admission/` | Fixture pods and expected results for `kyverno test` |
| `tests/vuln-attestation/` | The vulnerability checks in JSON mode, the sample-attestation generator and six cases |
| `tools/pincheck`, `tools/ignorecheck` | The two checkers and their tests |
| `security/trivyignore.yaml` | Accepted risks (currently none) |
| `hack/` | Tool download, can-fail script, signature demos |
| `deploy/kyverno-values.yaml` | Helm values: exception namespace, 3 admission replicas |

## Limits

- **The release pipeline has not run in GitHub Actions yet.** There is no Docker on the development machine, so no image has been built, pushed, scanned, signed or attested. `release.yml` passes actionlint and the pin check. The trivy, syft and cosign flags it uses were checked against those tools' `--help`, and the shape of Trivy's `cosign-vuln` output (which the freshness and CRITICAL checks read) was checked with a local `trivy fs` run; the sample attestations use its exact timestamp format. The first real run is the next step, and it is where any mistake in it will show.
- **Signature and attestation checks can't be tested offline.** `kyverno test` needs the registry and Sigstore for `verifyImageSignatures` (offline it errors with `GET https://ghcr.io/token…: DENIED`). What is tested offline instead: the identity regex in Go (Kyverno and cosign match with Go's `regexp` as well), the policy's structure, that it compiles in Kyverno's real engine, and the vulnerability checks' CEL on sample payloads. What is *not* tested anywhere yet: Kyverno verifying an image signed by this pipeline, end to end. cosign 3 stores signatures in the Sigstore bundle format; Kyverno 1.19 has code for that format, but this pairing is unverified here. The test that closes the gap is a kind cluster in CI, after the first release run, deploying one signed and one unsigned digest.
- **Which scan attestation does Kyverno read?** The daily rescan adds a new vulnerability attestation each day. If Kyverno's `extractPayload` picks an old one rather than the newest, the freshness check will start refusing a healthy image after 7 days. Not verified. Pruning old attestations, or checking all of them, may be needed.
- **Sigstore availability.** Signing needs Fulcio and Rekor; if either is down, the release fails (safe, but no deploys of new code). Admission needs GHCR to fetch signatures and attestations, plus Sigstore's trust root, which is cached. In the local `cosign verify`, the Rekor inclusion was checked offline from the signed timestamp in the bundle, without calling Rekor. Whether Kyverno ever calls Rekor at admission I haven't checked. With `failurePolicy: Fail`, a GHCR outage means new pods of our images are refused.
- **Admission latency.** Each new pod with our images costs registry round trips for one signature and two attestations, per image, inside a webhook with a 15 s timeout. Kyverno can cache verification results, but I haven't measured the cold or the cached latency, or checked how the cache behaves for `ImageValidatingPolicy`. That needs a real cluster.
- **Admission only.** Running pods are not evicted when their scan goes stale or a policy changes. Kyverno's background scan reports them in PolicyReports, and acting on those reports is not automated. Nodes still pull by digest, so a pod's image can't change underneath it.
- **A trusted pipeline can still ship bad code.** A malicious dependency that no scanner knows about is built, scanned "clean", signed and admitted. Signing proves *where* an image came from, not that it is safe. The SBOM and provenance make it fast to find every affected digest afterwards. `go.sum` and the Go checksum database make sure the same module version always has the same content. A compromised Syft or Trivy in the scan job can't sign or push, but it could write a false clean report that the sign job would then attest.
- **Provenance isn't checked at admission.** It is produced and pushed next to the image, but `verify-image` doesn't require it yet. That would be the next attestation to add. It is also SLSA Build L2, not L3 (see Design decisions).
- **The tools in `hack/get-tools.sh` aren't updated by Dependabot.** Their versions and hashes are bumped by hand (or by a Renovate regex manager, not set up). Dependabot covers actions, Go modules and the Dockerfile's base images.
- **`pincheck` only checks `uses:`.** A `docker run some/image:tag` inside a `run:` script isn't caught. The gitleaks image in `secret-scan.yml` is pinned by digest by hand.
- **actionlint ran locally without shellcheck,** so the shell inside `run:` blocks was not linted on this machine. GitHub's Ubuntu runners ship shellcheck, so CI's actionlint run will lint it.
- **Pods only, no autogen.** The policies match Pods, which every controller creates, so nothing gets around them. But a bad Deployment is accepted and its ReplicaSet then fails to create pods, which is a later and less obvious error than rejecting the Deployment. Kyverno's `autogen` for pod controllers would add that.
- **The identity is tied to the repo's name.** If the repo were renamed or the account deleted and re-registered by someone else, the subject string could be reused. Fulcio certificates also carry the numeric repository ID, which can't be reused. Pinning that through the attestor's `additionalExtensions` should close this; I haven't checked that Kyverno supports that field there.
