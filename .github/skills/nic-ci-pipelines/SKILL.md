---
name: nic-ci-pipelines
description: 'CI/CD pipeline structure, GitHub Actions workflows, reusable workflow patterns, and matrix builds for NIC. Use when working on CI workflows, debugging build failures, adding new workflow steps, modifying build matrices, or understanding the release pipeline.'
---

# NIC CI/CD Pipelines

## Repository Split -- read this first

Workflow files are shared between two repositories, and **every job is gated on `github.repository`**. The same file behaves differently depending on which repo runs it.

| Repository | Owns | Gate string |
| --- | --- | --- |
| `nginx/kubernetes-ingress-internal` | **Release image and binary builds.** Builds all OSS/Plus/NAP variants, stages them plus the Helm chart in the internal registry, signs binaries, uploads tarballs to Azure | `github.repository == 'nginx/kubernetes-ingress-internal'` |
| `nginx/kubernetes-ingress` (public) | **Publishing only.** Pulls prepped images from the internal staging registry and pushes them to every public registry, publishes the Helm chart, certifies UBI images, opens the operator PR, tags and publishes the GitHub release | `github.repository == 'nginx/kubernetes-ingress'` |

Consequences:

- `release-prep.yml` / `release-prep-lts.yml` are **internal-repo only**. They are the only workflows that build release images. Dispatching them on the public repo is a no-op -- every job skips.
- `release-publish.yml` / `release-publish-lts.yml` are **public-repo only**. They never run `docker build`; `oss-release.yml` and `plus-release.yml` copy image manifests with `skopeo` from `source_registry` (default `docker-mgmt-test.nginx.com`) to the public targets.
- The public repo still builds images **for PR/CI testing** (`ci.yml` -> `build-artifacts.yml`) and again on merge (`image-promotion.yml` calls `build-artifacts.yml` with `force: true` before tagging `edge`/`stable`). Both push to the GCR dev registry -- they are test artifacts, not release artifacts.
- A publish failure is retryable on its own -- nothing needs rebuilding because the images already exist in the staging registry.
- **PR CI runs in both repos from the same files.** `ci.yml` and `lint-format.yml` trigger on PRs into the internal embargo branches as well, and their jobs use the dual-repo gate. `embargo/main` (internal default branch), `embargo/release-5.8` and `embargo/release-2026-lts` collect security fixes for `main`, `release-5.8` and `release-2026-lts`; fixes are developed on `embargo/work-*` branches. There are no `mirror-*.yml` copies: the embargo branches carry no CI-specific commits on top of their public counterparts. The internal repo has no `push` trigger, so syncing a base branch into it starts no CI run.

### Dual-repo Variables

Workflows read repository variables instead of branching on `github.repository`, so one file runs correctly in both repos. Both repos define them; the in-file fallbacks are the public values.

| Variable | Public | Internal | Used for |
| --- | --- | --- | --- |
| `vars.RUNNER` | `ubuntu-26.04` | `aw-ubuntu-24.04-amd64` | `runs-on` of every CI job |
| `vars.RELEASE_RUNNER` | `ubuntu-24.04-amd64` | `aw-ubuntu-24.04-amd64` | `runs-on` of release-adjacent jobs (`pull-nap-images.yml`) |
| `vars.TEST_RUNNER_REGISTRY` | `ghcr.io/nginx/kubernetes-ingress` | GCR dev registry | `test-runner` image registry (`build-test-image.yml`, `resolve-test-runner`) |
| `vars.F5_RELEASE_REGISTRY` | -- | set (`<host>/<repo>`) | Push target of `push-f5-registry.yml`; the job fails fast when unset |
| `vars.F5_REPO_HOST` | -- (**must stay unset**, at repo and org level) | set (bare host, no `/artifactory`) | Switches on every Artifactory step in `build-oss.yml`/`build-plus.yml`/`build-base-images.yml`: Vault credentials, F5 registry login, `f5-repo-*` build secrets, leak check. Unset means the public package repos |
| `vars.F5_REPOS` | -- | `remote` or `virtual` | Mirror set used by PR, merge-group, scheduled and release builds, and by manual runs left on the `variable` default; unset means `remote` |
| `vars.F5_REMOTE_<OS>_REPO`, `vars.F5_VIRTUAL_<OS>_REPO` | -- | set | Artifactory repo names, `<OS>` = `ALPINE`, `DEBIAN`, `DEBIAN_SECURITY`, `UBI`, `EPEL`, `FEDORA`. They feed the `F5_<OS>_REPO` build args. A missing one fails authenticated builds with `F5_<OS>_REPO must be set` |
| `vars.IS_PUBLIC` | `true` | `false` | SARIF upload target in `security-scan` (GitHub code scanning vs Azure blob). Compared against an explicit value, so unset uploads nowhere |
| `vars.MIRROR_SYNC_BRANCHES`, `vars.MIRROR_SYNC_REQUEST_ISSUE_NUMBER` | -- | set | `cve-publish.yml` branch mappings and request issue |

**F5 mirror selection** (`remote` vs `virtual` repos):

- `ci.yml`, `build-base-images.yml` and `release-prep*.yml` have an `f5_repos` dispatch input (`variable` default, `remote`, `virtual`). `variable` defers to `vars.F5_REPOS`; `remote`/`virtual` override it for one run, e.g. testing virtual repos without touching the variable other PRs use. Callers resolve it as `inputs.f5_repos != 'variable' && inputs.f5_repos || vars.F5_REPOS` (empty on non-dispatch events, so the variable wins). Set `force: true` as well, or cached base images skip the Dockerfile. In `build-base-images.yml` use `push_images: false` when testing, or the run overwrites the shared base-image tags.
- Build args use `(inputs.f5-repos || vars.F5_REPOS) == 'virtual' && vars.F5_VIRTUAL_<OS>_REPO || vars.F5_REMOTE_<OS>_REPO`. The `|| vars.F5_REPOS` is required: `build-artifacts.yml` always passes `f5-repos` on, even as `""`, and a called workflow's `default` only applies when the caller omits the input, so a default alone never sees the variable. Keep `build-oss.yml` and `build-plus.yml` identical.
- **Public repo and fork PRs never use Artifactory**: every step is gated on `vars.F5_REPO_HOST != ''` (and `inputs.authenticated`), and `f5-repo.sh` exits early without a token. Never set `F5_REPO_HOST` where the public repo can read it.
- Changing the mirror names or `F5_REPOS` affects every open PR, because variables are shared across branches. A branch that predates the `f5-repo.sh` key handling fails on virtual Alpine/Debian repos until it rebases.

### Composite Actions (`.github/actions/`)

| Action | Purpose |
| --- | --- |
| `vault-gcr-login` | Azure Key Vault -> Google OIDC -> `docker login gcr.io` |
| `nginx-pkg-secrets` | Writes `nginx-repo.crt`/`.key` from vault; optionally exports the Plus JWT and Docker Hub credentials |
| `github-app-token` | Mints a GitHub App installation token from a vault-stored app key |
| `azure-blob` | Azure OIDC login + upload a directory to blob storage |
| `security-scan` | Docker Scout scan to SARIF, uploaded per `vars.IS_PUBLIC` |
| `scout-cache` | Seeds the `docker/scout-action` binary once per run as an artifact (`mode: seed`); `security-scan` restores it. Avoids the 60/hour unauthenticated GitHub API limit when a matrix fans out into parallel scans. Artifacts, not the Actions cache, so it does not evict build layers and is not visible to other runs |
| `resolve-test-runner` | Resolves the `test-runner` image and runner label from `vars.TEST_RUNNER_REGISTRY`/`vars.RUNNER` |
| `build-push-retry`, `smoke-tests`, `certify-openshift-image` | Build with retry, smoke tests, OpenShift certification |

The file header of each action documents its contract (inputs, required `permissions`, sparse-checkout paths). Read it before calling the action.

```text
   internal repo                        public repo
   -------------                        -----------
   release-prep.yml                     release-publish.yml
     build-artifacts.yml                  oss-release.yml   (skopeo copy)
     push-prep-images  --> docker-mgmt-test.nginx.com --> GCR / Docker Hub / ECR Public / Quay / GHCR / NGINX Registry
     stage-helm-chart  --> oci://docker-mgmt-test...  --> publish-helm.yml (Helm repo + GHCR)
     push-f5-registry  --> F5 registry (images + chart; non-blocking leaf job)
     binaries (SBOM, Cosign)                            certify-openshift-images (Pyxis)
     azure-upload      --> Azure blob                   operator (dispatch nginx-ingress-helm-operator/sync-chart.yml)
                                                        release-gate -> tag -> release-assets -> github-release
                                                        nkp-catalog (dispatch nkp-catalog-pr.yml)
```

## Workflow Architecture

The CI system uses GitHub Actions with extensive **reusable workflow** composition.

```text
ci.yml (main CI orchestrator)                          [both repos]
  -> checks (format, lint, codegen, CRDs, chart version)
  -> verify-codegen (go mod tidy, make update-crds, make update-codegen, make telemetry-schema -- all must produce no diff)
  -> unit-tests, staticcheck, govulncheck
  -> build-artifacts.yml (reusable)   <- CI/test images only, pushed to GCR dev registry
       -> build-oss.yml (per-variant, matrix)
       -> build-plus.yml (per-variant, matrix)  <- also used for NAP variants
  -> package-tests, helm-tests
  -> setup-smoke.yml (reusable)
  -> smoke / e2e tests

image-promotion.yml (post-merge)                       [public repo]
  -> build-artifacts.yml (force: true)  <- rebuilds test images before promoting
  -> tags images edge/stable
  -> Trivy + DockerScout security scans
  -> publishes edge Helm charts to GHCR
  -> updates GitHub Release draft notes

release-prep.yml (dispatchable Stage 1: Creation)      [INTERNAL repo only]
  -> build-artifacts.yml (reusable)   <- the only release image build
  -> push-prep-images -> stages images in docker-mgmt-test.nginx.com
  -> stage-helm-chart -> stages Helm chart in oci://docker-mgmt-test.nginx.com/nginx-ic/helm
  -> push-f5-registry -> push-f5-registry.yml copies images + chart to vars.F5_RELEASE_REGISTRY (nothing depends on it)
  -> binaries -> generates SBOM (Syft), signs (Cosign), creates tarballs
  -> azure-upload -> uploads signed tarballs to Azure blob storage

release-publish.yml (dispatchable Stage 2: Publish)    [PUBLIC repo only -- no builds]
  -> oss-release.yml (skopeo copy from source_registry: docker-mgmt-test.nginx.com)
  -> plus-release.yml (skopeo copy from source_registry: docker-mgmt-test.nginx.com)
  -> publish-helm.yml (publishes Helm chart to Helm repo & GHCR)
  -> certify-openshift-images (certifies UBI images on OpenShift / Pyxis)
  -> operator -> dispatches nginx-ingress-helm-operator/sync-chart.yml to raise the operator PR
  -> release-gate -> verifies all artifact publications succeed
  -> tag -> creates and pushes the vX.Y.Z git tag
  -> release-assets -> downloads tarballs from Azure and uploads to GitHub release draft
  -> github-release -> closes milestone and publishes the GitHub release draft
  -> nkp-catalog -> dispatches nkp-catalog-pr.yml to raise the NKP Partner Catalog PR
```

### Two-Stage Release Architecture

Release pipelines are split into two independently dispatchable stages that run in **different repositories**:

1. **Stage 1 (Prep / Creation)** (`release-prep.yml` / `release-prep-lts.yml`) -- runs in `nginx/kubernetes-ingress-internal`:
   - Builds binaries and container images (the only place release images are built)
   - Stages container images and Helm charts in the internal test registry (`docker-mgmt-test.nginx.com`)
   - Generates Syft SBOMs, signs artifacts with Cosign, and uploads release tarballs to Azure blob storage
   - Does **not** create git tags, publish public images, or publish the GitHub release
2. **Stage 2 (Publish)** (`release-publish.yml` / `release-publish-lts.yml`) -- runs in `nginx/kubernetes-ingress` (public):
   - Copies prepped images from `docker-mgmt-test.nginx.com` to public registries (GCR, Docker Hub, ECR Public, Quay, GHCR, NGINX Registry)
   - Publishes public Helm charts and certifies UBI images on OpenShift
   - Dispatches `sync-chart.yml` in `nginx/nginx-ingress-helm-operator` to raise the operator PR (requires a non-empty `operator_version` input, otherwise the job skips)
   - Verifies all prerequisites via `release-gate`
   - Creates and pushes the release git tag (`vX.Y.Z` or `<lts_version>`)
   - Downloads signed binaries from Azure blob storage and attaches them to the GitHub release draft
   - Closes the release milestone and publishes the GitHub release
   - `release-publish.yml` only: dispatches `nkp-catalog-pr.yml` to raise the NKP Partner Catalog PR (skipped on `dry_run` or `skip_step: nkp-catalog`)
Because the stages are decoupled and live in separate repos, a transient failure in publishing or external registry sync can be retried directly via `release-publish.yml` without rebuilding any images or binaries.

---

## Key Workflows

### Core CI & Testing

| Workflow | Trigger | Purpose |
| --- | --- | --- |
| `ci.yml` | PR to `main`/`release-*`/`embargo/main`/`embargo/release-*`/`embargo/work-*`, merge_group, workflow_dispatch | Main CI orchestrator: checks + build + test. Images built here are **test** images pushed to the GCR dev registry. `Final CI Results` is the single required check in both repos |
| `lint-format.yml` | PR to `main`/`embargo/main`/`embargo/release-*`/`embargo/work-*`, merge_group | Format (`make format` must leave no diff), golangci-lint (new issues only), Python test-utility unit tests, actionlint plus the image-matrix validator, `helm lint`, markdownlint-cli2. yamllint and the workflow-gating validator are pre-commit hooks, run on PRs by pre-commit.ci |
| `regression.yml` | Daily cron (03:00 UTC), manual dispatch | Multi-K8s-version regression matrix tests |
| `single-image-regression.yml` | Manual dispatch | Runs Python e2e tests on a single image variant and K8s version |
| `build-base-images.yml` | Weekday cron (04:30 UTC), manual (optional `push_images`) | Rebuilds all base images (alpine, debian, ubi) |
| `build-ubi-dependency.yml` | Push to `main` touching `build/dependencies/Dockerfile.ubi10`, manual | Builds the UBI dependency image published to `ghcr.io/nginx/dependencies/nginx-ubi` |
| `image-promotion.yml` | Push to `main`/`release-*`, workflow_call | Rebuilds images via `build-artifacts.yml` (`force: true`), tags `edge`/`stable`, runs security scans, publishes GHCR edge chart |

### Release Workflows

| Workflow | Repo | Trigger | Purpose |
| --- | --- | --- | --- |
| `release-prep.yml` | internal | Manual dispatch | Stage 1: build artifacts, stage images and Helm chart in test registry (`docker-mgmt-test.nginx.com`), sign binaries, upload tarballs to Azure blob storage |
| `push-f5-registry.yml` | internal | Manual dispatch, workflow_call | Copies prepped images (skopeo) and the staged Helm chart from `docker-mgmt-test.nginx.com` to `vars.F5_RELEASE_REGISTRY`. Called by `release-prep*.yml` as a non-blocking leaf job; dispatch it directly to retry. Has no `concurrency` block (a callee sharing the caller's group deadlocks) |
| `release-publish.yml` | public | Manual dispatch | Stage 2: copy staged images to public registries, publish Helm chart, certify UBI images, dispatch operator sync PR, create git tag, upload release assets, close milestone, publish GitHub release, dispatch NKP catalog PR |
| `release-prep-lts.yml` | internal | Manual dispatch | LTS Stage 1: build LTS Plus images & binaries, stage in test registry, sign binaries, upload tarballs to Azure blob storage |
| `release-publish-lts.yml` | public | Manual dispatch | LTS Stage 2: copy staged LTS Plus images to public registries, publish LTS Helm chart (`nginx-ingress-lts`), create git tag, attach release assets, close milestone, publish GitHub release |
| `oss-release.yml` | public | Manual dispatch, workflow_call | Copies OSS images from staging registry to public registries via skopeo (called by `release-publish.yml`) |
| `plus-release.yml` | public | Manual dispatch, workflow_call | Copies Plus/NAP images from staging registry to GCR and NGINX Registry via skopeo (called by `release-publish.yml`) |
| `plus-release-lts.yml` | public | Manual dispatch, workflow_call | Copies LTS Plus images from staging registry to GCR and NGINX Registry (called by `release-publish-lts.yml` and `update-docker-images.yml`) |
| `publish-helm.yml` | both | Manual dispatch, workflow_call | Packages and publishes Helm charts to OCI registries (GHCR, docker-mgmt-test) or the public Helm repo |
| `create-release-branch.yml` | public | Manual dispatch | Creates a new `release-X.Y` branch and bumps versions |
| `release-pr.yml` | public | Manual dispatch | Automates creation of release PRs for version updates and changelogs |
| `version-bump.yml` | public | Manual dispatch | Bumps `IC_VERSION` and `HELM_CHART_VERSION` across the repository |
| `nkp-catalog-pr.yml` | public | Dispatched by `release-publish.yml`, manual dispatch | After a release is published: generates the NKP Partner Catalog bundle, validates it and runs the catalog e2e tests, then opens a PR in `nutanix-cloud-native/nkp-partner-catalog` from the `nginx-bot` fork with a GitHub-signed commit (uses the `nginx-bot-pat` vault secret) |

### Reusable Build Workflows (called via `workflow_call`)

| Workflow | Purpose |
| --- | ------------------------------------------------------------------------------------------------------------------ |
| `build-artifacts.yml` | Orchestrates GoReleaser binary builds + multi-variant image build matrix |
| `build-oss.yml` | Builds a single OSS image variant |
| `build-plus.yml` | Builds a single Plus/NAP image variant (maps `pkg-src-repo`, `pkg-src-waf`, `pkg-src-dos` to docker build args) |
| `build-single-image.yml` | Builds a single image variant on demand (manual dispatch) |
| `build-test-image.yml` | Builds Python e2e test image (`kic-test-image`) |
| `setup-smoke.yml` | Sets up Kind cluster and runs smoke tests |
| `patch-image.yml` | OS-level security patches on existing images |
| `retag-images.yml` | Re-tags images in GCR Dev Registry |

### Security, Compliance & Automation

| Workflow | Trigger | Purpose |
| --- | --- | --- |
| `codeql-analysis.yml` | Push, PR, merge_group | GitHub CodeQL security analysis |
| `cve-publish.yml` | Issue comment (`/request-mirror-sync <target>`, `/approve-mirror-sync`) | **Internal repo only.** Syncs embargoed fixes to the public repo. `/request-mirror-sync` on the request issue opens a permission-track PR (metadata HMAC-signed with `mirror-sync-hmac-key` from the NIC vault, not the GitHub App key); `/approve-mirror-sync` on that PR by a writer applies the patches and opens the public PRs. `issue_comment` workflows run from the default branch (`embargo/main`) only |
| `embargo-sync.yml` | Manual dispatch (`target`: a public branch or `all`) | **Internal repo only.** For each `vars.MIRROR_SYNC_BRANCHES` mapping, pushes `embargo/work-sync-<branch>` (public branch with the embargo branch merged in) and opens a PR into the embargo branch with the `nginx-bot-nic-create-pr-app` token so CI runs. Conflicts open as a draft PR from the bare public branch; resolve on that branch. Skips mappings that are already up to date or still have an open sync PR |
| `scorecards.yml` | Weekly cron (Sun 20:43 UTC), push to `main` | OpenSSF Scorecards security scanning |
| `dependency-review.yml` | PR to `main`/`release-*`, merge_group | GitHub Dependency Review for PRs |
| `certify-ubi-image.yml` | Manual dispatch, called | Red Hat UBI certification for OpenShift (Pyxis) |
| `f5-cla.yml` | PR target, issue comment | CLA Assistant check for PRs |
| `external-pr.yml` | Issue comment | Triggers CI for external contributor PRs after review |
| `cherry-pick.yml` | Issue comment (`/cherry-pick`) | Automated cherry-picking of PRs to release branches |
| `renovate-build.yml` | PR (opened, synchronize) | CI validation for Renovate dependency updates |
| `update-release-draft.yml` | Manual dispatch, push | Automatically updates GitHub Release draft release notes from PRs |
| `labeler.yml` | `pull_request_target` | Applies PR labels from `.github/labeler.yml` config |
| `issues.yaml` | Issue opened | Posts the triage acknowledgement comment |

### Maintenance & Repository Hygiene

| Workflow | Trigger | Purpose |
| --- | --- | --- |
| `update-docker-images.yml` | Weekly cron (Sun 01:00 UTC), manual | Rebuilds / updates Docker images with latest base packages |
| `update-docker-sha.yml` | Manual dispatch | Updates pinned base image digests in Dockerfiles |
| `dockerhub-description.yml` | Push to `main` | Updates description and README on Docker Hub |
| `cache-update.yml` | Manual dispatch | Refreshes Go binary and image build caches |
| `pull-nap-images.yml` | Manual dispatch | Pulls/syncs NAP images from internal registry |
| `stale.yml` | Daily cron (01:30 UTC) | Closes stale issues and PRs |

---

## CI Patterns

### Matrix Builds

Image variants and test configurations are defined in JSON under `.github/data/`:

The `matrix-images-*.json` rows use `build_os` / `image` / `tag_suffix` and are checked by `.github/scripts/validate-image-matrices.sh`. See [docs/developer/image-matrices.md](../../../docs/developer/image-matrices.md) for the schema and the checklist for adding an image.

- `matrix-images-oss.json`: debian, alpine, ubi, chisel-ubuntu (amd64 + arm64)
- `matrix-images-plus.json`: debian-plus, alpine-plus, alpine-plus-fips, ubi-10-plus, chisel-ubuntu-plus, chisel-ubuntu-plus-fips
- `matrix-images-plus-lts.json`: LTS Plus image definitions
- `matrix-images-nap.json`: WAF v4/v5, DoS, UBI 10 (amd64 only). WAF images appear **twice** -- the unsuffixed entry pins nginx-agent v2 and the `-agent` suffixed entry pins v3. DoS images package Agent v3 by default under standard tags (unsuffixed and `-ubi`) and do not have `-agent` variants.
- Ubuntu Chisel rows (`chisel-ubuntu*` build_os) set `target: chisel-goreleaser`, which copies the matching package stage's files into a root filesystem that Chisel cuts from Ubuntu's archives. They are built and smoke-tested in CI but not published yet; the FIPS ones aren't smoke-tested.
- `matrix-smoke-oss.json`, `matrix-smoke-plus.json`, `matrix-smoke-nap.json`: Smoke test matrices
- `matrix-regression.json`: Regression test matrix (K8s version combinations)
- `patch-images.json`, `patch-images-lts.json`: Patch image definitions for `patch-image.yml`

### Caching Strategy

- **Go binaries**: cached by `go_code_md5` hash (computed in `.github/scripts/variables.sh` over all `*.go`, `go.mod`, `go.sum`, `*.tmpl`, `version.txt`)
- **Docker images**: cached by `docker_md5` hash (computed over `build/`, `.github/data/version.txt`, `internal/configs/njs`, `internal/configs/oidc`)
- **Build tags**: `build_tag` (`t-<md5>`) and `stable_tag` (`s-<md5>`) determine image freshness
- Stable images in GCR Dev Registry are checked before rebuilding to prevent redundant Docker builds

### Change Detection & Optimization

- `non_code_only` detection in `variables.sh` identifies PRs touching only docs (`*.md`, `docs/**`, `examples/**`) or repo tooling (`.pre-commit-config.yaml`, `renovate.json`, `.github/ISSUE_TEMPLATE/**`) and skips expensive image builds and integration tests.

### Fork Awareness

- `forked_workflow` variable gates authenticated operations. Forked PRs get local-only builds without secret access.

### Concurrency

- CI workflows use `group: ${{ github.ref_name }}-<suffix>` with `cancel-in-progress: true`.
- Release workflows (`release-prep.yml` and `release-publish.yml`) share `group: ${{ inputs.release_branch }}-release` with `cancel-in-progress: false` to ensure a publish dispatch cannot overtake a prep in flight.
- LTS release workflows (`release-prep-lts.yml` and `release-publish-lts.yml`) share `group: ${{ inputs.release_branch }}-release-lts` with `cancel-in-progress: false`.

### Secrets & Authentication

- Secrets are retrieved from Azure Key Vault via `nginx/ci-self-hosted/.github/actions/get-from-vault` using OIDC / Workload Identity -- not stored directly as GitHub repository secrets.
- Google Cloud authentication uses Workload Identity Federation (`google-github-actions/auth`).

### Version Source of Truth

- `.github/data/version.txt` contains `IC_VERSION` and `HELM_CHART_VERSION`.

### Generated-Artifact Gates

The `verify-codegen` job in `ci.yml` regenerates and then diffs a **specific path** -- it is not a repository-wide check. A PR that edits the source without committing the regenerated output in these paths will not merge:

| Command | Path diffed |
| --- | --- |
| `go mod tidy` | `go.mod`, `go.sum` |
| `make update-crds` | `config/crd/bases`, `config/crd/upstream` |
| `make update-codegen` | `pkg/**` |
| `make telemetry-schema` | `internal/telemetry` |

Gaps to be aware of: `make update-crds` also rewrites `deploy/crds*.yaml` and `docs/crd/`, but neither path is diffed, so stale bundles merge silently. Snapshot golden files are not covered by `verify-codegen` either -- they fail in `unit-tests` instead.

---

## Reproducing a Failed Check Locally

Run the same command the job runs before changing anything, and fix the first failure it shows.

| Failed check | Run locally |
| --- | --- |
| `ci.yml` Verify generated code | `go mod tidy`, `make update-crds`, `make update-codegen`, `make update-helm-schema`, `make telemetry-schema`, each followed by `git diff --exit-code` on the paths in Generated-Artifact Gates and `charts/nginx-ingress/values.schema.json` |
| `ci.yml` Unit Tests | `make secrets && make cover`. CI runs `make cover`, which adds `-race` to what `make test` runs, so a data race can fail CI and pass `make test` |
| `ci.yml` Static Check | `make secrets`, then `staticcheck ./...` at the version pinned in the job |
| `ci.yml` Vulnerability Check | `govulncheck ./...` |
| `ci.yml` Helm Tests | Steps 2 to 4 of the `nic-verify` skill: build, kind, `helm install`, then `curl` through a port-forward |
| `ci.yml` smoke tests | "Running Tests in Kind" in `tests/README.md`, with the marker from the failing row of `.github/data/matrix-smoke-*.json` |
| `lint-format.yml` Format | `make format && git diff --exit-code` |
| `lint-format.yml` Lint | `make lint` |
| `lint-format.yml` Python Test Utils Unit Tests | `PYTHONPATH=tests python -m pytest --noconftest -m utils tests/suite/utils` |
| `lint-format.yml` Actionlint | `actionlint -shellcheck ""`, then `.github/scripts/validate-image-matrices_test.sh` and `.github/scripts/validate-image-matrices.sh` |
| `lint-format.yml` Chart Lint | `helm lint charts/nginx-ingress` |
| `lint-format.yml` Markdown Lint | `markdownlint-cli2 "**/*.md"`. `.markdownlint-cli2.yaml` ignores `.github/**` and `docs/**` |
| `pre-commit.ci - pr` | `pre-commit run --all-files`. pre-commit.ci skips the hooks in the `ci.skip` list of `.pre-commit-config.yaml` |

When the local run passes but CI fails, compare the tool versions the job pins with yours before changing code.

---

## Gotchas

- **Release images are never built in the public repo.** `release-prep*.yml` is gated to `nginx/kubernetes-ingress-internal`; the public repo only copies manifests with skopeo. Never add a `docker build` step to a publish-stage workflow
- **Never** add secrets as GitHub repository secrets -- use Azure Key Vault OIDC flow via `get-from-vault` action
- **Always** pin GitHub Actions to immutable SHA hashes with version comments, not mutable tags
- Matrix JSON files in `.github/data/` must stay in sync with Makefile image targets
- NAP variants are `linux/amd64` only -- do not add `arm64` to NAP matrices
- Renovate manages tool versions via `# renovate:` comments -- do not update manually
- `image-promotion.yml` runs on merge to `main` and `release-*`, not on PR -- don't expect images from PRs
- Release-only workflows and `.github/config/config-*` files must be listed in `.github/scripts/exclude_ci_files.txt`, otherwise they feed `get_actions_md5()` and invalidate `stable_tag`, forcing a full image rebuild
- Target registries for `oss-release.yml`, `plus-release.yml` and `plus-release-lts.yml` are listed in `.github/data/registries.json` (`input` = the boolean that enables it, `login` = which login steps run, `config` = the `copy-images.sh` config). To add a registry: add an entry, add its boolean input, and add login steps gated on `matrix.registry.login`. The image set itself stays in the config file
- `.github/config/config-*` files are shared between `release-publish.yml`, `image-promotion.yml`, `regression.yml` and `update-docker-images.yml`. Never add a `SOURCE_*_IMAGE_PREFIX` override to one -- the other callers read from the dev registry and would break. Override `TARGET_*` only
- Every job in every workflow must be gated as `github.repository == 'nginx/kubernetes-ingress'`, `github.repository == 'nginx/kubernetes-ingress-internal'` (internal-only jobs like prep), or `(github.repository == 'nginx/kubernetes-ingress' || github.repository == 'nginx/kubernetes-ingress-internal')` (CI jobs that run in both), optionally followed by `&& ( ... )` with **all** extra conditions inside one balanced group. `&&` binds tighter than `||`, so an ungrouped chain like `gate && (a) || (b)` parses as `(gate && (a)) || (b)` and would run on a fork. Enforced by `.github/scripts/validate-workflow-gating.sh` (pre-commit + `lint-format.yml`); run it locally after editing any job's `if`
- Adding a job to a shared workflow means picking the right gate string. An internal-repo gate in `release-publish.yml` (or vice versa) silently skips the job forever -- there is no error, just a permanently grey box
- The `operator` job skips silently when `operator_version` is empty. If a release ships without an operator PR, check that input before assuming the dispatch failed
- Events made with `GITHUB_TOKEN` (pushes, tags, publishing a release) never start other workflows; only `workflow_dispatch` and `repository_dispatch` do. That's why `nkp-catalog` dispatches `nkp-catalog-pr.yml` instead of the latter listening for `release: published`
- A job whose `if` contains `always()`, `!cancelled()` or `failure()` runs **even when a `needs` dependency failed**. Such jobs must assert every dependency explicitly (`needs.<job>.result == 'success'`), which is why the release jobs list results one by one
- Asserting a *downstream* job is not enough -- a dependency that failed leaves its dependants `skipped`, and `result == 'skipped'` is usually an accepted arm. Assert the job that actually does the work (e.g. `tag` asserts `release-gate`, `release-assets` asserts `variables`)
- `contains()` is a **substring** match, not a token match. Never gate on a value that is a prefix of another job name: `contains(skip_step, 'prep')` also matches `push-prep-images`, and `contains(skip_step, 'publish')` also matches `publish-helm-chart`
- `release-prep.yml` and `release-publish.yml` share the `<branch>-release` concurrency group so a publish dispatch cannot overtake a prep still writing to the staging registry (likewise for LTS release workflows sharing `<branch>-release-lts`)
- `copy-images.sh` resolves `SOURCE_REGISTRY`/`TARGET_REGISTRY` *after* sourcing `CONFIG_PATH`, so an explicit positional argument beats the config file. Pass the source registry as `$1`; let the config own `TARGET_REGISTRY`
- Jobs that publish externally visible artifacts must fail loudly when there is nothing to publish. `github-release` errors on a missing draft release **before** closing the milestone, so a green run guarantees a published release
