---
name: nic-ci-pipelines
description: 'CI/CD pipeline structure, GitHub Actions workflows, reusable workflow patterns, and matrix builds for NIC. Use when working on CI workflows, debugging build failures, adding new workflow steps, modifying build matrices, or understanding the release pipeline.'
---

# NIC CI/CD Pipelines

## Workflow Architecture

The CI system uses GitHub Actions with extensive **reusable workflow** composition.

```text
ci.yml (main CI orchestrator)
  -> checks (format, lint, codegen, CRDs, chart version)
  -> unit-tests, staticcheck, govulncheck
  -> build-artifacts.yml (reusable)
       -> build-oss.yml (per-variant, matrix)
       -> build-plus.yml (per-variant, matrix)  <- also used for NAP variants
  -> package-tests, helm-tests
  -> setup-smoke.yml (reusable)
  -> smoke / e2e tests

image-promotion.yml (post-merge)
  -> builds images, tags edge/stable
  -> Trivy + DockerScout security scans
  -> publishes edge Helm charts to GHCR
  -> updates GitHub Release draft notes

release-prep.yml (dispatchable Stage 1: Creation)
  -> build-artifacts.yml (reusable)
  -> push-prep-images -> stages images in docker-mgmt-test.nginx.com
  -> stage-helm-chart -> stages Helm chart in oci://docker-mgmt-test.nginx.com/nginx-ic/helm
  -> binaries -> generates SBOM (Syft), signs (Cosign), creates tarballs
  -> azure-upload -> uploads signed tarballs to Azure blob storage

release-prep-lts.yml (dispatchable LTS Stage 1: Creation)
  -> build-artifacts.yml (reusable)
  -> push-prep-images -> stages images in docker-mgmt-test.nginx.com
  -> stage-helm-chart -> stages Helm chart in oci://docker-mgmt-test.nginx.com/nginx-ic/lts/helm
  -> push-f5-registry -> push-f5-registry.yml copies images + chart to vars.F5_RELEASE_REGISTRY (nothing depends on it)
  -> binaries -> generates SBOM (Syft), signs (Cosign), creates tarballs
  -> azure-upload -> uploads signed tarballs to Azure blob storage

release-publish.yml (dispatchable Stage 2: Publish)
  -> oss-release.yml (source_registry: docker-mgmt-test.nginx.com)
  -> plus-release.yml (source_registry: docker-mgmt-test.nginx.com)
  -> publish-helm.yml (publishes Helm chart to Helm repo & GHCR)
  -> certify-openshift-images (certifies UBI images on OpenShift / Pyxis)
  -> operator -> triggers nginx-ingress-helm-operator sync
  -> release-gate -> verifies all artifact publications succeed
  -> tag -> creates and pushes the vX.Y.Z git tag
  -> release-assets -> downloads tarballs from Azure and uploads to GitHub release draft
  -> github-release -> closes milestone and publishes the GitHub release draft
```

### Two-Stage Release Architecture

Release pipelines are split into two independently dispatchable stages:

1. **Stage 1 (Prep / Creation)** (`release-prep.yml` / `release-prep-lts.yml`):
   - Builds binaries and container images
   - Stages container images and Helm charts in the internal test registry (`docker-mgmt-test.nginx.com`)
   - Generates Syft SBOMs, signs artifacts with Cosign, and uploads release tarballs to Azure blob storage
   - Does **not** create git tags, publish public images, or publish the GitHub release
2. **Stage 2 (Publish)** (`release-publish.yml` / `release-publish-lts.yml`):
   - Copies prepped images from `docker-mgmt-test.nginx.com` to public registries (GCR, Docker Hub, ECR Public, Quay, GHCR, NGINX Registry)
   - Publishes public Helm charts and certifies UBI images on OpenShift
   - Verifies all prerequisites via `release-gate`
   - Creates and pushes the release git tag (`vX.Y.Z` or `<lts_version>`)
   - Downloads signed binaries from Azure blob storage and attaches them to the GitHub release draft
   - Closes the release milestone and publishes the GitHub release

Because the stages are decoupled, a transient failure in publishing or external registry sync can be retried directly via `release-publish.yml` without rebuilding any images or binaries.

---

## Key Workflows

### Core CI & Testing

| Workflow | Trigger | Purpose |
| --- | --- | --- |
| `ci.yml` | PR to `main`/`release-*`, merge_group, workflow_dispatch | Main CI orchestrator: checks + build + test |
| `lint-format.yml` | PR to `main`/`release-*`, merge_group | Format & lint checks (gofumpt, goimports, golangci-lint, actionlint, markdownlint, yamllint) |
| `regression.yml` | Daily cron (03:00 UTC), manual dispatch | Multi-K8s-version regression matrix tests |
| `single-image-regression.yml` | Manual dispatch | Runs Python e2e tests on a single image variant and K8s version |
| `build-base-images.yml` | Weekday cron (04:30 UTC), manual (optional `push_images`) | Rebuilds all base images (alpine, debian, ubi) |
| `build-ubi-dependency.yml` | Push to `main` touching `build/dependencies/Dockerfile.ubi10`, manual | Builds the UBI dependency image published to `ghcr.io/nginx/dependencies/nginx-ubi` |
| `image-promotion.yml` | Push to `main`/`release-*`, workflow_call | Rebuilds images via `build-artifacts.yml` (`force: true`), tags `edge`/`stable`, runs security scans, publishes GHCR edge chart |

### Release Workflows

| Workflow | Trigger | Purpose |
| --- | --- | --- |
| `release-prep.yml` | Manual dispatch | Stage 1: build artifacts, stage images and Helm chart in test registry (`docker-mgmt-test.nginx.com`), sign binaries, upload tarballs to Azure blob storage |
| `release-publish.yml` | Manual dispatch | Stage 2: copy staged images to public registries, publish Helm chart, certify UBI images, sync operator, create git tag, upload release assets to GitHub release draft, close milestone, publish GitHub release |
| `release-prep-lts.yml` | Manual dispatch | LTS Stage 1: build LTS Plus images & binaries, stage in test registry, sign binaries, upload tarballs to Azure blob storage |
| `push-f5-registry.yml` | Manual dispatch, workflow_call | Copies prepped images (skopeo) and the staged Helm chart from `docker-mgmt-test.nginx.com` to `vars.F5_RELEASE_REGISTRY`. Called by `release-prep-lts.yml` as a non-blocking leaf job; dispatch it directly to retry. Has no `concurrency` block (a callee sharing the caller's group deadlocks) |
| `release-publish-lts.yml` | Manual dispatch | LTS Stage 2: copy staged LTS Plus images to public registries, publish LTS Helm chart (`nginx-ingress-lts`), create git tag, attach release assets, close milestone, publish GitHub release |
| `oss-release.yml` | Manual dispatch, workflow_call | Copies OSS images from staging registry to public registries via skopeo (called by `release-publish.yml`) |
| `plus-release.yml` | Manual dispatch, workflow_call | Copies Plus/NAP images from staging registry to GCR and NGINX Registry via skopeo (called by `release-publish.yml`) |
| `plus-release-lts.yml` | Manual dispatch, workflow_call | Copies LTS Plus images from staging registry to GCR and NGINX Registry (called by `release-publish-lts.yml` and `update-docker-images.yml`) |
| `publish-helm.yml` | Manual dispatch, workflow_call | Packages and publishes Helm charts to OCI registries (GHCR, docker-mgmt-test) or Helm repo |
| `create-release-branch.yml` | Manual dispatch | Creates a new `release-X.Y` branch and bumps versions |
| `release-pr.yml` | Manual dispatch | Automates creation of release PRs for version updates and changelogs |
| `version-bump.yml` | Manual dispatch | Bumps `IC_VERSION` and `HELM_CHART_VERSION` across the repository |

### Reusable Build Workflows (called via `workflow_call`)

| Workflow | Purpose |
| --- | --- |
| `build-artifacts.yml` | Orchestrates GoReleaser binary builds + multi-variant image build matrix |
| `build-oss.yml` | Builds a single OSS image variant |
| `build-plus.yml` | Builds a single Plus/NAP image variant |
| `build-single-image.yml` | Builds a single image variant on demand (manual dispatch) |
| `build-test-image.yml` | Builds Python e2e test image (`kic-test-image`) |
| `setup-smoke.yml` | Sets up Kind cluster and runs smoke tests |
| `patch-image.yml` | OS-level security patches on existing images |
| `retag-images.yml` | Re-tags images in GCR Dev Registry |

### Security, Compliance & Automation

| Workflow | Trigger | Purpose |
| --- | --- | --- |
| `codeql-analysis.yml` | Push, PR, merge_group | GitHub CodeQL security analysis |
| `scorecards.yml` | Weekly cron (Sun 20:43 UTC), push to `main` | OpenSSF Scorecards security scanning |
| `dependency-review.yml` | PR to `main`/`release-*`, merge_group | GitHub Dependency Review for PRs |
| `certify-ubi-image.yml` | Manual dispatch, called | Red Hat UBI certification for OpenShift (Pyxis) |
| `f5-cla.yml` | PR target, issue comment | CLA Assistant check for PRs |
| `external-pr.yml` | Issue comment | Triggers CI for external contributor PRs after review |
| `cherry-pick.yml` | Issue comment (`/cherry-pick`) | Automated cherry-picking of PRs to release branches |
| `renovate-build.yml` | PR (opened, synchronize) | CI validation for Renovate dependency updates |
| `update-release-draft.yml` | Manual dispatch, push | Automatically updates GitHub Release draft release notes from PRs |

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

- `matrix-images-oss.json`: empty on this LTS branch
- `matrix-images-plus.json`: debian-plus (amd64 + arm64)
- `matrix-images-plus-lts.json`: LTS Plus image definitions (debian-plus)
- `matrix-images-nap.json`: empty on this LTS branch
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

### F5 Registry & Package Mirror Variables

Workflows read repository variables in `nginx/kubernetes-ingress-internal` so the same files run in both repos without branching on `github.repository`:

| Variable | Public | Internal | Used for |
| --- | --- | --- | --- |
| `vars.F5_RELEASE_REGISTRY` | -- | set (`<host>/<repo>`) | Push target of `push-f5-registry.yml`; the job fails fast when unset |
| `vars.F5_REPO_HOST` | -- (**must stay unset**, at repo and org level) | set (bare host, no `/artifactory`) | Switches on every Artifactory step in `build-oss.yml`/`build-plus.yml`/`build-base-images.yml`: Vault credentials, F5 registry login, `f5-repo-*` build secrets, leak check. Unset means the public package repos |
| `vars.F5_REPOS` | -- | `remote` or `virtual` | Mirror set used by PR, merge-group, scheduled and release builds, and by manual runs left on the `variable` default; unset means `remote` |
| `vars.F5_REMOTE_DEBIAN_REPO`, `vars.F5_REMOTE_DEBIAN_SECURITY_REPO`, `vars.F5_VIRTUAL_DEBIAN_REPO`, `vars.F5_VIRTUAL_DEBIAN_SECURITY_REPO` | -- | set | Artifactory Debian repo names (LTS builds Debian Plus only). They feed the `F5_DEBIAN_REPO` and `F5_DEBIAN_SECURITY_REPO` build args. A missing one fails authenticated builds with `F5_<OS>_REPO must be set` |

**F5 mirror selection** (`remote` vs `virtual` repos):

- `ci.yml`, `build-base-images.yml` and `release-prep-lts.yml` have an `f5_repos` dispatch input (`variable` default, `remote`, `virtual`). `variable` defers to `vars.F5_REPOS`; `remote`/`virtual` override it for one run, e.g. testing virtual repos without touching the variable other PRs use. Callers resolve it as `inputs.f5_repos != 'variable' && inputs.f5_repos || vars.F5_REPOS` (empty on non-dispatch events, so the variable wins). Set `force: true` as well, or cached base images skip the Dockerfile. In `build-base-images.yml` use `push_images: false` when testing, or the run overwrites the shared base-image tags.
- Build args use `(inputs.f5-repos || vars.F5_REPOS) == 'virtual' && vars.F5_VIRTUAL_DEBIAN*_REPO || vars.F5_REMOTE_DEBIAN*_REPO`. The `|| vars.F5_REPOS` is required: `build-artifacts.yml` always passes `f5-repos` on, even as `""`, and a called workflow's `default` only applies when the caller omits the input, so a default alone never sees the variable. Keep `build-oss.yml` and `build-plus.yml` identical.
- **Public repo and fork PRs never use Artifactory**: every step is gated on `vars.F5_REPO_HOST != ''` (and `inputs.authenticated`), and `f5-repo.sh` exits early without a token. Never set `F5_REPO_HOST` where the public repo can read it.
- Changing the mirror names or `F5_REPOS` affects every open PR, because variables are shared across branches. A branch that predates the `f5-repo.sh` key handling fails on virtual Debian repos until it rebases.

### Version Source of Truth

- `.github/data/version.txt` contains `IC_VERSION` and `HELM_CHART_VERSION`.

---

## Gotchas

- **Never** add secrets as GitHub repository secrets -- use Azure Key Vault OIDC flow via `get-from-vault` action
- **Always** pin GitHub Actions to immutable SHA hashes with version comments, not mutable tags
- Matrix JSON files in `.github/data/` must stay in sync with Makefile image targets
- NAP variants are `linux/amd64` only -- do not add `arm64` to NAP matrices
- Renovate manages tool versions via `# renovate:` comments -- do not update manually
- `image-promotion.yml` runs on merge to `main` and `release-*`, not on PR -- don't expect images from PRs
- Release-only workflows and `.github/config/config-*` files must be listed in `.github/scripts/exclude_ci_files.txt`, otherwise they feed `get_actions_md5()` and invalidate `stable_tag`, forcing a full image rebuild
- Target registries for `oss-release.yml`, `plus-release.yml` and `plus-release-lts.yml` are listed in `.github/data/registries.json` (`input` = the boolean that enables it, `login` = which login steps run, `config` = the `copy-images.sh` config). To add a registry: add an entry, add its boolean input, and add login steps gated on `matrix.registry.login`. The image set itself stays in the config file
- `.github/config/config-*` files are shared between `release-publish.yml`, `image-promotion.yml`, `regression.yml` and `update-docker-images.yml`. Never add a `SOURCE_*_IMAGE_PREFIX` override to one -- the other callers read from the dev registry and would break. Override `TARGET_*` only
- Every job in a non-`mirror-*` workflow must be gated as `github.repository == 'nginx/kubernetes-ingress'` (or `nginx/kubernetes-ingress-internal` for internal-only jobs like prep) optionally followed by `&& ( ... )` with **all** extra conditions inside one balanced group. `&&` binds tighter than `||`, so an ungrouped chain like `gate && (a) || (b)` parses as `(gate && (a)) || (b)` and would run on a fork. Enforced by `.github/scripts/validate-workflow-gating.sh` (pre-commit + `lint-format.yml`); run it locally after editing any job's `if`
- A job whose `if` contains `always()`, `!cancelled()` or `failure()` runs **even when a `needs` dependency failed**. Such jobs must assert every dependency explicitly (`needs.<job>.result == 'success'`), which is why the release jobs list results one by one
- Asserting a *downstream* job is not enough -- a dependency that failed leaves its dependants `skipped`, and `result == 'skipped'` is usually an accepted arm. Assert the job that actually does the work (e.g. `tag` asserts `release-gate`, `release-assets` asserts `variables`)
- `contains()` is a **substring** match, not a token match. Never gate on a value that is a prefix of another job name: `contains(skip_step, 'prep')` also matches `push-prep-images`, and `contains(skip_step, 'publish')` also matches `publish-helm-chart`
- `release-prep.yml` and `release-publish.yml` share the `<branch>-release` concurrency group so a publish dispatch cannot overtake a prep still writing to the staging registry (likewise for LTS release workflows sharing `<branch>-release-lts`)
- `copy-images.sh` resolves `SOURCE_REGISTRY`/`TARGET_REGISTRY` *after* sourcing `CONFIG_PATH`, so an explicit positional argument beats the config file. Pass the source registry as `$1`; let the config own `TARGET_REGISTRY`
- Jobs that publish externally visible artifacts must fail loudly when there is nothing to publish. `github-release` errors on a missing draft release **before** closing the milestone, so a green run guarantees a published release
