---
name: nic-docker-images
description: 'Docker image build system, Dockerfile structure, image variants, build scripts, and Makefile targets for NIC. Use when building container images, modifying the Dockerfile, adding new image variants, debugging image builds, or working with build scripts.'
---

# NIC Docker Image Build System

## Dockerfile Architecture

Single `build/Dockerfile` (~1100 lines), heavily multi-stage. The `BUILD_OS` arg selects which base image stage is used, and `TARGET` selects the final stage.

```text
nginx-files (scratch)           <- Repo files, signing keys, package repo definitions, scripts
  |                                (rewrites repo hosts + user-agent strings via sed)
OS-specific base stages         <- One per variant (debian, alpine, ubi, *-plus, *-nap[-v5][-fips][-agent])
  |
FROM ${BUILD_OS} AS common      <- Runs common.sh + patch-os.sh, sets permissions
  |
TARGET stages (final image)     <- local, container, goreleaser, debug, debug-container,
                                   download, patched, and *-prebuilt variants
```

Supporting images built outside this Dockerfile:

- `build/dependencies/Dockerfile.ubi10` builds the UBI package image published to `ghcr.io/nginx/dependencies/nginx-ubi`, consumed via the `UBI10_PACKAGES_IMAGE` build arg (pinned by digest in the `Makefile`). Built by `build-ubi-dependency.yml` on changes to that file, or locally with `make ubi10-dependency-image-local` (requires `rhel_license`).
- `build/dependencies/tracking.info.default` is copied in as `tracking.info` to attribute the install to NIC before the Plus licence reporter initialises.

---

## Image Variants

`make all-images` builds **32** variants: the 25 below plus 7 Ubuntu Chisel images. Three axes combine:

1. **OS family**: Debian 13 (trixie), Alpine 3.24, UBI 10 minimal
2. **NGINX edition**: OSS or Plus, plus optional NAP WAF v4 / WAF v5 / DoS and FIPS on Alpine
3. **NGINX Agent version**: v2 (default on NAP variants) or v3 (`-agent` suffixed stages)

| OS | OSS | Plus | Plus+WAF | Plus+WAFv5 | Plus+DoS | Plus+WAF+DoS | Plus+FIPS | Plus+WAF+FIPS | Plus+WAFv5+FIPS |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Debian | yes | yes | yes | yes | yes | yes | - | - | - |
| Alpine | yes | yes | - | - | - | - | yes | yes | yes |
| UBI 10 | yes | yes | yes | yes | yes | yes | - | - | - |

**Architecture**: `amd64` + `arm64` for OSS and Plus. NAP variants are `amd64` only.

### Agent v2 vs v3 -- easy to miss

- OSS and plain Plus images ship **nginx-agent v3 only** (`AGENT_V3_VERSION`).
- NAP WAF stages exist **in pairs**: the unsuffixed stage pins `AGENT_V2_VERSION`, the `-agent` suffixed stage pins `AGENT_V3_VERSION`. For example `debian-plus-nap` (agent v2) and `debian-plus-nap-agent` (agent v3).
- `.github/data/matrix-images-nap.json` builds both halves of each pair for WAF and WAF+DoS (`nap_modules: waf` and `nap_modules: waf,dos`). DoS-only (`nap_modules: dos`) builds on the standard `plus-nap` stages (`debian-plus-nap` and `ubi-10-plus-nap`), which conditionally install Agent v3 when `NAP_MODULES=dos`, publishing Agent v3 under standard tags without redundant `-agent` image variants.
- Both the **local Makefile targets** (`debian-image-dos-plus`, `ubi-image-dos-plus`) and the CI matrix use `plus-nap` (`debian-plus-nap`, `ubi-10-plus-nap`) with Agent v3 for DoS-only images.
- Python e2e tests distinguish the two agents with the `agentv2` / `agentv3` pytest markers.
- Matrix row schema and the checklist for adding an image: [docs/developer/image-matrices.md](../../../docs/developer/image-matrices.md).

### Ubuntu Chisel images (POC)

The `chisel-image*` Makefile targets build OSS, Plus, Plus+WAFv5 (Agent v3) and Plus+DoS (Agent v3), plus FIPS variants of the Plus images, with `--target chisel-$(TARGET)`. `BUILD_OS` picks a `chisel-ubuntu*` package stage on Ubuntu 26.04, or 24.04 for DoS, which has no 26.04 packages. `build/scripts/chisel-rootfs.sh` cuts the Ubuntu slices that stage's binaries need with Chisel and copies NGINX's packages and NIC from it into an empty image. `common` skips `patch-os.sh` for these stages, because it has no Ubuntu support. The final image has no shell, so never `docker run ... sh` against it.

---

## Makefile Image Targets

All targets call `$(DOCKER_CMD)` = `docker build --platform linux/$(ARCH) --target $(TARGET) -f build/Dockerfile`.

| Target | BUILD_OS | NAP_MODULES | Agent |
| --- | --- | --- | --- |
| `debian-image` | `debian` | - | v3 |
| `alpine-image` | `alpine` | - | v3 |
| `ubi-image` | `ubi` | - | v3 |
| `debian-image-plus` | `debian-plus` | - | v3 |
| `alpine-image-plus` | `alpine-plus` | - | v3 |
| `alpine-image-plus-fips` | `alpine-plus-fips` | - | v3 |
| `ubi-image-plus` | `ubi-10-plus` | - | v3 |
| `alpine-image-nap-plus-fips` | `alpine-plus-nap-fips` | `waf` | v2 |
| `alpine-image-nap-plus-fips-agent` | `alpine-plus-nap-fips-agent` | `waf` | v3 |
| `alpine-image-nap-v5-plus-fips` | `alpine-plus-nap-v5-fips` | `waf` | v2 |
| `alpine-image-nap-v5-plus-fips-agent` | `alpine-plus-nap-v5-fips-agent` | `waf` | v3 |
| `debian-image-nap-plus` | `debian-plus-nap` | `waf` | v2 |
| `debian-image-nap-plus-agent` | `debian-plus-nap-agent` | `waf` | v3 |
| `debian-image-nap-v5-plus` | `debian-plus-nap-v5` | `waf` | v2 |
| `debian-image-nap-v5-plus-agent` | `debian-plus-nap-v5-agent` | `waf` | v3 |
| `debian-image-dos-plus` | `debian-plus-nap` | `dos` | v3 |
| `debian-image-nap-dos-plus` | `debian-plus-nap` | `waf,dos` | v2 |
| `debian-image-nap-dos-plus-agent` | `debian-plus-nap-agent` | `waf,dos` | v3 |
| `ubi-image-nap-plus` | `ubi-10-plus-nap` | `waf` | v2 |
| `ubi-image-nap-plus-agent` | `ubi-10-plus-nap-agent` | `waf` | v3 |
| `ubi-image-nap-v5-plus` | `ubi-10-plus-nap-v5` | `waf` | v2 |
| `ubi-image-nap-v5-plus-agent` | `ubi-10-plus-nap-v5-agent` | `waf` | v3 |
| `ubi-image-dos-plus` | `ubi-10-plus-nap` | `dos` | v3 |
| `ubi-image-nap-dos-plus` | `ubi-10-plus-nap` | `waf,dos` | v2 |
| `ubi-image-nap-dos-plus-agent` | `ubi-10-plus-nap-agent` | `waf,dos` | v3 |

Other targets: `all-images` (all 32, prunes the builder cache first), `ubi10-dependency-image-local` (UBI package image), `push` (`docker push` to `PREFIX:TAG`), `patch-os` (OS patches an existing image).

Plus images receive `$(PLUS_ARGS)`: `--secret id=nginx-repo.crt --secret id=nginx-repo.key` plus `NGINX_PLUS_VERSION` and `PLUS_PACKAGE_REPO`.

### TARGET Variable

`make build` accepts only `local`, `container`, `download`, `goreleaser`, `debug` and errors on anything else. The remaining stages are selected by CI or by `make patch-os` directly.

| Target | Use Case |
| --- | --- |
| `local` | Default -- binary pre-built on host, copied in |
| `container` | Binary built inside Docker (multi-arch capable) |
| `goreleaser` | Binary from GoReleaser `dist/` (CI builds) |
| `debug` | Includes delve debugger |
| `debug-container` | Delve build with the binary compiled inside Docker |
| `download` | Extracts binary from a published Docker Hub image (`DOWNLOAD_TAG`, resolved by `hack/docker.sh`) |
| `patched` | OS patches an existing image (`IMAGE_NAME`) |
| `local-prebuilt`, `goreleaser-prebuilt` | Same as their counterparts but layered onto `PREBUILT_BASE_IMG` instead of rebuilding the OS stage |

### Images for a Local kind Cluster

`ARCH` defaults to `amd64`. On an arm64 host, such as Apple silicon, a default build crash-loops in kind with `exec format error`. Build for the node's architecture, with a new tag each time, so the node never keeps an old image under a reused tag:

```sh
make debian-image PREFIX=local/nginx-ingress TAG=verify-$(date +%Y%m%d%H%M%S) ARCH=$(docker version --format '{{.Server.Arch}}')
```

- `TARGET=local` (the default) compiles on the host and needs Go. `TARGET=container` compiles inside Docker.
- Load the image the way CI's `helm-tests` job does: `docker save <image> | docker exec -i <cluster>-control-plane ctr --namespace=k8s.io images import -`. Then install with `controller.image.pullPolicy=Never`, so a missing image fails instead of pulling a published one.
- The controller's first log line prints `Commit` and `DirtyState`. Check them to confirm the pod runs your build.
- Plus builds read `nginx-repo.crt` and `nginx-repo.key` from the repository root as build secrets. `.gitignore` covers `*.crt`, `*.key` and `*.jwt`; never commit or print them.

The full install and evidence steps are in the `nic-verify` skill.

---

## Key Build Args

| Arg | Purpose | Source of truth |
| --- | --- | --- |
| `BUILD_OS` | Base image stage | `Makefile` targets + Dockerfile stages |
| `IC_VERSION` | Ingress controller version | `.github/data/version.txt` |
| `NGINX_PLUS_VERSION` | NGINX Plus version | `Makefile` |
| `NGINX_OSS_VERSION` | NGINX OSS version | `Makefile` |
| `AGENT_V2_VERSION` / `AGENT_V3_VERSION` | nginx-agent version per variant | `Makefile` |
| `NAP_MODULES` | App Protect modules | Any of `waf`, `dos`, or `waf,dos` |
| `NAP_WAF_VERSION`, `NAP_WAF_COMMON_VERSION`, `NAP_WAF_PLUGIN_VERSION`, `NAP_WAF_IPI_VERSION` | NAP WAF package pins | `Makefile` |
| `UBI10_PACKAGES_IMAGE` | UBI package image, digest-pinned | `Makefile` (`ghcr.io/nginx/dependencies/nginx-ubi`) |
| `PREBUILT_BASE_IMG` | Base for `*-prebuilt` targets | GCR image ref (set by CI) |
| `IMAGE_NAME` | Image to patch for `TARGET=patched` | `make patch-os` / `patch-image.yml` |
| `DOWNLOAD_TAG` | Published tag for `TARGET=download` | `hack/docker.sh` |
| `OSS_PACKAGE_REPO` | Repo host for OSS packages | `Makefile` / CI inputs (defaults to packages.nginx.org) |
| `AGENT_PACKAGE_REPO` | Repo host for NGINX Agent packages | `Makefile` / CI inputs (defaults to packages.nginx.org) |
| `PLUS_PACKAGE_REPO` | Repo host for Plus packages | `Makefile` / CI inputs (defaults to pkgs.nginx.com) |
| `WAF_PACKAGE_REPO` | Repo host for F5 NAP WAF packages | `Makefile` / CI inputs (defaults to pkgs.nginx.com) |
| `DOS_PACKAGE_REPO` | Repo host for F5 NAP DoS packages | `Makefile` / CI inputs (defaults to pkgs.nginx.com) |

Do not hard-code `IC_VERSION`, `NGINX_*_VERSION`, `AGENT_*_VERSION` or `NAP_WAF_*` values in this file or in other docs as they change every release. Always reference the `Makefile` variables or `.github/data/version.txt`.

---

## Build Scripts (`build/scripts/`)

| Script | Purpose |
| --- | --- |
| `common.sh` | Sets up directories, copies NGINX templates (v1/v2), sets file permissions (101:0), runs `setcap` on nginx binaries |
| `agent.sh` | Configures nginx-agent ownership; creates NMS compiler symlinks for NAP v4 |
| `nap-waf.sh` | Creates WAF directories (`/etc/nginx/waf/nac-policies`, `/opt/app_protect/`) |
| `nap-dos.sh` | Creates DoS directories (`/root/app_protect_dos`, `/shared/cores`) |
| `ubi-setup.sh` | UBI-specific: installs shadow-utils, creates nginx user/group (101:0) |
| `ubi-clean.sh` | UBI-specific: removes build-time packages, cleans dnf cache |

`patch-os.sh` is **not** in this repo -- the `nginx-files` stage fetches it from `nginx/k8s-common` (`files/patch-os.sh`). Changes to it must be made in that repository.

Package repo definitions (`*.repo`, `*.sources`, `90pkgs-nginx`) are likewise fetched in `nginx-files` from `cs.nginx.com` and `nginx/k8s-common`, then rewritten with `sed` to inject the version, the `*_PACKAGE_REPO` host override, and the `k8s-ic-<IC_VERSION>` user-agent used for usage attribution.

### F5 package mirror (`f5-repo.sh`)

`f5-repo.sh setup` points the OS package repos at the F5 Artifactory mirror for one `RUN` step and `f5-repo.sh restore` puts the originals back in the same `RUN`, so credentials and mirror URLs never reach an image layer. Setup reads `F5_REPO_USER`/`F5_REPO_TOKEN` (optional `--secret` mounts) plus the build args `F5_REPO_HOST` (bare host, no `/artifactory`) and `F5_ALPINE_REPO`, `F5_DEBIAN_REPO`, `F5_DEBIAN_SECURITY_REPO`, `F5_UBI_REPO`, `F5_EPEL_REPO`, `F5_FEDORA_REPO`. **With no `F5_REPO_TOKEN` it exits immediately and the public repos are used**; this is how public and fork builds stay off Artifactory.

- **Remote repos** pass the upstream signed index through, so the base image already trusts them.
- **Virtual repos** are re-signed by Artifactory with the repo's key pair. `setup` reads the repo config (`api/repositories/<repo>`, field `primaryKeyPairRef`, falling back to `keyPair`), downloads that key pair's public key and `track`s it so `restore` deletes it. An unreadable config means "no key pair", so remote repos never depend on API permissions.
  - Alpine: the key file must be named after the index's `.SIGN.RSA.<name>` entry; skipped when `/etc/apk/keys/<name>` already exists.
  - Debian: `Signed-By` lists the Artifactory key **and** `debian-archive-keyring.pgp`, because the virtual repo re-signs some suites (`trixie`) and passes others (`trixie-updates`, `trixie-security`) through with Debian's own signature. `debian-slim` has no curl or wget, so the download uses `/usr/lib/apt/apt-helper`; `Acquire::https::SendAccept "false"` stops apt sending `Accept: text/*`, which the Artifactory JSON API answers with `406`.
- UBI/EPEL/Fedora need no key handling: dnf checks each package's own signature, not the repo metadata.

Local build (the Makefile defaults to the virtual repos; use `<host>` from the team docs, never commit it):

```sh
F5_REPO_USER=<user> F5_REPO_TOKEN=<token> F5_REPO_HOST=<host> make debian-image
docker run --rm --user 0 --entrypoint sh <image> -c 'grep -rl "$0" /etc; test $? -eq 1' <host>   # leak check: must print nothing
make alpine-image F5_ALPINE_REPO=alpine-remote   # same script against a remote repo
```

Troubleshooting:

| Log line | Cause |
| --- | --- |
| apk `UNTRUSTED signature` then `no such package` | the virtual Alpine repo has no key pair. Attach it **when creating the repo**; adding it to an existing repo through the API had no effect |
| apt `The repository ... is not signed` with no `InRelease` | the virtual Debian repo has no key pair (`primaryKeyPairRef` empty) |
| apt `Missing key ... needed to verify signature` | the suite is signed by Debian, not Artifactory: `Signed-By` must also list `debian-archive-keyring.pgp` |
| `F5_<OS>_REPO must be set` | the matching `F5_REMOTE_<OS>_REPO` / `F5_VIRTUAL_<OS>_REPO` CI variable is missing |
| `404` on every URL | `F5_REPO_HOST` includes `/artifactory`; the script adds it |

---

## Key Conventions

- All images run as **UID 101** (nginx user), with `setcap cap_net_bind_service` for ports 80/443
- Docker BuildKit always enabled: uses `--mount=type=bind`, `--mount=type=secret`, `--mount=type=cache`
- Plus credentials use `--secret` mounts, **never** `COPY` into layers
- OSS builds use optional `--secret` mounts (`required=false`) for `nginx-repo.crt`/`nginx-repo.key` to authenticate against non-default repo hosts like `pkgs-test.nginx.com` when running authenticated CI builds.
- Fixed upstream base images use **pinned `@sha256:` digests** for reproducibility; some stages intentionally use build-arg/tag-selected bases (for example `BUILD_OS`, `UBI10_PACKAGES_IMAGE`, or download/prebuilt images)
- FIPS variants build on `ghcr.io/nginx/alpine-fips`; UBI variants build on `redhat/ubi10-minimal`
- All images include `nginx-module-otel` (OpenTelemetry) and `nginx-agent` (usage reporting)
- Plus images add `njs` and `fips-check` modules
- Renovate manages base image digests and tool versions via `# renovate:` comments

---

## Gotchas

- **Never** store Plus credentials in image layers -- always use `--secret` mounts
- **Never** add `arm64` to NAP image matrices -- NAP is `amd64` only
- **Always** use `BUILD_OS` to select variants, not separate Dockerfiles
- **Add or change NAP WAF stages in pairs.** A new `foo-nap` stage needs a matching `foo-nap-agent` stage, a Makefile target, an entry in `make all-images`, and both entries in `.github/data/matrix-images-nap.json`. DoS-only is the exception -- it builds the standard `plus-nap` stages with `NAP_MODULES=dos`, which install Agent v3, and has no `-agent` twin.
- The `common` stage unifies all variants -- changes there affect every image
- `common.sh` detects Plus via `BUILD_OS` containing "plus" and creates OIDC directories
- `patch-os.sh` lives in `nginx/k8s-common`, not `build/scripts/` -- editing it here is impossible
- `UBI10_PACKAGES_IMAGE` is digest-pinned in the `Makefile`; rebuilding `build/dependencies/Dockerfile.ubi10` requires bumping that digest afterwards
- When adding new image dependencies, update the relevant OS-specific stage AND the common stage if needed
