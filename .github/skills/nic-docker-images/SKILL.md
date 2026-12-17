---
name: nic-docker-images
description: 'Docker image build system, Dockerfile structure, image variants, build scripts, and Makefile targets for NIC. Use when building container images, modifying the Dockerfile, adding new image variants, debugging image builds, or working with build scripts.'
---

# NIC Docker Image Build System

## Dockerfile Architecture

Single `build/Dockerfile` (~850 lines), heavily multi-stage. The `BUILD_OS` arg selects which base image stage is used.

```text
nginx-files (scratch)           <- Collects repo files, signing keys, scripts
  |
OS-specific base stages         <- One per variant (debian, alpine, ubi, *-plus, *-nap)
  |
FROM ${BUILD_OS} AS common      <- Runs common.sh + patch-os.sh, sets permissions
  |
TARGET stages (final image)     <- local, container, goreleaser, debug, download, aws, patched
```

---

## Image Variants

3 OS families x 2 NGINX editions x optional NAP = ~20 variants.

| OS | OSS | Plus | Plus+WAF | Plus+WAFv5 | Plus+DoS | Plus+WAF+DoS | Plus+FIPS | Plus+WAF+FIPS | Plus+WAFv5+FIPS |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Debian | yes | yes | yes | yes | yes | yes | - | - | - |
| Alpine | yes | yes | - | - | - | - | yes | yes | yes |
| UBI 9 | yes | yes | yes | yes | yes | yes | - | - | - |
| UBI 8 | - | - | yes | yes | - | - | - | - | - |

**Architecture**: `amd64` + `arm64` for OSS and Plus. NAP variants are `amd64` only.

---

## Makefile Image Targets

All targets call `docker build --platform linux/$(ARCH) --target $(TARGET) -f build/Dockerfile`.

| Target | BUILD_OS | NAP_MODULES |
| --- | --- | --- |
| `debian-image` | `debian` | - |
| `alpine-image` | `alpine` | - |
| `ubi-image` | `ubi` | - |
| `debian-image-plus` | `debian-plus` | - |
| `alpine-image-plus` | `alpine-plus` | - |
| `alpine-image-plus-fips` | `alpine-plus-fips` | - |
| `alpine-image-nap-plus-fips` | `alpine-plus-nap-fips` | `waf` |
| `alpine-image-nap-v5-plus-fips` | `alpine-plus-nap-v5-fips` | `waf` |
| `ubi-image-plus` | `ubi-9-plus` | - |
| `debian-image-nap-plus` | `debian-plus-nap` | `waf` |
| `debian-image-nap-v5-plus` | `debian-plus-nap-v5` | `waf` |
| `debian-image-dos-plus` | `debian-plus-nap` | `dos` |
| `debian-image-nap-dos-plus` | `debian-plus-nap` | `waf,dos` |
| `ubi-image-nap-plus` | `ubi-9-plus-nap` | `waf` |
| `ubi-image-nap-v5-plus` | `ubi-9-plus-nap-v5` | `waf` |
| `ubi-image-dos-plus` | `ubi-9-plus-nap` | `dos` |
| `ubi-image-nap-dos-plus` | `ubi-9-plus-nap` | `waf,dos` |
| `ubi8-image-nap-plus` | `ubi-8-plus-nap` | `waf` |
| `ubi8-image-nap-v5-plus` | `ubi-8-plus-nap-v5` | `waf` |
| `all-images` | Builds 18 variants (excludes `ubi8-image-nap-plus`) | - |
| `push` | `docker push` to `PREFIX:TAG` | - |
| `patch-os` | OS patches existing image | - |

Plus images receive `$(PLUS_ARGS)`: `--secret id=nginx-repo.crt --secret id=nginx-repo.key`.

### TARGET Variable

| Target | Use Case |
| --- | --- |
| `local` | Default -- binary pre-built on host, copied in |
| `container` | Binary built inside Docker (multi-arch capable) |
| `goreleaser` | Binary from GoReleaser `dist/` (CI builds) |
| `debug` | Includes delve debugger |
| `download` | Extracts binary from published Docker Hub image |
| `aws` | AWS marketplace variant |
| `patched` | OS patches an existing image |

---

## Key Build Args

| Arg | Purpose | Example |
| --- | --- | --- |
| `BUILD_OS` | Base image stage | `debian`, `alpine-plus`, `ubi-9-plus-nap` |
| `IC_VERSION` | Ingress controller version | `5.5.0` |
| `NGINX_PLUS_VERSION` | NGINX Plus version | `R36` |
| `NAP_MODULES` | App Protect modules | `waf`, `dos`, `waf,dos` |
| `PREBUILT_BASE_IMG` | Base for prebuilt targets | GCR image ref |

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

### F5 package mirror (`f5-repo.sh`)

`f5-repo.sh setup` points the Debian package repos at the F5 Artifactory mirror for one `RUN` step and `f5-repo.sh restore` puts the originals back in the same `RUN`, so credentials and mirror URLs never reach an image layer. Setup reads `F5_REPO_USER`/`F5_REPO_TOKEN` (optional `--secret` mounts) plus the build args `F5_REPO_HOST` (bare host, no `/artifactory`), `F5_DEBIAN_REPO`, and `F5_DEBIAN_SECURITY_REPO`. **With no `F5_REPO_TOKEN` it exits immediately and the public repos are used**; this is how public and fork builds stay off Artifactory.

- **Remote repos** pass the upstream signed index through, so the base image already trusts them.
- **Virtual repos** are re-signed by Artifactory with the repo's key pair. `setup` reads the repo config (`api/repositories/<repo>`, field `primaryKeyPairRef`, falling back to `keyPair`), downloads that key pair's public key and `track`s it so `restore` deletes it. An unreadable config means "no key pair", so remote repos never depend on API permissions.
  - Debian: `Signed-By` lists the Artifactory key **and** `debian-archive-keyring.pgp`, because the virtual repo re-signs some suites (`trixie`) and passes others (`trixie-updates`, `trixie-security`) through with Debian's own signature. `debian-slim` has no curl or wget, so the download uses `/usr/lib/apt/apt-helper`; `Acquire::https::SendAccept "false"` stops apt sending `Accept: text/*`, which the Artifactory JSON API answers with `406`.

Local build (the Makefile defaults to the virtual repos; use `<host>` from the team docs, never commit it):

```sh
F5_REPO_USER=<user> F5_REPO_TOKEN=<token> F5_REPO_HOST=<host> make debian-image-plus
docker run --rm --user 0 --entrypoint sh <image> -c 'grep -rl "$0" /etc; test $? -eq 1' <host>   # leak check: must print nothing
make debian-image-plus F5_DEBIAN_REPO=debian-remote F5_DEBIAN_SECURITY_REPO=debian-security-remote   # same script against remote repos
```

Troubleshooting:

| Log line | Cause |
| --- | --- |
| apt `The repository ... is not signed` with no `InRelease` | the virtual Debian repo has no key pair (`primaryKeyPairRef` empty) |
| apt `Missing key ... needed to verify signature` | the suite is signed by Debian, not Artifactory: `Signed-By` must also list `debian-archive-keyring.pgp` |
| `F5_<OS>_REPO must be set` | the matching `F5_REMOTE_<OS>_REPO` / `F5_VIRTUAL_<OS>_REPO` CI variable is missing |
| `404` on every URL | `F5_REPO_HOST` includes `/artifactory`; the script adds it |

---

## Key Conventions

- All images run as **UID 101** (nginx user), with `setcap cap_net_bind_service` for ports 80/443
- Docker BuildKit always enabled: uses `--mount=type=bind`, `--mount=type=secret`, `--mount=type=cache`
- Plus credentials use `--secret` mounts, **never** `COPY` into layers
- Fixed upstream base images use **pinned `@sha256:` digests** for reproducibility; some stages intentionally use build-arg/tag-selected bases (for example `BUILD_OS` or download/prebuilt images)
- All images include `nginx-module-otel` (OpenTelemetry) and `nginx-agent` (usage reporting)
- Plus images add `njs` and `fips-check` modules
- Renovate manages base image digests and tool versions via `# renovate:` comments

---

## Gotchas

- **Never** store Plus credentials in image layers -- always use `--secret` mounts
- **Never** add `arm64` to NAP image matrices -- NAP is `amd64` only
- **Always** use `BUILD_OS` to select variants, not separate Dockerfiles
- The `common` stage unifies all variants -- changes there affect every image
- `common.sh` detects Plus via `BUILD_OS` containing "plus" and creates OIDC directories
- `patch-os.sh` handles OS-level security updates at build time
- When adding new image dependencies, update the relevant OS-specific stage AND the common stage if needed
