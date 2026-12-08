# Image Hardening

How `build/scripts/harden.sh` removes unused packages from every NIC container image, what it removes, and
how it keeps the weekly OS patching and every image variant working.

## Overview

`harden.sh` runs once per image, as the last step of the shared `common` stage in `build/Dockerfile`:

```text
f5-repo.sh setup -> patch-os.sh -> f5-repo.sh restore -> common.sh -> harden.sh
```

Every image variant (OSS, Plus, FIPS, App Protect WAF v4/v5, DoS, on Debian, Alpine and UBI) is built from
`common`, so the script runs for all of them. It detects the OS from `/etc/os-release` and runs the matching
section.

The goal is to reduce the number of packages that vulnerability scanners report, without removing anything a
running image needs and without breaking the weekly patch job.

## Rules the script follows

1. **The package manager stays.** `apt`/`dpkg`, `apk` and `microdnf`/`rpm` are never removed, and their
   databases stay consistent. The weekly `update-docker-images.yml` job rebuilds every released image through
   the Dockerfile `patched` target, which runs `patch-os.sh` (`apt-get upgrade`, `apk upgrade` or
   `microdnf update`) on the published image. That needs a working package manager.
2. **Nothing is force-removed.** Packages are removed one at a time with the normal package manager command
   (`dpkg --purge`, `apk del`, `microdnf remove`), never with `--force-*` or `--nodeps`. If another installed
   package still depends on a package, the package manager refuses and the script logs `kept <name>`.
   This is what keeps variant-specific dependencies safe without per-variant logic in the script. For example,
   App Protect WAF v4 and DoS depend on `libcurl`, so it is removed from Plus but kept in those images.
3. **Debian Essential and Protected packages are never touched.** Removing them (for example `perl-base`,
   `sed`, `tar` or `util-linux`) leaves `apt-get check` failing, which breaks every later `apt-get upgrade`.
4. **Orphans are removed only through apt.** After the explicit removals, `apt-get autoremove --purge` removes
   only the libraries apt installed as dependencies and nothing still needs.
5. **The build fails if anything breaks.** The script ends with a verification step (see
   [Verification](#verification)). A failed check stops the image build.

## What it removes

### Debian 13 (Trixie)

| Package | Why it can go |
| --- | --- |
| `passwd` | User management tools. The `nginx` user is created in an earlier stage and nothing runs `useradd` later. |
| `lsb-release` | Only used in the OSS build stage to write the NGINX repo file. Not installed in the Plus images. |
| `libcurl4t64`, `libcurl4` | Nothing in OSS, Plus or WAF v5 links it. Installed explicitly by older Dockerfiles. Kept in WAF v4 and DoS, where `app-protect-engine` and `app-protect-dos` depend on it. |
| Unused dependencies | Removed by `apt-get autoremove`. After the removals above this is `libsepol2`, `libsemanage2` and `libsemanage-common` on every variant, and on images without `libcurl` also the whole libcurl dependency chain: `libgnutls30t64`, `libkrb5-3`, `libgssapi-krb5-2`, `libk5crypto3`, `libkrb5support0`, `libldap2`, `libsasl2-2`, `libsasl2-modules-db`, `libssh2-1t64`, `librtmp1`, `libnghttp2-14`, `libnghttp3-9`, `libpsl5t64`, `libp11-kit0`, `libtasn1-6`, `libffi8`, `libbrotli1`, `libcom-err2` and `libkeyutils1`. |

It also deletes the apt package lists, cached `.deb` files and apt/dpkg logs.

### Alpine

| Package | Why it can go |
| --- | --- |
| `curl`, `libcurl` | Nothing in the OSS or Plus images links them. apk also removes their own dependencies (`libidn2`, `libpsl`, `libunistring`, `nghttp2-libs`). Kept in WAF v4, where `xerces-c` depends on `libcurl`. |
| `openssl` | The OpenSSL command-line tool. `nginx-plus` depends on it, so it is only removed from OSS images. `/etc/ssl/openssl.cnf`, including the FIPS configuration, belongs to `libcrypto3` and is never affected. |

It also deletes the apk cache.

### Red Hat UBI 10

| Package | Why it can go |
| --- | --- |
| `elfutils-debuginfod-client` | Nothing installed requires it. |

It also runs `microdnf clean all` and deletes the dnf caches.

On UBI, `microdnf` itself depends on `libcurl-minimal`, `krb5-libs`, `libidn2` and `libnghttp2`, and `glib2`
depends on `gnutls`. They stay, because removing them would break `microdnf update` in the weekly patch job.

## Results

Measured by running the script inside containers of each variant and comparing the package lists:

| Variant | Packages before | Packages after |
| --- | --- | --- |
| Debian OSS | 134 | 129 |
| Debian Plus | 111 | 87 |
| Debian Plus + WAF v5 | 117 | 93 |
| Debian Plus + WAF v4 | 238 | 234 |
| Debian Plus + DoS | 120 | 116 |
| Debian Plus + WAF v4 + DoS | 247 | 243 |
| Alpine OSS | 162 | 155 |
| Alpine Plus, Plus FIPS, WAF v4 FIPS, WAF v5 FIPS | unchanged | unchanged |
| UBI OSS | 154 | 153 |

Alpine Plus images are unchanged because they no longer install `libcurl` and `nginx-plus` needs `openssl`.

## Verification

At the end of every run the script checks:

- Every NGINX binary, NGINX module, `nginx-agent`, the controller binary and the App Protect binaries
  (`bd-socket-plugin`, `iprepd`, `admd`, `libsocketplugin.so`) with `ldd`. A missing shared library fails the
  build.
- The tools the controller, `common.sh` and later Dockerfile stages run: `sh`, `kill`, `setcap`, `mkdir`,
  `chown`, `chmod`, `cp`, `ln` and `rm`.
- The package manager: `apt-get check` on Debian, `apk-tools` on Alpine, `microdnf` on UBI.

The `ldd` check runs before the `local`, `goreleaser` and other final stages copy in `/nginx-ingress`, so it
covers the controller binary only when the base image already contains one.

## How to test a change

The script can be tested without building images, by running it inside a throwaway container of an existing
unhardened image. Run the container as root and mount the script:

```shell
docker run --rm --user 0 -e BUILD_OS=debian-plus \
  -v "$PWD/build/scripts/harden.sh:/harden.sh:ro" \
  --entrypoint /bin/sh <image> -c '
    sh /harden.sh &&
    nginx -t &&
    apt-get update && apt-get upgrade -y'
```

Use `apk upgrade --no-cache -U` on Alpine and `microdnf update -y` on UBI for the last step, which is what
`patch-os.sh` runs in the weekly job. `nginx -t` on Plus images fails only with `License file is required`
unless a licence is mounted at `/etc/nginx/license.jwt`.

To check the weekly patch end to end, build an image and then the `patched` target on top of it:

```shell
make debian-image-plus PREFIX=test/nic-plus TAG=hardened
make patch-os IMAGE=test/nic-plus:hardened PREFIX=test/nic-plus-patched TAG=hardened TARGET=patched
```

## Adding a package to remove

1. Confirm nothing uses it at runtime: check `ldd` on the binaries listed in [Verification](#verification),
   and search the App Protect scripts for calls to it when it is a command-line tool.
2. Check it is not Essential or Protected on Debian: `dpkg-query -W -f '${Essential} ${Protected}\n' <package>`.
3. Add it to the matching `debian_purge`, `alpine_del` or `ubi_remove` call in `harden.sh`.
4. Run the script against every variant of that OS as described in [How to test a change](#how-to-test-a-change),
   including App Protect WAF v4, WAF v5 and DoS images, and confirm the weekly patch step still succeeds.

## Limitations

- **Image size does not shrink.** The script runs in a later layer than the one that installed the packages,
  so the removed files stay in the earlier layers. The benefit is fewer packages for scanners to report, not
  a smaller download.
- **Some packages are not removable without breaking patching.** Debian Essential packages (`perl-base`,
  `sed`, `tar`, `util-linux`, `bsdutils`, `ncurses-*`) and the apt dependencies (`sqv`,
  `debian-archive-keyring`, `libsystemd0`, `libudev1`) stay, because `apt-get upgrade` needs them.
- **`patch-os.sh` lives in `nginx/k8s-common`.** Changes there can affect what the weekly job needs from the
  image.
