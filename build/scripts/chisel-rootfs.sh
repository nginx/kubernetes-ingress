#!/bin/bash
# Builds the root filesystem of the Ubuntu Chisel NIC images (the chisel-rootfs-* stages in build/Dockerfile).
#
#   chisel-rootfs.sh SRC RELEASES OUT
#
#   SRC      root of an Ubuntu stage where NGINX, its modules, Agent, App Protect and NIC are installed and set up
#   RELEASES directory with a chisel-releases checkout per Ubuntu release, named ubuntu-<VERSION_ID>; the one for SRC's
#            Ubuntu release is used (RELEASE below)
#   OUT      directory that receives the root filesystem; the Dockerfile copies it into an empty image
#
# Ubuntu content comes from Chisel slices: BASE_SLICES, plus the "libs" slice of every Ubuntu package whose libraries
# the binaries need (found with readelf). NGINX's packages (nginx*, app-protect*) aren't in Ubuntu's archives, and
# Chisel can't fetch them from pkgs.nginx.com, which needs a client certificate, so their files are copied from SRC,
# with NIC and the paths NIC's setup scripts create. An Ubuntu package that RELEASE has no "libs" slice for is copied
# from SRC too and reported, so the image works and the missing slices are listed.
# Copied packages, and the packages Chisel cut, get a dpkg status.d entry, so image scanners see them. FIPS images also get
# OpenSSL's FIPS provider and its configuration from SRC (see openssl-fips.sh).
#
# It fails if a binary needs a library that OUT doesn't have, if a copied file would replace a file Chisel cut, if
# NGINX or NIC lost their file capability, or if OUT contains a shell.
#
# Nothing from SRC is executed: packages are read with dpkg-query --admindir and binaries with readelf, so the script
# runs on the build platform while SRC can be another architecture.
#
# Env:
#   ARCH         architecture to cut (amd64, arm64); required
#   BASE_SLICES  slices every image gets
#   ALLOW_SHELL  1 allows a shell

# dpkg-query -f formats (${Package}, ...) are meant to stay unexpanded.
# shellcheck disable=SC2016

set -euo pipefail

usage="usage: ARCH=<arch> chisel-rootfs.sh SRC RELEASES OUT"
SRC=$(realpath "${1:?${usage}}")
RELEASES=$(realpath "${2:?${usage}}")
OUT=${3:?${usage}}
ARCH=${ARCH:?${usage}}
ALLOW_SHELL=${ALLOW_SHELL:-0}
if [[ -n ${BASE_SLICES:-} ]]; then
    read -ra SLICES <<<"${BASE_SLICES}"
else
    SLICES=(base-files_base base-files_release-info base-files_chisel base-passwd_data ca-certificates_data
        libc-bin_getconf libc-bin_nsswitch netbase_config)
fi

ADMIN=${SRC}/var/lib/dpkg
dq() { dpkg-query --admindir="${ADMIN}" "$@"; }
log() { echo "chisel-rootfs: $*"; }

VERSION_ID=$(sed -n 's/^VERSION_ID="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "${SRC}/usr/lib/os-release")
RELEASE=${RELEASES}/ubuntu-${VERSION_ID}
if [[ -z ${VERSION_ID} || ! -f ${RELEASE}/chisel.yaml ]]; then
    log "no chisel-releases checkout for Ubuntu ${VERSION_ID:-?} in ${RELEASES}" >&2
    exit 1
fi

# Paths created by common.sh, agent.sh, nap-waf.sh, nap-dos.sh and package maintainer scripts, copied with their contents.
EXTRA_PATHS=(/nginx-ingress /etc/nginx /var/cache/nginx /var/lib/nginx /var/log/nginx /etc/nginx-agent
    /var/lib/nginx-agent /var/log/nginx-agent /var/run/nginx-agent /opt/app_protect /etc/app_protect /usr/share/ts
    /var/log/app_protect /opt/nms-nap-compiler /etc/ssl/nms /etc/nms /etc/app_protect_dos /root/app_protect_dos /shared
    /var/log/adm /var/run/adm /usr/lib64/bd)

# phys ROOT PATH prints PATH as it is stored inside ROOT: symlinks in its directories are followed inside ROOT, so an
# absolute link such as /var/run -> /run leads to ROOT/run, not to the stage running this script. The last component
# is kept, so a symlink is returned as a symlink.
phys() {
    local root=$1 rest=${2%/*} last=${2##*/} out="" comp target hops=0
    rest=${rest#/}
    while [[ -n ${rest} ]]; do
        comp=${rest%%/*}
        if [[ ${rest} == */* ]]; then rest=${rest#*/}; else rest=""; fi
        case ${comp} in
        "" | .) continue ;;
        ..)
            out=${out%/*}
            continue
            ;;
        esac
        if [[ -L ${root}${out}/${comp} ]]; then
            hops=$((hops + 1))
            [[ ${hops} -lt 40 ]] || return 1
            target=$(readlink "${root}${out}/${comp}")
            if [[ ${target} == /* ]]; then out=""; fi
            rest=${target#/}${rest:+/${rest}}
        else
            out=${out}/${comp}
        fi
    done
    printf '%s/%s\n' "${out}" "${last}"
}

# has_file ROOT PATH: PATH exists inside ROOT, following symlinks inside ROOT, including the last component
has_file() {
    local p
    p=$(phys "$1" "$2/x") || return 1
    [[ -e ${1}${p%/x} ]]
}

# ensure_dir PATH creates PATH in OUT, following OUT's symlinks inside OUT, and prints where it is in OUT. New
# directories get SRC's owner and mode.
ensure_dir() {
    local rest=${1#/} path="" comp p
    while [[ -n ${rest} ]]; do
        comp=${rest%%/*}
        if [[ ${rest} == */* ]]; then rest=${rest#*/}; else rest=""; fi
        [[ -n ${comp} ]] || continue
        path=${path}/${comp}
        if [[ -L ${OUT}${path} ]]; then
            path=$(phys "${OUT}" "${path}/x")
            path=${path%/x}
        fi
        [[ -d ${OUT}${path} ]] && continue
        mkdir "${OUT}${path}"
        if p=$(phys "${SRC}" "${path}") && [[ -d ${SRC}${p} ]]; then
            chown --reference="${SRC}${p}" "${OUT}${path}"
            chmod --reference="${SRC}${p}" "${OUT}${path}"
        fi
    done
    printf '%s\n' "${path}"
}

# copy_path PATH [-r] copies PATH from SRC to the same path in OUT; -r copies a directory with its contents.
copy_path() {
    local p d
    p=$(phys "${SRC}" "$1") || return 0
    [[ -e ${SRC}${p} || -L ${SRC}${p} ]] || return 0
    if [[ -d ${SRC}${p} && ! -L ${SRC}${p} ]]; then
        d=$(ensure_dir "$1")
        if [[ ${2:-} == -r ]]; then cp -a --no-dereference "${SRC}${p}/." "${OUT}${d}/"; fi
        return 0
    fi
    d=$(ensure_dir "${1%/*}")
    cp -a --no-dereference "${SRC}${p}" "${OUT}${d}/${1##*/}"
}

pkg_files() {
    dq -L "$1" 2>/dev/null | grep -vE '^/\.$|^/(usr/share/(man|info|lintian|doc-base|bug)(/|$)|usr/share/doc/[^/]+/(changelog|NEWS|README)|etc/(init\.d|logrotate\.d|cron\.)|(usr/)?lib/systemd(/|$))' || true
}
add_files() {
    local f
    while read -r f; do copy_path "${f}"; done < <(pkg_files "$1")
}

# lib_owner LIB prints the SRC package that has LIB in a default library directory
lib_owner() {
    local d q owner
    for d in "${DEFAULT_DIRS[@]}"; do
        has_file "${SRC}" "${d}/$1" || continue
        # dpkg records merged-usr paths (/usr/lib/...), so ask for the physical path first
        for q in "$(phys "${SRC}" "${d}/$1")" "${d}/$1"; do
            owner=$(dq -S "${q}" 2>/dev/null | head -1 | cut -d: -f1) || true
            if [[ -n ${owner} ]]; then
                echo "${owner}"
                return
            fi
        done
    done
}

has_libs_slice() { [[ -f ${RELEASE}/slices/$1.yaml ]] && grep -qE '^  libs:' "${RELEASE}/slices/$1.yaml"; }

# manifest prints a checksum or link target for every file and symlink in OUT
manifest() {
    (cd "${OUT}" && {
        find . -type f -exec sha256sum {} +
        find . -type l -printf '%l  %p\n'
    }) | sort -k2
}

TRIPLET=$(find "${SRC}/usr/lib" -maxdepth 1 -name '*-linux-gnu' -printf '%f\n' -quit)
DEFAULT_DIRS=("/lib/${TRIPLET}" "/usr/lib/${TRIPLET}" /lib /usr/lib)

# missing_libs prints "BINARY LIB" for every interpreter or NEEDED library of an ELF file in OUT that OUT doesn't have.
# There is no /etc/ld.so.cache, so only RUNPATH and the default directories count.
missing_libs() {
    local f rel interp dirs lib d found rp
    while IFS= read -r -d '' f; do
        [[ $(head -c4 "${f}" 2>/dev/null | tr -d '\0') == $'\x7f'ELF ]] || continue
        rel=${f#"${OUT}"}
        interp=$(readelf -lW "${f}" 2>/dev/null | sed -n 's/.*Requesting program interpreter: \(.*\)]$/\1/p')
        if [[ -n ${interp} ]] && ! has_file "${OUT}" "${interp}"; then echo "${rel} ${interp}"; fi
        dirs=()
        while read -r rp; do
            IFS=: read -ra parts <<<"${rp//\$ORIGIN/${rel%/*}}"
            dirs+=("${parts[@]}")
        done < <(readelf -dW "${f}" 2>/dev/null | sed -n 's/.*(R\(UN\)\{0,1\}PATH).*\[\(.*\)\]$/\2/p')
        while read -r lib; do
            found=0
            for d in "${dirs[@]}" "${DEFAULT_DIRS[@]}"; do
                if has_file "${OUT}" "${d}/${lib}"; then
                    found=1
                    break
                fi
            done
            [[ ${found} -eq 1 ]] || echo "${rel} ${lib}"
        done < <(readelf -dW "${f}" 2>/dev/null | sed -n 's/.*(NEEDED).*\[\(.*\)\]$/\1/p')
    done < <(find "${OUT}" -type f -print0)
}

mapfile -t NGINX_PKGS < <(dq -W -f='${db:Status-Abbrev} ${Package}\n' | awk '$1 ~ /^ii/ && $2 ~ /^(nginx|app-protect)/ {print $2}')
if [[ ${#NGINX_PKGS[@]} -eq 0 ]]; then
    log "no nginx* or app-protect* packages installed in ${SRC}" >&2
    exit 1
fi
COPIED=()

# FIPS images: OpenSSL's FIPS provider, its configuration and the openssl.cnf that enables it, which belong to no package
# (see openssl-fips.sh). Other images keep OpenSSL's built-in defaults: no slice they get has an openssl.cnf.
FIPS_FILES=()
fips_module=$(cd "${SRC}" && find usr/lib -path '*/ossl-modules/fips.so' -type f -print -quit)
if [[ -n ${fips_module} ]]; then
    FIPS_FILES=("/${fips_module}" /usr/lib/ssl/fipsmodule.cnf /usr/lib/ssl/openssl.cnf)
fi

assemble() {
    local p t
    rm -rf "${OUT}"
    mkdir -p "${OUT}"
    chisel cut --arch "${ARCH}" --release "${RELEASE}" --root "${OUT}" "${SLICES[@]}"
    manifest >/tmp/chisel-cut.manifest
    for p in "${NGINX_PKGS[@]}" "${COPIED[@]}"; do add_files "${p}"; done
    for p in "${EXTRA_PATHS[@]}"; do copy_path "${p}" -r; done
    for p in "${FIPS_FILES[@]}"; do copy_path "${p}"; done
    for t in "${SRC}"/*.tmpl; do
        if [[ -e ${t} ]]; then copy_path "/${t##*/}"; fi
    done
}

# Each round cuts the slices into an empty OUT and copies the packages, then adds the "libs" slice, or failing that
# the package, of every missing library, until nothing is missing.
for _ in 1 2 3 4 5 6 7 8; do
    assemble
    mapfile -t missing < <(missing_libs | sort -u)
    [[ ${#missing[@]} -gt 0 ]] || break
    added=0
    for m in "${missing[@]}"; do
        lib=${m##* }
        owner=$(lib_owner "${lib}")
        [[ -n ${owner} ]] || continue
        if has_libs_slice "${owner}"; then
            if [[ " ${SLICES[*]} " != *" ${owner}_libs "* ]]; then
                log "adding slice ${owner}_libs for ${lib} (needed by ${m%% *})"
                SLICES+=("${owner}_libs")
                added=1
            fi
        elif [[ " ${COPIED[*]} ${NGINX_PKGS[*]} " != *" ${owner} "* ]]; then
            log "no libs slice for ${owner}: copying the package for ${lib} (needed by ${m%% *})"
            COPIED+=("${owner}")
            added=1
        fi
    done
    [[ ${added} -eq 1 ]] || break
done

fail=0
if [[ ${#missing[@]} -gt 0 ]]; then
    printf 'chisel-rootfs: missing library: %s\n' "${missing[@]}" >&2
    fail=1
fi

# Nothing copied may change a file or symlink that Chisel cut.
manifest >/tmp/chisel-all.manifest
while read -r path; do
    log "a copied file replaces ${path#.}, which Chisel cut" >&2
    fail=1
done < <(awk 'NR == FNR {h[$2] = $1; next} ($2 in h) && h[$2] != $1 {print $2}' /tmp/chisel-cut.manifest /tmp/chisel-all.manifest)

if awk -F: '$3 == 101 && $1 != "nginx" {found = 1} END {exit !found}' "${OUT}/etc/passwd" "${OUT}/etc/group"; then
    log "uid or gid 101 is taken in ${OUT}/etc" >&2
    fail=1
fi
grep -q '^nginx:' "${OUT}/etc/passwd" || echo 'nginx:x:101:101:nginx user:/nonexistent:/usr/sbin/nologin' >>"${OUT}/etc/passwd"
grep -q '^nginx:' "${OUT}/etc/group" || echo 'nginx:x:101:' >>"${OUT}/etc/group"

statusd=$(ensure_dir /var/lib/dpkg/status.d)
for p in "${NGINX_PKGS[@]}" "${COPIED[@]}"; do
    dq -s "${p}" >"${OUT}${statusd}/${p}"
    for m in "${ADMIN}/info/${p}.md5sums" "${ADMIN}"/info/"${p}":*.md5sums; do
        if [[ -f ${m} ]]; then cp "${m}" "${OUT}${statusd}/${p}.md5sums"; fi
    done
done

# Trivy doesn't read Chisel's manifest and Docker Scout reads only part of it, so every package Chisel cut also gets a
# status.d entry: name, version and architecture from the manifest, and the source package from SRC's dpkg database,
# because Ubuntu's security data is per source package. A scanner then reports a package even if only a slice of it is in
# the image.
CUT_PKGS=0
while read -r name version arch; do
    [[ -e ${OUT}${statusd}/${name} ]] && continue
    src=$(dq -W -f='${source:Package}' "${name}" 2>/dev/null || true)
    {
        printf 'Package: %s\nStatus: install ok installed\n' "${name}"
        if [[ -n ${src} && ${src} != "${name}" ]]; then printf 'Source: %s\n' "${src}"; fi
        printf 'Version: %s\nArchitecture: %s\n' "${version}" "${arch}"
    } >"${OUT}${statusd}/${name}"
    CUT_PKGS=$((CUT_PKGS + 1))
done < <(zstd -dcq "${OUT}/var/lib/chisel/manifest.wall" |
    sed -nE 's/^\{"kind":"package","name":"([^"]+)","version":"([^"]+)","sha256":"[^"]+","arch":"([^"]+)"\}$/\1 \2 \3/p')
if [[ ${CUT_PKGS} -eq 0 ]]; then
    log "found no packages in ${OUT}/var/lib/chisel/manifest.wall" >&2
    fail=1
fi

for f in /nginx-ingress /usr/sbin/nginx /usr/sbin/nginx-debug; do
    [[ -e ${OUT}${f} ]] || continue
    if [[ $(getcap "${OUT}${f}") != *cap_net_bind_service* ]]; then
        log "${f} has no cap_net_bind_service" >&2
        fail=1
    fi
done

for f in "${FIPS_FILES[@]}"; do
    if [[ ! -f ${OUT}${f} || -L ${OUT}${f} ]]; then
        log "FIPS file ${f} isn't a regular file in the root filesystem" >&2
        fail=1
    fi
done

if [[ ${ALLOW_SHELL} != 1 ]]; then
    while IFS= read -r -d '' f; do
        log "shell in the image: ${f#"${OUT}"}" >&2
        fail=1
    done < <(find "${OUT}" -path '*bin/*' \( -name sh -o -name bash -o -name dash -o -name ash -o -name rbash -o -name busybox -o -name static-sh \) -print0)
fi

log "Ubuntu ${VERSION_ID}: cut ${#SLICES[@]} slices: ${SLICES[*]}"
log "copied ${#NGINX_PKGS[@]} NGINX packages: ${NGINX_PKGS[*]}"
log "copied ${#COPIED[@]} Ubuntu packages that have no libs slice: ${COPIED[*]:-none}"
log "wrote status.d entries for ${CUT_PKGS} packages from Chisel's manifest"
log "OpenSSL FIPS provider: ${FIPS_FILES[*]:-none}"
log "rootfs size $(du -sh "${OUT}" | cut -f1)"
exit "${fail}"
