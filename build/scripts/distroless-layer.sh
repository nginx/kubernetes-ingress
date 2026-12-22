#!/bin/bash
# Builds the one layer that NIC adds on top of Google's distroless base image (gcr.io/distroless/cc-debian13).
#
#   distroless-layer.sh SRC BASE OUT
#
#   SRC   root of a Debian stage where NGINX, its modules, Agent, App Protect and NIC are installed and set up
#   BASE  root of the distroless base image
#   OUT   directory that receives the layer; the Dockerfile copies it onto the unmodified base
#
# The layer gets:
#   * every installed nginx* and app-protect* package and the packages they depend on, except packages BASE
#     already has (glibc, OpenSSL, zlib, ...) and tools NIC doesn't run (shells, package managers, coreutils);
#   * the paths NIC's setup scripts create (EXTRA_PATHS) and NIC's templates;
#   * in FIPS images, OpenSSL's FIPS provider and its configuration (see openssl-fips.sh);
#   * a dpkg status.d entry for every package it adds, so image scanners see them;
#   * BASE's /etc/passwd and /etc/group plus the nginx user, the only files of BASE it replaces.
#
# It fails if the layer would replace any other file of BASE, if a binary needs a library that neither the layer
# nor BASE has, if NGINX or NIC lost their file capability, or if the layer contains a shell.
#
# Nothing from SRC is executed: packages are read with dpkg-query --admindir and binaries with readelf, so the
# script runs on the build platform while SRC and BASE can be another architecture.
#
# Env:
#   EXTRA_FILES  files copied without their package (default: /usr/bin/getconf, which NGINX Agent runs)
#   ALLOW_SHELL  1 allows a shell in the layer

# dpkg-query -f formats (${Package}, ...) are meant to stay unexpanded.
# shellcheck disable=SC2016

set -euo pipefail

usage="usage: distroless-layer.sh SRC BASE OUT"
SRC=$(realpath "${1:?${usage}}")
BASE=$(realpath "${2:?${usage}}")
OUT=${3:?${usage}}
EXTRA_FILES=${EXTRA_FILES-/usr/bin/getconf}
ALLOW_SHELL=${ALLOW_SHELL:-0}

ADMIN=${SRC}/var/lib/dpkg
dq() { dpkg-query --admindir="${ADMIN}" "$@"; }
log() { echo "distroless-layer: $*"; }

# Packages that never go into the layer, and whose dependencies aren't followed. jq is a dependency of WAF v5's
# module package, but NIC never runs it.
EXCLUDE_LIST=(adduser apt base-files bash bsdutils coreutils dash debconf debian-archive-keyring debianutils
    diffutils dpkg findutils gpgv grep gzip hostname init-system-helpers jq less libcap2-bin login login.defs lsb-base
    lsb-release mawk mount ncurses-base ncurses-bin passwd perl-base procps sed sensible-utils systemd sysvinit-utils
    tar ucf util-linux)
EXCLUDE=" ${EXCLUDE_LIST[*]} "
is_excluded() { [[ ${EXCLUDE} == *" $1 "* ]]; }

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

# ensure_dir PATH creates PATH in OUT. Owner and mode come from BASE when it has the directory, otherwise from SRC,
# so a directory of BASE such as /root keeps its mode.
ensure_dir() {
    local rest=${1#/} path="" comp ref p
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
        ref=""
        if p=$(phys "${BASE}" "${path}") && [[ -d ${BASE}${p} ]]; then
            ref=${BASE}${p}
        elif p=$(phys "${SRC}" "${path}") && [[ -d ${SRC}${p} ]]; then
            ref=${SRC}${p}
        fi
        if [[ -n ${ref} ]]; then
            chown --reference="${ref}" "${OUT}${path}"
            chmod --reference="${ref}" "${OUT}${path}"
        fi
    done
}

# copy_path PATH [-r] copies PATH from SRC to the same path in OUT; -r copies a directory with its contents.
copy_path() {
    local p
    p=$(phys "${SRC}" "$1") || return 0
    [[ -e ${SRC}${p} || -L ${SRC}${p} ]] || return 0
    if [[ -d ${SRC}${p} && ! -L ${SRC}${p} ]]; then
        ensure_dir "$1"
        if [[ ${2:-} == -r ]]; then
            cp -a --no-dereference "${SRC}${p}/." "${OUT}$1/"
        fi
        return 0
    fi
    ensure_dir "${1%/*}"
    cp -a --no-dereference "${SRC}${p}" "${OUT}$1"
}

pkg_files() {
    dq -L "$1" 2>/dev/null | grep -vE '^/\.$|^/(usr/share/(man|info|lintian|doc-base|bug)(/|$)|usr/share/doc/[^/]+/(changelog|NEWS|README)|etc/(init\.d|logrotate\.d|cron\.)|(usr/)?lib/systemd(/|$))' || true
}

installed() { [[ $(dq -W -f='${db:Status-Abbrev}' "$1" 2>/dev/null) == ii* ]]; }

# resolve NAME prints the installed package that is NAME or provides it
resolve() {
    if installed "$1"; then
        echo "$1"
        return
    fi
    dq -W -f='${Package} ${Provides}\n' 2>/dev/null |
        awk -v n="$1" '!found { for (i = 2; i <= NF; i++) { gsub(/[,(].*/, "", $i); if ($i == n) { print $1; found = 1; break } } }'
}

deps_of() {
    local alt d r
    while read -r alt; do
        [[ -n ${alt} ]] || continue
        # for alternatives "a | b" take the first one installed
        while read -r d; do
            r=$(resolve "${d}")
            if [[ -n ${r} ]]; then
                echo "${r}"
                break
            fi
        done < <(tr '|' '\n' <<<"${alt}" | sed -e 's/([^)]*)//g' -e 's/:[a-z0-9]*//' -e 's/^ *//' -e 's/ *$//')
    done < <(dq -W -f='${Depends}, ${Pre-Depends}\n' "$1" 2>/dev/null | tr ',' '\n')
}

declare -A IN_BASE=()
for f in "${BASE}"/var/lib/dpkg/status.d/*; do
    [[ -f ${f} && ${f} != *.md5sums ]] || continue
    name=$(awk '/^Package:/ {print $2; exit}' "${f}")
    if [[ -n ${name} ]]; then IN_BASE[${name}]=$(awk '/^Version:/ {print $2; exit}' "${f}"); fi
done
if [[ ${#IN_BASE[@]} -eq 0 ]]; then
    log "no packages listed in ${BASE}/var/lib/dpkg/status.d" >&2
    exit 1
fi

declare -A SEEN=()
QUEUE=()
FROM_BASE=()
add_pkg() {
    local p=${1%%:*}
    [[ -n ${p} && -z ${SEEN[${p}]:-} ]] || return 0
    installed "${p}" || return 0
    SEEN[${p}]=1
    if [[ -n ${IN_BASE[${p}]:-} ]]; then
        FROM_BASE+=("${p}")
        return 0
    fi
    QUEUE+=("${p}")
}

while read -r p; do add_pkg "${p}"; done < <(dq -W -f='${Package}\n' | grep -E '^(nginx|app-protect)' || true)
i=0
while [[ ${i} -lt ${#QUEUE[@]} ]]; do
    p=${QUEUE[${i}]}
    i=$((i + 1))
    is_excluded "${p}" && continue
    while read -r d; do add_pkg "${d}"; done < <(deps_of "${p}")
done
PKGS=()
for p in "${QUEUE[@]}"; do
    is_excluded "${p}" || PKGS+=("${p}")
done
if [[ ${#PKGS[@]} -eq 0 ]]; then
    log "no nginx* or app-protect* packages installed in ${SRC}" >&2
    exit 1
fi

mkdir -p "${OUT}"
# Keep the base's top-level symlinks (bin -> usr/bin, ...) so nothing in the layer replaces them with a directory.
for d in bin sbin lib lib32 lib64 libx32; do
    if [[ -L ${BASE}/${d} ]]; then
        target=$(readlink "${BASE}/${d}")
        ensure_dir "/${target#/}"
        ln -s "${target}" "${OUT}/${d}"
    fi
done

add_files() {
    local f
    while read -r f; do copy_path "${f}"; done < <(pkg_files "$1")
}
for p in "${PKGS[@]}"; do add_files "${p}"; done
for p in "${EXTRA_PATHS[@]}"; do copy_path "${p}" -r; done
for t in "${SRC}"/*.tmpl; do
    [[ -e ${t} ]] && copy_path "/${t##*/}"
done
for f in ${EXTRA_FILES}; do copy_path "${f}"; done

# FIPS images: OpenSSL's FIPS provider, its configuration and the openssl.cnf that enables it, which belong to no package
# (see openssl-fips.sh). Other images keep OpenSSL's built-in defaults: the base has no openssl.cnf.
FIPS_FILES=()
fips_module=$(cd "${SRC}" && find usr/lib -path '*/ossl-modules/fips.so' -type f -print -quit)
if [[ -n ${fips_module} ]]; then
    FIPS_FILES=("/${fips_module}" /usr/lib/ssl/fipsmodule.cnf /usr/lib/ssl/openssl.cnf)
    for f in "${FIPS_FILES[@]}"; do copy_path "${f}"; done
fi

ensure_dir /etc
cp -p "${BASE}/etc/passwd" "${OUT}/etc/passwd"
cp -p "${BASE}/etc/group" "${OUT}/etc/group"
grep -q '^nginx:' "${OUT}/etc/passwd" || echo 'nginx:x:101:101:nginx user:/nonexistent:/sbin/nologin' >>"${OUT}/etc/passwd"
grep -q '^nginx:' "${OUT}/etc/group" || echo 'nginx:x:101:' >>"${OUT}/etc/group"

ensure_dir /var/lib/dpkg/status.d
write_status() {
    local m
    dq -s "$1" >"${OUT}/var/lib/dpkg/status.d/$1"
    for m in "${ADMIN}/info/$1.md5sums" "${ADMIN}"/info/"$1":*.md5sums; do
        if [[ -f ${m} ]]; then cp "${m}" "${OUT}/var/lib/dpkg/status.d/$1.md5sums"; fi
    done
}
for p in "${PKGS[@]}"; do write_status "${p}"; done

# Libraries: every NEEDED entry and interpreter of every binary in the layer must be in the layer or the base. The base
# has no /etc/ld.so.cache, so only RUNPATH and the default directories count. A library that SRC has is added with
# its package; anything still missing fails the build.
TRIPLET=$(find "${SRC}/usr/lib" -maxdepth 1 -name '*-linux-gnu' -printf '%f\n' -quit)
DEFAULT_DIRS=("/lib/${TRIPLET}" "/usr/lib/${TRIPLET}" /lib /usr/lib)
in_roots() { has_file "${OUT}" "$1" || has_file "${BASE}" "$1"; }
missing_libs() {
    local f rel interp dirs lib d found rp
    while IFS= read -r -d '' f; do
        [[ $(head -c4 "${f}" 2>/dev/null | tr -d '\0') == $'\x7f'ELF ]] || continue
        rel=${f#"${OUT}"}
        interp=$(readelf -lW "${f}" 2>/dev/null | sed -n 's/.*Requesting program interpreter: \(.*\)]$/\1/p')
        if [[ -n ${interp} ]] && ! in_roots "${interp}"; then echo "${rel} ${interp}"; fi
        dirs=()
        while read -r rp; do
            IFS=: read -ra parts <<<"${rp//\$ORIGIN/${rel%/*}}"
            dirs+=("${parts[@]}")
        done < <(readelf -dW "${f}" 2>/dev/null | sed -n 's/.*(R\(UN\)\{0,1\}PATH).*\[\(.*\)\]$/\2/p')
        while read -r lib; do
            found=0
            for d in "${dirs[@]}" "${DEFAULT_DIRS[@]}"; do
                if in_roots "${d}/${lib}"; then
                    found=1
                    break
                fi
            done
            [[ ${found} -eq 1 ]] || echo "${rel} ${lib}"
        done < <(readelf -dW "${f}" 2>/dev/null | sed -n 's/.*(NEEDED).*\[\(.*\)\]$/\1/p')
    done < <(find "${OUT}" -type f -print0)
}

for _ in 1 2 3 4 5; do
    mapfile -t missing < <(missing_libs | sort -u)
    [[ ${#missing[@]} -gt 0 ]] || break
    added=0
    for m in "${missing[@]}"; do
        lib=${m##* }
        for d in "${DEFAULT_DIRS[@]}"; do
            has_file "${SRC}" "${d}/${lib}" || continue
            # dpkg records merged-usr paths (/usr/lib/...), so ask for the physical path first
            owner=""
            for q in "$(phys "${SRC}" "${d}/${lib}")" "${d}/${lib}"; do
                owner=$(dq -S "${q}" 2>/dev/null | head -1 | cut -d: -f1) || true
                [[ -z ${owner} ]] || break
            done
            if [[ -n ${owner} && -z ${IN_BASE[${owner}]:-} && " ${PKGS[*]} " != *" ${owner} "* ]]; then
                log "adding ${owner} for ${lib} (needed by ${m%% *})"
                PKGS+=("${owner}")
                add_files "${owner}"
                write_status "${owner}"
                added=1
            fi
            break
        done
    done
    [[ ${added} -eq 1 ]] || break
done

fail=0
if [[ ${#missing[@]} -gt 0 ]]; then
    printf 'distroless-layer: missing library: %s\n' "${missing[@]}" >&2
    fail=1
fi

# Nothing in the layer may replace a file of the base, or hide a symlink of the base behind a directory.
while IFS= read -r -d '' f; do
    rel=${f#"${OUT}"}
    case ${rel} in /etc/passwd | /etc/group) continue ;; esac
    p=$(phys "${BASE}" "${rel}") || continue
    b=${BASE}${p}
    if [[ -L ${f} ]]; then
        if [[ -L ${b} && $(readlink "${f}") == "$(readlink "${b}")" ]]; then continue; fi
        if [[ -e ${b} || -L ${b} ]]; then
            log "${rel} would replace the base's ${rel}" >&2
            fail=1
        fi
    elif [[ -d ${f} ]]; then
        if [[ -L ${b} ]]; then
            log "directory ${rel} would hide the base's symlink ${rel}" >&2
            fail=1
        fi
    elif [[ -e ${b} || -L ${b} ]]; then
        log "${rel} would replace the base's ${rel}" >&2
        fail=1
    fi
done < <(find "${OUT}" -mindepth 1 -print0)

for f in /nginx-ingress /usr/sbin/nginx /usr/sbin/nginx-debug; do
    [[ -e ${OUT}${f} ]] || continue
    if [[ $(getcap "${OUT}${f}") != *cap_net_bind_service* ]]; then
        log "${f} has no cap_net_bind_service" >&2
        fail=1
    fi
done

for f in "${FIPS_FILES[@]}"; do
    if [[ ! -f ${OUT}${f} || -L ${OUT}${f} ]]; then
        log "FIPS file ${f} isn't a regular file in the layer" >&2
        fail=1
    fi
done

if [[ ${ALLOW_SHELL} != 1 ]]; then
    while IFS= read -r -d '' f; do
        log "shell in the layer: ${f#"${OUT}"}" >&2
        fail=1
    done < <(find "${OUT}" -path '*bin/*' \( -name sh -o -name bash -o -name dash -o -name ash -o -name rbash -o -name busybox -o -name static-sh \) -print0)
fi

for p in "${FROM_BASE[@]}"; do
    have=$(dq -W -f='${Version}' "${p}" 2>/dev/null || true)
    if [[ ${have} != "${IN_BASE[${p}]}" ]]; then log "using ${p} ${IN_BASE[${p}]} from the base (SRC has ${have})"; fi
done
log "added ${#PKGS[@]} packages: ${PKGS[*]}"
log "used ${#FROM_BASE[@]} packages from the base: ${FROM_BASE[*]}"
log "OpenSSL FIPS provider: ${FIPS_FILES[*]:-none}"
log "layer size $(du -sh "${OUT}" | cut -f1)"
exit "${fail}"
