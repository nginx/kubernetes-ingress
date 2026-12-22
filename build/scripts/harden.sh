#!/bin/sh
# Removes packages that nothing in a NIC image uses at runtime.
# Runs at the end of the Dockerfile "common" stage, after patch-os.sh and common.sh.
# See docs/developer/image-hardening.md for what is removed and why.

set -e

export DEBIAN_FRONTEND=noninteractive

log() { echo "harden: $*"; }

# Each helper removes one package at a time without forcing, so the package
# manager refuses anything another installed package still depends on.

debian_purge() {
    for _p in "$@"; do
        dpkg-query -W -f '${Status}' "$_p" 2>/dev/null | grep -q "ok installed" || continue
        if dpkg --purge "$_p" >/dev/null 2>&1; then
            log "removed $_p"
        else
            log "kept $_p (required by another package)"
        fi
    done
}

alpine_del() {
    for _p in "$@"; do
        apk info -e "$_p" >/dev/null 2>&1 || continue
        apk del --no-cache "$_p" >/dev/null 2>&1 || true
        if apk info -e "$_p" >/dev/null 2>&1; then
            log "kept $_p (required by another package)"
        else
            log "removed $_p"
        fi
    done
}

ubi_remove() {
    for _p in "$@"; do
        rpm -q "$_p" >/dev/null 2>&1 || continue
        microdnf remove -y "$_p" >/dev/null 2>&1 || true
        if rpm -q "$_p" >/dev/null 2>&1; then
            log "kept $_p (required by another package)"
        else
            log "removed $_p"
        fi
    done
}

harden_debian() {
    # User management tools; users are created in earlier stages and nothing runs them later.
    debian_purge passwd lsb-release

    # Installed explicitly by older Dockerfiles; App Protect WAF v4 and DoS depend on it, so it stays there.
    debian_purge libcurl4t64 libcurl4

    # Libraries orphaned by the removals above. apt only removes packages it
    # installed as dependencies that nothing installed still needs.
    _orphans=$(apt-get -s autoremove --purge 2>/dev/null | awk '/^Purg /{print $2}' | tr '\n' ' ')
    if [ -n "${_orphans}" ]; then
        apt-get autoremove --purge -y >/dev/null 2>&1
        log "removed unused dependencies: ${_orphans}"
    fi

    rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/*.deb \
        /var/log/apt/* /var/log/dpkg.log /var/log/alternatives.log
}

harden_alpine() {
    # App Protect WAF v4 depends on libcurl and NGINX Plus on openssl, so apk keeps them there.
    alpine_del curl libcurl openssl
    rm -rf /var/cache/apk/*
}

harden_ubi() {
    ubi_remove elfutils-debuginfod-client
    microdnf clean all >/dev/null 2>&1 || true
    rm -rf /var/cache/dnf /var/cache/yum
}

verify() {
    _failed=0
    _bins="/usr/sbin/nginx /usr/sbin/nginx-debug /usr/bin/nginx-agent /nginx-ingress \
        /usr/share/ts/bin/bd-socket-plugin /opt/app_protect/bin/iprepd /usr/bin/admd \
        /usr/lib/libsocketplugin.so /usr/lib64/libsocketplugin.so"
    for _m in /usr/lib/nginx/modules/*.so /usr/lib64/nginx/modules/*.so /etc/nginx/modules/*.so; do
        _bins="$_bins $_m"
    done

    for _b in $_bins; do
        [ -f "$_b" ] || continue
        # bd-socket-plugin loads its own libraries from /usr/lib64/bd.
        # glibc ldd prints "=> not found" on stdout, musl prints "Error loading shared library" on stderr.
        _missing=$(LD_LIBRARY_PATH=/usr/lib64/bd ldd "$_b" 2>&1 | grep -E "=> not found|Error loading shared library" || true)
        if [ -n "$_missing" ]; then
            log "ERROR: $_b is missing libraries:"
            echo "$_missing"
            _failed=1
        fi
    done

    # Tools used by the controller, common.sh and later Dockerfile stages.
    for _t in sh kill setcap mkdir chown chmod cp ln rm; do
        command -v "$_t" >/dev/null 2>&1 || { log "ERROR: $_t is missing"; _failed=1; }
    done

    # The weekly patch-os.sh run needs a working package manager.
    case "$1" in
        debian) apt-get check >/dev/null 2>&1 || { log "ERROR: apt-get check failed"; _failed=1; } ;;
        alpine) apk info -e apk-tools >/dev/null 2>&1 || { log "ERROR: apk-tools is missing"; _failed=1; } ;;
        rhel) rpm -q microdnf >/dev/null 2>&1 || { log "ERROR: microdnf is missing"; _failed=1; } ;;
    esac

    [ "$_failed" -eq 0 ] || exit 1
    log "verification passed"
}

. /etc/os-release
log "OS=${ID} BUILD_OS=${BUILD_OS:-unset}"

case "${ID}" in
    debian) harden_debian ;;
    alpine) harden_alpine ;;
    rhel) harden_ubi ;;
    *) log "unsupported OS ${ID}, skipping"; exit 0 ;;
esac

verify "${ID}"
