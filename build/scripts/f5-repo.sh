#!/bin/sh
# Routes OS package repos through the F5 Artifactory mirror for the duration of one RUN step.
#   f5-repo.sh setup               point OS repos at Artifactory; safe to re-run once new repo files appear
#   f5-repo.sh restore             put the original repo files back, so credentials never reach an image layer
#   f5-repo.sh fetch <url> <dest>  download a file, via Artifactory when it is mirrored there
# Needs F5_REPO_USER, F5_REPO_TOKEN, F5_REPO_HOST and the F5_*_REPO keys (set in the Makefile or CI variables).
# Virtual repos re-sign their index with an Artifactory key pair, so setup also installs that public key (removed again by restore).
# Everything falls back to the public sources when F5_REPO_TOKEN is empty.

set -e

BAK=/tmp/f5-repo   # originals live in ${BAK}/files, files created by setup are listed in ${BAK}/created

# stop with a clear message when a required setting is empty: require NAME "${NAME}"
require() {
    if [ -z "$2" ]; then
        echo "f5-repo: $1 must be set" >&2
        exit 1
    fi
}

# escape characters that are special in a sed replacement or append text
esc() { printf '%s' "$1" | sed 's/[&|\\]/\\&/g'; }

# keep the original of a file once; returns 1 when the file is missing or was already backed up
backup() {
    [ -f "$1" ] && [ ! -f "${BAK}/files$1" ] || return 1
    mkdir -p "${BAK}/files$(dirname "$1")" && cp -p "$1" "${BAK}/files$1"
}

# remember a file that setup creates, so restore can delete it
track() {
    mkdir -p "${BAK}" "$(dirname "$1")"
    echo "$1" >> "${BAK}/created"
}

# say what was routed where (never the credentials), so the build log shows Artifactory is in use
log() { echo "f5-repo: $*" >&2; }

# dnf repo files: add the credentials after every baseurl
creds() {
    sed -i "/^baseurl *=/a username=$(esc "${F5_REPO_USER}")\npassword=$(esc "${F5_REPO_TOKEN}")" "$1"
}

# GET an Artifactory path into a file: busybox wget on alpine, apt's own helper on debian-slim (no curl or wget there)
api() {
    if [ -x /usr/lib/apt/apt-helper ]; then
        /usr/lib/apt/apt-helper download-file "https://${F5_REPO_HOST}/artifactory/$1" "$2" > /dev/null
    else
        wget -qO "$2" "https://${user}:${F5_REPO_TOKEN}@${F5_REPO_HOST}/artifactory/$1"
    fi
}

# one string field of Artifactory's pretty-printed JSON, with \/ unescaped
field() { sed -n "s/.*\"$1\" *: *\"\([^\"]*\)\".*/\1/p" "$2" | sed 's|\\/|/|g'; }

# virtual repos re-sign their index with a key pair the base image does not trust.
# repo_key REPO DEST writes that key pair's public key to DEST (removed by restore); returns 1 when the repo has none (remote repos).
# Call it outside $(...), so that a failure here stops the script.
repo_key() {
    j=/tmp/f5-repo-api.json
    # remote repos never needed this API, so an unreadable config means "no key pair" rather than a failed build
    api "api/repositories/$1" "$j" || { log "cannot read the config of $1, assuming it has no key pair"; rm -f "$j"; return 1; }
    # repos created in the UI use primaryKeyPairRef, older ones keyPair
    pair=$(field primaryKeyPairRef "$j")
    [ -n "${pair}" ] || pair=$(field keyPair "$j")
    [ -n "${pair}" ] || { rm -f "$j"; return 1; }
    api "api/security/keypair/${pair}" "$j" || { echo "f5-repo: cannot read key pair ${pair}" >&2; exit 1; }
    pub=$(field publicKey "$j")
    rm -f "$j"
    require "publicKey of ${pair}" "${pub}"
    track "$2"
    printf '%b\n' "${pub}" > "$2"
    log "$2 <- key pair ${pair} of $1"
}

setup_alpine() {
    require F5_REPO_USER "${F5_REPO_USER}"
    require F5_REPO_HOST "${F5_REPO_HOST}"
    require F5_ALPINE_REPO "${F5_ALPINE_REPO}"
    backup /etc/apk/repositories || return 0
    # '@' in the user name (e.g. an email) must be percent-encoded inside a URL
    user=$(printf '%s' "${F5_REPO_USER}" | sed 's/@/%40/g')
    url=$(esc "https://${user}:${F5_REPO_TOKEN}@${F5_REPO_HOST}/artifactory/${F5_ALPINE_REPO}/")
    sed -i "s|https\?://dl-cdn.alpinelinux.org/alpine/|${url}|" /etc/apk/repositories
    log "/etc/apk/repositories -> https://${F5_REPO_HOST}/artifactory/${F5_ALPINE_REPO}/"
    # a signed index names its key (.SIGN.RSA.<name>) and apk only accepts a key file with that name; remote repos pass Alpine's own signed index through, and the base image already has those keys
    idx="v$(grep -E -o '^[0-9]+\.[0-9]+' /etc/alpine-release)/main/$(apk --print-arch)/APKINDEX.tar.gz"
    name=$(wget -qO- "https://${user}:${F5_REPO_TOKEN}@${F5_REPO_HOST}/artifactory/${F5_ALPINE_REPO}/${idx}" | tar -tzf - | sed -n 's/^\.SIGN\.RSA\.//p')
    if [ -n "${name}" ] && [ ! -f "/etc/apk/keys/${name}" ]; then
        repo_key "${F5_ALPINE_REPO}" "/etc/apk/keys/${name}" || {
            echo "f5-repo: ${F5_ALPINE_REPO} is signed by ${name} but has no key pair" >&2
            exit 1
        }
    fi
}

setup_debian() {
    require F5_REPO_USER "${F5_REPO_USER}"
    require F5_REPO_HOST "${F5_REPO_HOST}"
    require F5_DEBIAN_REPO "${F5_DEBIAN_REPO}"
    require F5_DEBIAN_SECURITY_REPO "${F5_DEBIAN_SECURITY_REPO}"
    f=/etc/apt/sources.list.d/debian.sources
    backup "$f" || return 0
    # apt matches credentials on the exact host name; the file is deleted by restore
    track /etc/apt/auth.conf.d/f5-auth.conf
    printf 'machine %s\nlogin %s\npassword %s\n' "${F5_REPO_HOST}" "${F5_REPO_USER}" "${F5_REPO_TOKEN}" > /etc/apt/auth.conf.d/f5-auth.conf
    # apt-get update only warns when a repo is unreachable, so fail there instead of at install with "Unable to locate package"
    track /etc/apt/apt.conf.d/99f5
    # apt sends "Accept: text/*" for extensionless URLs and Artifactory answers its JSON API with 406 to that
    printf 'APT::Update::Error-Mode "any";\nAcquire::https::SendAccept "false";\n' > /etc/apt/apt.conf.d/99f5
    # slim images have no CA bundle before ca-certificates is installed; the Dockerfile mounts one at /tmp/ca.crt
    if [ -f /tmp/ca.crt ]; then
        printf 'Acquire::https::%s::CaInfo "/tmp/ca.crt";\n' "${F5_REPO_HOST}" >> /etc/apt/apt.conf.d/99f5
    fi
    # virtual repos re-sign some suites with their key pair (downloading it needs the credentials and CA set above) and pass others through with Debian's own signature, so trust both
    main_key=/usr/share/keyrings/debian-archive-keyring.pgp
    sec_key=${main_key}
    repo_key "${F5_DEBIAN_REPO}" /etc/apt/keyrings/f5-debian.asc && main_key=/etc/apt/keyrings/f5-debian.asc,${main_key}
    repo_key "${F5_DEBIAN_SECURITY_REPO}" /etc/apt/keyrings/f5-debian-security.asc && sec_key=/etc/apt/keyrings/f5-debian-security.asc,${sec_key}
    base="https://${F5_REPO_HOST}/artifactory"
    security="${base}/${F5_DEBIAN_SECURITY_REPO}"
    cat > "$f" <<EOF
Types: deb
URIs: ${base}/${F5_DEBIAN_REPO}
Suites: ${VERSION_CODENAME} ${VERSION_CODENAME}-updates
Components: main
Signed-By: ${main_key}

Types: deb
URIs: ${security}
Suites: ${VERSION_CODENAME}-security
Components: main
Signed-By: ${sec_key}
EOF
    log "${f}: main/updates -> ${base}/${F5_DEBIAN_REPO}, security -> ${security}"
}

setup_rhel() {
    require F5_REPO_USER "${F5_REPO_USER}"
    require F5_REPO_HOST "${F5_REPO_HOST}"
    require F5_UBI_REPO "${F5_UBI_REPO}"
    f=/etc/yum.repos.d/ubi.repo
    if backup "$f"; then
        sed -i "s|https://cdn-ubi.redhat.com/|https://${F5_REPO_HOST}/artifactory/${F5_UBI_REPO}/|" "$f"
        creds "$f"
        log "${f} -> https://${F5_REPO_HOST}/artifactory/${F5_UBI_REPO}/"
    fi

    # epel.repo only exists once epel-release is installed, so setup is called again after that
    f=/etc/yum.repos.d/epel.repo
    if backup "$f"; then
        require F5_EPEL_REPO "${F5_EPEL_REPO}"
        sed -i -e 's|^metalink *=|#metalink=|' \
            -e "s|^#baseurl *= *https://download.example/pub/epel/|baseurl=https://${F5_REPO_HOST}/artifactory/${F5_EPEL_REPO}/|" "$f"
        creds "$f"
        log "${f} -> https://${F5_REPO_HOST}/artifactory/${F5_EPEL_REPO}/"
    fi

    # shortcut: codecs.fedoraproject.org has no Artifactory mirror, so disable the repo during the build, until one exists
    f=/etc/yum.repos.d/epel-cisco-openh264.repo
    if backup "$f"; then
        sed -i 's/^enabled *= *1/enabled=0/' "$f"
        log "${f}: disabled during the build"
    fi
}

restore() {
    [ -d "${BAK}" ] || return 0
    if [ -f "${BAK}/created" ]; then
        xargs rm -f < "${BAK}/created"
    fi
    if [ -d "${BAK}/files" ]; then
        (cd "${BAK}/files" && find . -type f) | while read -r f; do
            mv "${BAK}/files/${f#./}" "/${f#./}"
        done
    fi
    rm -rf "${BAK}"
}

fetch() {
    epel=https://dl.fedoraproject.org/pub/epel/
    if [ -n "${F5_REPO_TOKEN}" ] && [ "${1#"${epel}"}" != "$1" ]; then
        require F5_REPO_USER "${F5_REPO_USER}"
        require F5_REPO_HOST "${F5_REPO_HOST}"
        require F5_FEDORA_REPO "${F5_FEDORA_REPO}"
        log "fetching ${1#"${epel}"} from https://${F5_REPO_HOST}/artifactory/${F5_FEDORA_REPO}/"
        curl -fsSL -u "${F5_REPO_USER}:${F5_REPO_TOKEN}" -o "$2" \
            "https://${F5_REPO_HOST}/artifactory/${F5_FEDORA_REPO}/${1#"${epel}"}"
    else
        curl -fsSL -o "$2" "$1"
    fi
}

case "$1" in
    fetch) fetch "$2" "$3" ;;
    setup | restore)
        if [ -z "${F5_REPO_TOKEN}" ]; then
            [ "$1" = setup ] && log "no F5_REPO_TOKEN, using the public repos"
            exit 0
        fi
        . /etc/os-release
        case "$1:${ID}" in
            setup:alpine) setup_alpine ;;
            setup:debian) setup_debian ;;
            setup:rhel) setup_rhel ;;
            restore:*) restore ;;
            setup:*) ;;
        esac
        ;;
    *) echo "usage: $0 setup|restore|fetch <url> <dest>" >&2; exit 1 ;;
esac
