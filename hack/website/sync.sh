#!/usr/bin/env bash
# Copies the NGINX Ingress Controller docs from the main branch of the docs repository behind
# docs.f5.com into the read-only mirror in website/.
#
#   DOCS_REPOSITORY=<owner/name> hack/website/sync.sh   # sparse, shallow clone with gh (needs read access)
#   hack/website/sync.sh /path/to/checkout               # use an existing checkout
#
# Only the docs sync bot (website-sync.yml) and maintainers commit the result. Nothing here
# records or prints commits or pull requests of the docs repository. See hack/website/README.md.
set -euo pipefail

# Paths in the docs repository that the mirror copies from. The mirror tool fails with a clear
# error when the docs start to use a file outside them.
sparse_paths=(/content/nic/ /content/includes/ /static/nic/ /layouts/shortcodes/)

root=$(git rev-parse --show-toplevel)
upstream=${1:-}

if [ -z "$upstream" ]; then
  if [[ ! "${DOCS_REPOSITORY:-}" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]]; then
    cat >&2 <<'EOF'
website-sync needs the docs repository behind docs.f5.com. Use a checkout of it, or clone it with gh
(needs read access to it):

  make website-sync WEBSITE_UPSTREAM=/path/to/checkout
  make website-sync DOCS_REPOSITORY=<owner/name>
EOF
    exit 1
  fi
  upstream=$(mktemp -d)
  trap 'rm -rf "$upstream"' EXIT
  gh repo clone "$DOCS_REPOSITORY" "$upstream" -- --filter=blob:none --no-checkout --depth 1 --branch main --quiet
  git -C "$upstream" sparse-checkout set --no-cone "${sparse_paths[@]}"
  git -C "$upstream" checkout --quiet main
fi

cd "$root"
go run ./hack/website/mirror -upstream "$upstream"

# A commit leaves out ignored files, and make website-verify then reports them as deleted.
ignored=$(git ls-files --others --ignored --exclude-standard -- website)
if [ -n "$ignored" ]; then
  printf 'These files in website/ are ignored by git, so commits would leave them out. Fix .gitignore:\n%s\n' "$ignored" >&2
  exit 1
fi
