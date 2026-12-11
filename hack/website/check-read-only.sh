#!/usr/bin/env bash
# Fails when a change touches website/, the read-only mirror of the NGINX Ingress Controller docs
# published at docs.f5.com, other than with the unchanged output of make website-sync.
#
#   hack/website/check-read-only.sh                # staged changes (the website-read-only pre-commit hook)
#   hack/website/check-read-only.sh <base> <head>  # a pull request (the docs website CI job)
#
# Only the docs sync bot and maintainers may change website/. In CI, a pull request is allowed when
# $WEBSITE_SYNC_BOT opened it from a branch that matches $WEBSITE_SYNC_BRANCHES, or when its author
# has write access to the repository. CI passes the pull request author, branch and permission (from
# the GitHub API) in $PR_AUTHOR, $PR_BRANCH and $PR_AUTHOR_PERMISSION. In the internal repository the
# bot also brings website/ in when it merges the public branches into the embargo branches.
#
# Locally, a commit may change website/ only when the staged website/ still matches its manifest,
# website/mirror.json, as it does right after make website-sync. Tests replace that check with
# $WEBSITE_VERIFY.
set -euo pipefail

sync_branches=${WEBSITE_SYNC_BRANCHES:-^(docs/website-sync$|embargo/work-sync-)}

cd "$(git rev-parse --show-toplevel)"

if [ $# -eq 2 ]; then
  changed=$(git diff --name-only "$1...$2" -- website/)
  [ -z "$changed" ] && exit 0
  if [ -n "${WEBSITE_SYNC_BOT:-}" ] && [ "${PR_AUTHOR:-}" = "$WEBSITE_SYNC_BOT" ] && [[ "${PR_BRANCH:-}" =~ $sync_branches ]]; then
    echo "website/ is changed by the docs sync bot."
    exit 0
  fi
  if [[ "${PR_AUTHOR_PERMISSION:-}" =~ ^(admin|maintain|write)$ ]]; then
    echo "website/ is changed by ${PR_AUTHOR:-a maintainer}, who has write access."
    exit 0
  fi
else
  changed=$(git diff --cached --name-only -- website/)
  [ -z "$changed" ] && exit 0
  # make website-sync rewrites website/ and its manifest together, so its output matches the
  # manifest and hand edits don't. Check the staged files, not the working tree.
  if git cat-file -e :website/mirror.json 2>/dev/null; then
    staged=$(mktemp -d)
    trap 'rm -rf "$staged"' EXIT
    git ls-files -z -- website/ | xargs -0 git checkout-index --prefix="$staged/" --
    verify=${WEBSITE_VERIFY:-go run ./hack/website/mirror -verify -out}
    # shellcheck disable=SC2086 # $verify is a command with its arguments.
    if output=$($verify "$staged/website" 2>&1); then
      exit 0
    fi
    # Name the files that differ from the manifest, or show why the check failed.
    changed=$(sed -nE 's#^ +(added|modified|deleted): +#\1: website/#p' <<<"$output")
    prefix="$staged/"
    [ -n "$changed" ] || changed=${output//"$prefix"/}
  fi
fi

cat >&2 <<EOF
website/ is a read-only mirror of the NGINX Ingress Controller docs published at
https://docs.f5.com/nginx-ingress-controller/. Only the docs sync bot and maintainers update it,
with the unchanged output of make website-sync. Revert the changes to these files. The docs team
owns the content at docs.f5.com.

$changed
EOF
exit 1
