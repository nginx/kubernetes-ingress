#!/usr/bin/env bash
#
# Unit tests for the release_tags option of variables.sh.
#
# Run directly: bash .github/scripts/variables_test.sh

SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/variables.sh"

pass=0
fail=0

TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

# Isolate the fake repo from the caller: git hooks export GIT_INDEX_FILE etc., and user
# config such as tag.gpgSign would turn `git tag` into an interactive signed tag.
while IFS= read -r var; do unset "$var"; done < <(compgen -e | grep '^GIT_')
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_EDITOR=false
exec </dev/null

# Fake repo with release tags plus tags release_tags must ignore.
git -C "$TMP_DIR" init -q
git -C "$TMP_DIR" -c user.name=t -c user.email=t@t -c commit.gpgSign=false commit -q --allow-empty -m init
for t in v5.7.0 v5.7.1 v5.8.0 v5.8.1 v5.10.0-rc1 v1.9.0-nsmready 2026-lts-r12; do
  git -C "$TMP_DIR" -c tag.gpgSign=false tag "$t"
done

# assert_tags <description> <want> <args...>
assert_tags() {
  local desc="$1" want="$2" got
  shift 2
  got=$(cd "$TMP_DIR" && bash "$SCRIPT" release_tags "$@" 2>/dev/null)
  if [[ "$got" == "$want" ]]; then
    pass=$((pass + 1))
  else
    fail=$((fail + 1))
    echo "FAIL: $desc (want=$want, got=$got)"
  fi
}

assert_tags "newest tagged release gets every tag" \
  'release_tags=["5.8.1","5.8.1-20261201","5.8","latest"]' 5.8.1 20261201
assert_tags "untagged new minor (release-publish before tagging)" \
  'release_tags=["5.9.0","5.9.0-20261201","5.9","latest"]' 5.9.0 20261201
assert_tags "untagged 5.10.0 sorts above 5.8.1 and ignores rc tags" \
  'release_tags=["5.10.0","5.10.0-20261201","5.10","latest"]' 5.10.0 20261201
assert_tags "patch of an older line moves X.Y but not latest" \
  'release_tags=["5.7.2","5.7.2-20261201","5.7"]' 5.7.2 20261201
assert_tags "older patch in a line moves neither X.Y nor latest" \
  'release_tags=["5.8.0","5.8.0-20261201"]' 5.8.0 20261201
assert_tags "5.1.0 is not shadowed by 5.10.0 as X.Y" \
  'release_tags=["5.1.0","5.1.0-20261201","5.1"]' 5.1.0 20261201
assert_tags "rejects a v-prefixed version" "" v5.8.1 20261201
assert_tags "rejects a missing date" "" 5.8.1
assert_tags "rejects an LTS version" "" 2026-lts-r12 20261201

echo "Results: $pass passed, $fail failed."
[ "$fail" -eq 0 ]
