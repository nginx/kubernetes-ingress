#!/usr/bin/env bash
#
# Unit tests for check-read-only.sh, which keeps website/ read-only.
#
# Run directly: bash hack/website/check-read-only_test.sh

SCRIPT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/check-read-only.sh"

pass=0
fail=0

TMP_DIR=$(mktemp -d)
# Stands in for the mirror tool: the staged website/ matches its manifest when a.md equals mirror.json.
VERIFY=$(mktemp)
trap 'rm -rf "$TMP_DIR" "$VERIFY"' EXIT
cat >"$VERIFY" <<'EOF'
#!/usr/bin/env bash
[ "$(cat "$1/a.md")" = "$(cat "$1/mirror.json")" ]
EOF
chmod +x "$VERIFY"

# Isolate the fake repo from the caller: git hooks export GIT_INDEX_FILE etc.
while IFS= read -r var; do unset "$var"; done < <(compgen -e | grep '^GIT_')
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 GIT_EDITOR=false
exec </dev/null
unset WEBSITE_SYNC_BOT WEBSITE_SYNC_BRANCHES PR_AUTHOR PR_BRANCH PR_AUTHOR_PERMISSION
export WEBSITE_VERIFY="$VERIFY"

commit() {
  git -C "$TMP_DIR" -c user.name=t -c user.email=t@t -c commit.gpgSign=false commit -q "$@"
}

# Fake repo: base, a commit outside website/, then a commit that changes website/.
git -C "$TMP_DIR" init -q
mkdir -p "$TMP_DIR/website" "$TMP_DIR/docs"
echo a >"$TMP_DIR/website/a.md"
echo a >"$TMP_DIR/website/mirror.json"
echo d >"$TMP_DIR/docs/d.md"
git -C "$TMP_DIR" add .
commit -m base
base=$(git -C "$TMP_DIR" rev-parse HEAD)
echo d2 >"$TMP_DIR/docs/d.md"
commit -am docs
docs_only=$(git -C "$TMP_DIR" rev-parse HEAD)
echo b >>"$TMP_DIR/website/a.md"
commit -am website
with_website=$(git -C "$TMP_DIR" rev-parse HEAD)

# assert_exit <description> <want exit code> <env assignments and args...>
assert_exit() {
  local desc="$1" want="$2" got
  shift 2
  (cd "$TMP_DIR" && env "$@" >/dev/null 2>&1)
  got=$?
  if [[ "$got" == "$want" ]]; then
    pass=$((pass + 1))
  else
    fail=$((fail + 1))
    echo "FAIL: $desc (want exit $want, got $got)"
  fi
}

bot='nic-create-pr[bot]'
assert_exit "PR without website changes passes" 0 bash "$SCRIPT" "$base" "$docs_only"
assert_exit "PR with website changes fails" 1 bash "$SCRIPT" "$base" "$with_website"
assert_exit "sync bot on the sync branch passes" 0 \
  WEBSITE_SYNC_BOT="$bot" PR_AUTHOR="$bot" PR_BRANCH=docs/website-sync bash "$SCRIPT" "$base" "$with_website"
assert_exit "sync bot on an embargo sync branch passes" 0 \
  WEBSITE_SYNC_BOT="$bot" PR_AUTHOR="$bot" PR_BRANCH=embargo/work-sync-main bash "$SCRIPT" "$base" "$with_website"
assert_exit "sync bot on another branch fails" 1 \
  WEBSITE_SYNC_BOT="$bot" PR_AUTHOR="$bot" PR_BRANCH=fix/website bash "$SCRIPT" "$base" "$with_website"
assert_exit "sync branch name inside another branch fails" 1 \
  WEBSITE_SYNC_BOT="$bot" PR_AUTHOR="$bot" PR_BRANCH=x/docs/website-sync bash "$SCRIPT" "$base" "$with_website"
assert_exit "sync branch name with a suffix fails" 1 \
  WEBSITE_SYNC_BOT="$bot" PR_AUTHOR="$bot" PR_BRANCH=docs/website-sync-2 bash "$SCRIPT" "$base" "$with_website"
assert_exit "author with read access on the sync branch fails" 1 \
  WEBSITE_SYNC_BOT="$bot" PR_AUTHOR=someone PR_AUTHOR_PERMISSION=read PR_BRANCH=docs/website-sync \
  bash "$SCRIPT" "$base" "$with_website"
assert_exit "author with write access passes" 0 \
  PR_AUTHOR=someone PR_AUTHOR_PERMISSION=write PR_BRANCH=fix/website bash "$SCRIPT" "$base" "$with_website"
assert_exit "author with admin access passes" 0 \
  PR_AUTHOR=someone PR_AUTHOR_PERMISSION=admin PR_BRANCH=fix/website bash "$SCRIPT" "$base" "$with_website"
assert_exit "permission is matched whole" 1 \
  PR_AUTHOR=someone PR_AUTHOR_PERMISSION=rewrite PR_BRANCH=fix/website bash "$SCRIPT" "$base" "$with_website"
assert_exit "empty author never matches an unset bot" 1 \
  PR_AUTHOR= PR_BRANCH=docs/website-sync bash "$SCRIPT" "$base" "$with_website"

# Pre-commit mode checks the staged website/ against its manifest.
git -C "$TMP_DIR" reset -q --hard "$base"
echo edit >"$TMP_DIR/website/a.md"
git -C "$TMP_DIR" add website/a.md
assert_exit "staged hand edit fails" 1 bash "$SCRIPT"
echo synced >"$TMP_DIR/website/a.md"
echo synced >"$TMP_DIR/website/mirror.json"
git -C "$TMP_DIR" add website
assert_exit "staged sync output passes" 0 bash "$SCRIPT"
echo edit >"$TMP_DIR/website/a.md"
assert_exit "unstaged edit after staged sync output passes" 0 bash "$SCRIPT"
git -C "$TMP_DIR" rm -q --cached website/mirror.json
assert_exit "staged website change without a manifest fails" 1 bash "$SCRIPT"
git -C "$TMP_DIR" reset -q --hard "$base"
echo d3 >"$TMP_DIR/docs/d.md"
git -C "$TMP_DIR" add docs/d.md
assert_exit "staged change outside website passes" 0 bash "$SCRIPT"

echo "check-read-only.sh: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
