#!/usr/bin/env bash

if [ "$1" = "" ]; then
    echo "ERROR: paramater needed"
    exit 2
fi

INPUT=$1
ROOTDIR=$(git rev-parse --show-toplevel || echo ".")
if [ "$PWD" != "$ROOTDIR" ]; then
    # shellcheck disable=SC2164
    cd "$ROOTDIR";
fi

# renovate: datasource=docker depName=kindest/node
K8S_LATEST_VERSION=1.37.0

get_docker_md5() {
  docker_md5=$(find build .github/data/version.txt internal/configs/njs internal/configs/oidc -type f ! -name "*.md" -exec md5sum {} + | LC_ALL=C sort  | md5sum | awk '{ print $1 }')
  echo "${docker_md5:0:8}"
}

get_go_code_md5() {
  find . -type f \( -name "*.go" -o -name go.mod -o -name go.sum -o -name "*.tmpl" -o -name "version.txt" \) -not -path "./site*" -not -path "./hack/website/*" -exec md5sum {} + | LC_ALL=C sort  | md5sum | awk '{ print $1 }'
}

get_tests_md5() {
  find tests perf-tests .github/data/version.txt -type f -exec md5sum {} + | LC_ALL=C sort  | md5sum | awk '{ print $1 }'
}

get_chart_md5() {
  find charts .github/data/version.txt config/crd/bases -type f -exec md5sum {} + | LC_ALL=C sort  | md5sum | awk '{ print $1 }'
}

get_actions_md5() {
  exclude_list="$(dirname $0)/exclude_ci_files.txt"
  find_command="find .github -type f -not -path '${exclude_list}'"
  while IFS= read -r file
  do
    find_command+=" -not -path '$file'"
  done < "$exclude_list"

  find_command+=" -exec md5sum {} +"
  eval "$find_command" | LC_ALL=C sort  | md5sum | awk '{ print $1 }'
}

get_build_tag() {
  echo "$(get_docker_md5) $(get_go_code_md5)" | md5sum | awk '{ print $1 }'
}

get_stable_tag() {
  echo "$(get_build_tag) $(get_tests_md5) $(get_chart_md5) $(get_actions_md5)" | md5sum | awk '{ print $1 }'
}

get_additional_tag() {
  if [[ ${REF} =~ /merge$ ]]; then
    pr=${REF%*/merge}
    echo "pr-${pr##*/}"
  else
    echo "${REF//\//-}"
  fi
}

get_k8s_latest_version() {
  echo "$K8S_LATEST_VERSION"
}

# Outputs non_code_only=true if every changed file is docs or repo tooling that no image build or test reads
get_non_code_only() {
  code_files=$(git diff --name-only HEAD^ | grep -Ev '(\.md$|^docs/|^examples/|^website/|^hack/website/)' |
    grep -Ev '^(\.pre-commit-config\.yaml|renovate\.json|\.github/ISSUE_TEMPLATE/.*)$')
  if [ -z "$code_files" ]; then
    echo "non_code_only=true"
  else
    echo "non_code_only=false"
  fi
}

get_lts_tags() {
  git tag --sort=-version:refname | grep -E -- '-lts-r[0-9]+' | awk -F'-r' '!seen[$1]++' | head -n3 | jq -R -s -c 'split("\n")[:-1]'
}

# Image tags to publish for release <version> on <date>: always X.Y.Z and X.Y.Z-date,
# X.Y only if X.Y.Z is the newest X.Y.* release, latest only if it is the newest release.
# The version itself counts even before its git tag exists, as during release-publish.
get_release_tags() {
  local version=$1 date=$2 short versions
  if ! [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || ! [[ $date =~ ^[0-9]{8}$ ]]; then
    echo "ERROR: release_tags needs <X.Y.Z> <YYYYMMDD>, got '${version}' '${date}'" >&2
    exit 2
  fi
  short=${version%.*}
  versions=$( { git tag -l 'v*' | sed -n 's/^v\([0-9]*\.[0-9]*\.[0-9]*\)$/\1/p'; echo "$version"; } | sort -V)
  local tags=("$version" "${version}-${date}")
  if [ "$(awk -v p="${short}." 'index($0, p) == 1' <<< "$versions" | tail -n1)" = "$version" ]; then
    tags+=("$short")
  fi
  if [ "$(tail -n1 <<< "$versions")" = "$version" ]; then
    tags+=("latest")
  fi
  # No jq: pre-commit.ci has none, and the tags are already validated to [0-9.-] plus "latest".
  printf '[%s]\n' "$(printf '"%s"\n' "${tags[@]}" | paste -sd, -)"
}

case $INPUT in
  docker_md5)
    echo "docker_md5=$(get_docker_md5)"
    ;;

  go_code_md5)
    echo "go_code_md5=$(get_go_code_md5)"
    ;;

  build_tag)
    echo "build_tag=t-$(get_build_tag)"
    ;;

  stable_tag)
    echo "stable_tag=s-$(get_stable_tag)"
    ;;

  additional_tag)
    echo "additional_tag=$(get_additional_tag)"
    ;;

  k8s_latest_version)
    echo "k8s_latest=$(get_k8s_latest_version)"
    ;;

  non_code_only)
    get_non_code_only
    ;;

  lts_tags)
    echo "lts_tags=$(get_lts_tags)"
    ;;

  release_tags)
    release_tags=$(get_release_tags "$2" "$3") || exit $?
    echo "release_tags=${release_tags}"
    ;;

  *)
    echo "ERROR: option not found"
    exit 2
    ;;
esac
