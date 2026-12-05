#!/usr/bin/env bash
set -euo pipefail

FORCE_BUMP="${FORCE_BUMP:-auto}"
OUTPUT_FILE="${OUTPUT_FILE:-${GITHUB_OUTPUT:-}}"

latest_tag="$(git tag --merged HEAD --list 'v[0-9]*' --sort=v:refname | tail -n 1)"
latest_version="${latest_tag#v}"

case "$FORCE_BUMP" in
  auto)
    if [ -z "$latest_tag" ]; then
      next_version="$(convco version --bump --initial-bump-version 0.1.0)"
    else
      next_version="$(convco version --bump)"
    fi
    ;;
  patch|minor|major)
    if [ -z "$latest_tag" ]; then
      next_version="$(convco version "--$FORCE_BUMP" --initial-bump-version 0.1.0)"
    else
      next_version="$(convco version "--$FORCE_BUMP")"
    fi
    ;;
  *)
    echo "error: invalid FORCE_BUMP '$FORCE_BUMP' (expected auto, patch, minor, or major)" >&2
    exit 1
    ;;
esac

if [[ ! "$next_version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
  echo "error: convco computed invalid semantic version '$next_version'" >&2
  exit 1
fi

if [ -n "$latest_version" ] && [ "$next_version" = "$latest_version" ]; then
  should_release="false"
  release_version="$latest_version"
  release_tag="$latest_tag"
  echo "plan-release: no releasable commits since $latest_tag (should_release=false)" >&2
else
  release_version="$next_version"
  release_tag="v$next_version"
  if git rev-parse -q --verify "refs/tags/$release_tag" >/dev/null; then
    echo "error: release tag '$release_tag' already exists" >&2
    exit 1
  fi
  should_release="true"
  echo "plan-release: ${latest_tag:-none} -> $release_tag (bump=$FORCE_BUMP, should_release=true)" >&2
fi

if [ -n "$OUTPUT_FILE" ]; then
  {
    echo "should_release=$should_release"
    echo "version=$release_version"
    echo "tag=$release_tag"
  } >> "$OUTPUT_FILE"
else
  echo "should_release=$should_release"
  echo "version=$release_version"
  echo "tag=$release_tag"
fi
