#!/bin/sh
# The tag lookup and the attestation are independent of the release assets.
set -eu

archive=$1
tag=$2
repo=NSXBet/fastvuln

fail() {
  printf 'fastvuln: %s\n' "$*" >&2
  exit 1
}

object() {
  gh api --hostname github.com "repos/$repo/git/$1" --jq '.object | [.type, .sha] | @tsv'
}

command -v gh >/dev/null 2>&1 || fail "GitHub CLI is required to verify release provenance"
ref=$(object "ref/tags/$tag") || fail "could not resolve release tag $tag"
tab=$(printf '\t')
# Annotated tags name tag objects. Use the commit they ultimately point to.
for _ in 1 2 3 4 5 6 7 8; do
  kind=${ref%%"$tab"*}
  sha=${ref#*"$tab"}
  if ! printf '%s\n' "$sha" | grep -Eq '^[0-9a-f]{40}$'; then
    fail "invalid object for release tag $tag"
  fi
  case $kind in
    commit)
      gh attestation verify "$archive" --hostname github.com --repo "$repo" \
        --signer-workflow "$repo/.github/workflows/release.yml" \
        --source-ref "refs/tags/$tag" --source-digest "$sha" --deny-self-hosted-runners ||
        fail "provenance verification failed for ${archive##*/}"
      exit 0
      ;;
    tag) ref=$(object "tags/$sha") || fail "could not peel release tag $tag" ;;
    *) fail "release tag $tag does not point to a commit" ;;
  esac
done
fail "too many nested tags for $tag"
