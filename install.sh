#!/bin/sh
# Installs the fastvuln CLI from a GitHub release (Linux and macOS).
#
#   curl -fsSL https://raw.githubusercontent.com/NSXBet/fastvuln/main/install.sh | sh
#
# Environment:
#   FASTVULN_VERSION      a release tag such as v1.2.3 (default: the latest)
#   FASTVULN_INSTALL_DIR  where the binary goes (default: ~/.local/bin)
#   FASTVULN_RELEASES     the releases URL, for a mirror
#                         (default: https://github.com/NSXBet/fastvuln/releases)
#   FASTVULN_INSTALL_VERIFY  trusted local verifier script (archive path, tag)
#
# By default, the archive is checked against the release's checksums.txt. That catches a
# corrupt or cut-off download; it does not protect against a release that was
# itself tampered with, because both files come from the same place.
set -eu

# Everything runs from main, called on the last line, so a script cut off
# half way through its download runs nothing.
main() {
  releases=${FASTVULN_RELEASES:-https://github.com/NSXBet/fastvuln/releases}
  dir=${FASTVULN_INSTALL_DIR:-$HOME/.local/bin}

  case $(uname -s) in
    Linux) os=linux ;;
    Darwin) os=darwin ;;
    *) fail "no binary for $(uname -s) here; on Windows use: npm install -g fastvuln" ;;
  esac
  case $(uname -m) in
    x86_64 | amd64) arch=amd64 ;;
    aarch64 | arm64) arch=arm64 ;;
    *) fail "no binary for the $(uname -m) architecture" ;;
  esac

  need curl
  need tar

  tag=${FASTVULN_VERSION:-}
  if [ -z "$tag" ]; then
    # /releases/latest redirects to /releases/tag/<tag>.
    latest=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "$releases/latest") ||
      fail "could not reach $releases/latest"
    tag=${latest##*/}
    case $tag in
      v[0-9]*) ;;
      *) fail "no release found at $releases" ;;
    esac
  fi
  case $tag in v*) ;; *) tag=v$tag ;; esac

  asset="fastvuln_${tag#v}_${os}_${arch}.tar.gz"
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT

  say "downloading fastvuln $tag ($os/$arch)"
  curl -fsSL -o "$tmp/$asset" "$releases/download/$tag/$asset" ||
    fail "could not download $releases/download/$tag/$asset"
  if [ -n "${FASTVULN_INSTALL_VERIFY:-}" ]; then
    sh "$FASTVULN_INSTALL_VERIFY" "$tmp/$asset" "$tag"
  else
    if has sha256sum; then
      sum="sha256sum"
    elif has shasum; then
      sum="shasum -a 256"
    else
      fail "sha256sum or shasum is required to check the download"
    fi
    curl -fsSL -o "$tmp/checksums.txt" "$releases/download/$tag/checksums.txt" ||
      fail "could not download the checksums of $tag"

    want=$(awk -v f="$asset" '$2 == f { print $1 }' "$tmp/checksums.txt")
    got=$($sum "$tmp/$asset" | awk '{ print $1 }')
    [ -n "$want" ] || fail "checksums.txt of $tag does not list $asset"
    [ "$want" = "$got" ] || fail "checksum mismatch for $asset: expected $want, got $got"
  fi

  tar -xzf "$tmp/$asset" -C "$tmp" fastvuln
  mkdir -p "$dir"
  # Copy beside the target, then rename: a hook that is running the old
  # binary never sees half a file.
  cp "$tmp/fastvuln" "$dir/.fastvuln.$$"
  chmod 755 "$dir/.fastvuln.$$"
  mv -f "$dir/.fastvuln.$$" "$dir/fastvuln"

  say "installed $("$dir/fastvuln" version) to $dir/fastvuln"
  case ":$PATH:" in
    *":$dir:"*) ;;
    *)
      say ""
      say "$dir is not on your PATH. Add it in your shell profile:"
      say "  export PATH=\"$dir:\$PATH\""
      ;;
  esac
  say ""
  say "next:"
  say "  fastvuln sync              # download the database"
  say "  fastvuln service install   # keep it fresh in the background"
  say "  fastvuln hook install pnpm # or poetry, composer; see the install hooks guide"
}

has() { command -v "$1" >/dev/null 2>&1; }
need() { has "$1" || fail "$1 is required"; }
say() { printf '%s\n' "$*"; }
fail() {
  printf 'fastvuln install: %s\n' "$*" >&2
  exit 1
}

main "$@"
