#!/bin/sh
# Installs the fastvuln release with install.sh from this checkout of the
# action (nothing is fetched to get the script), which checks the archive
# against the checksums.txt of the release, and puts it on the PATH of the
# steps that follow.
#
# Environment:
#   VERSION       the release tag, from resolve.sh
#   ACTION_PATH   github.action_path: where this checkout of the action is
#   RUNNER_TEMP   where the binary goes
#   GITHUB_PATH   the file the runner reads PATH additions from
#   FASTVULN_RELEASES  passed on to install.sh: a mirror of the releases URL
set -eu

dir=${RUNNER_TEMP:?}/fastvuln/bin
FASTVULN_VERSION=${VERSION:?} FASTVULN_INSTALL_DIR=$dir sh "${ACTION_PATH:?}/install.sh"
printf '%s\n' "$dir" >>"${GITHUB_PATH:?}"
"$dir/fastvuln" version
