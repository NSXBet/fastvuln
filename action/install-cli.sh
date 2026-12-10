#!/bin/sh
# Installs the fastvuln release with install.sh from this checkout of the
# action. It verifies provenance before extraction or execution and puts
# the binary on the PATH of the steps that follow.
#
# Environment:
#   VERSION       the release tag, from resolve.sh
#   ACTION_PATH   github.action_path: where this checkout of the action is
#   RUNNER_TEMP   where the binary goes
#   GITHUB_PATH   the file the runner reads PATH additions from
#   INPUT_RELEASE_ORIGIN  an explicit mirror of the releases URL
set -eu

dir=${RUNNER_TEMP:?}/fastvuln/bin
FASTVULN_VERSION=${VERSION:?} FASTVULN_INSTALL_DIR=$dir \
  FASTVULN_RELEASES=${INPUT_RELEASE_ORIGIN:-} \
  FASTVULN_INSTALL_VERIFY=${ACTION_PATH:?}/action/verify-archive.sh \
  sh "$ACTION_PATH/install.sh"
printf '%s\n' "$dir" >>"${GITHUB_PATH:?}"
"$dir/fastvuln" version
