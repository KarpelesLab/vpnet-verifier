#!/bin/sh
# Rebuild the vpnetd-sgx enclave at a given tag or commit and print its
# MRENCLAVE, to compare with the value published in the release (and with
# what vpnet-verifier reports for the live servers).
#
# usage: ./reproduce.sh [ref]          (default: latest release tag)
# needs: git, docker, make
set -eu

REPO=https://github.com/vpdotnet/vpnetd-sgx.git
REF=${1:-}

WORK=$(mktemp -d "${TMPDIR:-/tmp}/vpnetd-sgx.XXXXXX")
echo "working in $WORK" >&2
git clone -q "$REPO" "$WORK/src"
cd "$WORK/src"
if [ -z "$REF" ]; then
	REF=$(git describe --tags --abbrev=0 "$(git rev-list --tags --max-count=1)")
fi
git -c advice.detachedHead=false checkout -q "$REF"
echo "building $REF ($(git rev-parse HEAD))" >&2

# Each ref carries its own Dockerfile (pinned ego / edgelessrt versions), so
# always rebuild the image rather than reusing an older ubuntu-ego.
docker build -q -t ubuntu-ego . >&2

# The Makefile mounts $HOME/go as the Go cache: point it at the work dir so
# the build starts clean and does not touch the caller's cache.
mkdir -p "$WORK/home/go/.cache"
HOME="$WORK/home" make >&2

MRENCLAVE=$(docker run --rm -v "$PWD":/src -w /src --user "$(id -u):$(id -g)" \
	ubuntu-ego ego uniqueid vpnetd-sgx | tr -d '[:space:]')
echo "ref=$REF commit=$(git rev-parse HEAD) mrenclave=$MRENCLAVE"
