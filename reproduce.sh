#!/bin/sh
# Rebuild the vpnetd-sgx enclave at a given tag or commit and print its
# MRENCLAVE, to compare with what vpnet-verifier reports for the live servers.
#
# usage: ./reproduce.sh [ref]          (default: latest release tag)
# env:   CA_VERSION=<ubuntu ca-certificates version>  (default: see below)
# needs: git, docker, make, curl, python3
#
# The upstream build is deterministic except for two inputs this script pins
# so that a build today gives the same MRENCLAVE as the original one:
#
#  * /etc/ssl/certs/ca-certificates.crt of the build image is embedded in the
#    enclave (enclave.json "files"), and the Dockerfile installs whatever
#    ca-certificates version Ubuntu ships on the day of the build. We install
#    the newest version Ubuntu had published for noble at the commit's date.
#
#  * Go embeds source paths in the binary. The Makefile mounts $HOME/go at
#    /go, which Go only uses when the build uid has no home directory in the
#    image (as on GitHub's runners, uid 1001). If the uid is 1000, the image's
#    "ubuntu" user, the module cache lands in /home/ubuntu/go instead and the
#    paths differ. We remove that user from the image.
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
COMMIT=$(git rev-parse HEAD)
COMMIT_DATE=$(git show -s --format=%cI HEAD)
echo "building $REF ($COMMIT, committed $COMMIT_DATE)" >&2

if [ -z "${CA_VERSION:-}" ]; then
	CA_VERSION=$(curl -fsS "https://api.launchpad.net/1.0/ubuntu/+archive/primary?ws.op=getPublishedBinaries&binary_name=ca-certificates&exact_match=true&distro_arch_series=https://api.launchpad.net/1.0/ubuntu/noble/amd64&ws.size=200" |
		python3 -I -c '
import json, sys
from datetime import datetime
cutoff = datetime.fromisoformat(sys.argv[1])
best = None
for e in json.load(sys.stdin)["entries"]:
    if e["pocket"] not in ("Release", "Updates", "Security") or not e["date_published"]:
        continue
    published = datetime.fromisoformat(e["date_published"])
    if published <= cutoff and (best is None or published > best[0]):
        best = (published, e["binary_package_version"])
if best is None:
    sys.exit("no ca-certificates version published before " + sys.argv[1])
print(best[1])
' "$COMMIT_DATE")
fi
echo "using ca-certificates $CA_VERSION" >&2

# The ref's own Dockerfile (pinned ego / edgelessrt versions), then the two
# pins above, tagged ubuntu-ego so the ref's Makefile uses it unchanged.
# ca-certificates is purged rather than downgraded: a downgrade keeps the
# newer /etc/ca-certificates.conf, which changes the order of the bundle.
docker build -q -t ubuntu-ego-base . >&2
docker build -q -t ubuntu-ego - >&2 <<EOF
FROM ubuntu-ego-base
RUN apt-get update -qq \
 && dpkg --purge --force-depends ca-certificates \
 && apt-get install -y -qq ca-certificates=$CA_VERSION \
 && rm -rf /var/lib/apt/lists/* && (userdel -r ubuntu 2>/dev/null || true)
EOF

mkdir -p "$WORK/home/go/.cache"
HOME="$WORK/home" make >&2

MRENCLAVE=$(docker run --rm -v "$PWD":/src -w /src --user "$(id -u):$(id -g)" \
	ubuntu-ego ego uniqueid vpnetd-sgx 2>/dev/null | tr -d '[:space:]')
echo "ref=$REF commit=$COMMIT ca-certificates=$CA_VERSION mrenclave=$MRENCLAVE"
