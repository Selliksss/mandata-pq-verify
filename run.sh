#!/usr/bin/env bash
# Reproduce the run against the pinned commit.
#
# Clones Mandata at the pinned commit, then runs the verifier against the
# vector directories. Nothing is fetched at run time beyond that one clone.
set -euo pipefail

COMMIT=e55b4853be7e7027ae7e216a0c1335228bb8d0d6
REPO=https://github.com/mandataformat/mandata
DIR=.mandata

if [ ! -d "$DIR/.git" ]; then
  git clone --quiet "$REPO" "$DIR"
fi
git -C "$DIR" fetch --quiet --depth 1 origin "$COMMIT"
git -C "$DIR" checkout --quiet "$COMMIT"

echo "vectors from $DIR at $(git -C "$DIR" rev-parse HEAD)"
echo

go run main.go "$DIR/spec"
