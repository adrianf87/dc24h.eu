#!/usr/bin/env bash
set -euo pipefail
case "$1" in
  stage3)
    for bundle in /home/ci/tmp/evidence/stage3-*; do
      test -d "$bundle"
      cp -r -- "$bundle" "$2"
    done
    ;;
  stage4) cp -r -- /home/ci/tmp/evidence/. "$2" ;;
  *) exit 2 ;;
esac
