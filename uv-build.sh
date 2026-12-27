#!/bin/bash
set -euo pipefail
ORIGIN=$(dirname -- "$(readlink -f -- "$0")")
cd -- "$ORIGIN"
rm -fr -- "$ORIGIN/dist"
uv build --out-dir dist .
uv build --out-dir dist cli
twine check dist/*
echo "upload commands:"
echo "twine upload --verbose  --repository testpypi dist/*"
echo "twine upload --verbose  dist/*"
