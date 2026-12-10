#!/usr/bin/env bash
# Fetch the pure-Python PQC reference implementations this project depends on.
# They are NOT vendored in this repo; this script clones them into third_party/
# and pins the exact commits the results were produced with.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p third_party

clone_pin () {  # url dir sha
  local url="$1" dir="third_party/$2" sha="$3"
  if [ -d "$dir/.git" ]; then
    echo "== $dir exists, fetching"; git -C "$dir" fetch -q origin
  else
    echo "== cloning $url -> $dir"; git clone -q "$url" "$dir"
  fi
  git -C "$dir" checkout -q "$sha"
  echo "   pinned at $sha"
}

clone_pin https://github.com/GiacomoPope/dilithium-py.git dilithium-py 9a462683e14f00bfde14e7c885569b52253cabc8
clone_pin https://github.com/tprest/falcon.py.git        falcon.py    5145a818c9512b4a443507d3375e75dae3076af6
clone_pin https://github.com/colinxu2020/slhdsa.git      slhdsa       588ea1028003bf5608a92bae1d8d76abaa7274a2

echo "Done. third_party/ is on the project .gitignore and is never committed."
