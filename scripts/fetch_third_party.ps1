# Fetch the pure-Python PQC reference implementations (not vendored in this repo).
# Clones them into third_party/ and pins the exact commits the results used.
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
New-Item -ItemType Directory -Force third_party | Out-Null

function Clone-Pin($url, $dir, $sha) {
  $path = "third_party/$dir"
  if (Test-Path "$path/.git") { Write-Host "== $path exists, fetching"; git -C $path fetch -q origin }
  else { Write-Host "== cloning $url -> $path"; git clone -q $url $path }
  git -C $path checkout -q $sha
  Write-Host "   pinned at $sha"
}

Clone-Pin "https://github.com/GiacomoPope/dilithium-py.git" "dilithium-py" "9a462683e14f00bfde14e7c885569b52253cabc8"
Clone-Pin "https://github.com/tprest/falcon.py.git"         "falcon.py"    "5145a818c9512b4a443507d3375e75dae3076af6"
Clone-Pin "https://github.com/colinxu2020/slhdsa.git"       "slhdsa"       "588ea1028003bf5608a92bae1d8d76abaa7274a2"

Write-Host "Done. third_party/ is on the project .gitignore and is never committed."
