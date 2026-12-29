#!/bin/sh
# Rebuild the collector binaries and the baseline rules inside the kit.
set -eu
cd "$(dirname "$0")/.."
python3 -c 'import json; print(json.dumps(json.load(open("config/rules.json"))["baseline"], indent=2))' > kit/condense-guard/baseline.json
mkdir -p kit/condense-guard/bin
for arch in amd64 arm64; do
  (cd collector && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -ldflags="-s -w" -o ../kit/condense-guard/bin/guard-linux-$arch .)
done
ls -l kit/condense-guard/bin
