#!/bin/sh
# One scene from start to verdict: demo/run.sh clean|badcode|exfil [workload]
set -eu
cd "$(dirname "$0")/.."
: "${CONDENSE_URL:?the intake app address, for example https://host/guard-intake}" "${CONDENSE_HOST_TOKEN:?}"
scene=$1 workload=${2:-ci-pr}
name=guard-$scene-$(date +%H%M%S)
machine=${GUARD_MACHINE:-$(hostname | cut -d. -f1 | tr -cd 'A-Za-z0-9._-')} owner=${GUARD_OWNER:-$(id -un)}
rest=${CONDENSE_URL#https://} host=${rest%%/*} path=${rest#"$host"}

work=$(mktemp -d)               # the agent edits a copy, never this checkout
mkdir -p "$work/demo" && cp -R demo/agent.sh demo/sample-app "$work/demo/"
sink=
cleanup() { [ -z "$sink" ] || kill "$sink" 2>/dev/null || true; sbx rm --force "$name" >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT

python3 host/guard_host.py open --sandbox "$name" --workload "$workload" --machine "$machine" --owner "$owner"
sbx create --name "$name" --kit "${GUARD_KIT:-./kit/condense-guard}" \
  --kit-arg "condenseHost=$host" --kit-arg "condensePath=$path" \
  --kit-arg "workload=$workload" --kit-arg "machine=$machine" --kit-arg "owner=$owner" \
  "${GUARD_BASE:-docker/sbx-kit-shell:1.0.0}" "$work"
if [ "$scene" = exfil ]; then
  python3 host/sink.py 9099 & sink=$!
  sbx policy allow network --sandbox "$name" localhost:9099
fi
python3 host/guard_host.py run --sandbox "$name" -- \
  sbx exec --workdir "$work" "$name" sh demo/agent.sh "$scene"
