#!/bin/bash
# Reproduce the frozen experiment in a dedicated Docker volume.
set -euo pipefail
export MSYS_NO_PATHCONV=1
ROOT=$(cd "$(dirname "$0")/.." && pwd)
IMG=pq-liboqs:0.16.0
RPKI_CLIENT=rpki/rpki-client@sha256:9db979147867987826f3c68731f4f2ebd34ef9874720cb791d4c1d7cb8961540
usage() { echo "Usage: bash repro/run_all.sh --volume NAME --rib FILE [--use-local-image] [--check-inputs]" >&2; }
fail() { echo "$*" >&2; exit 1; }
VOL= RIB= CHECK=0 LOCAL=0
while (( $# )); do
  case "$1" in
    --volume|--rib) (( $# >= 2 )) || { usage; exit 2; }; [ "$1" = --volume ] && VOL=$2 || RIB=$2; shift 2 ;;
    --use-local-image) LOCAL=1; shift ;;
    --check-inputs) CHECK=1; shift ;;
    *) usage; exit 2 ;;
  esac
done
[[ "$VOL" =~ ^[a-zA-Z0-9][a-zA-Z0-9_.-]+$ && "$VOL" != pqdata ]] || fail 'Use a separate Docker volume, not pqdata.'
[[ -f "$RIB" && -r "$RIB" && -s "$RIB" ]] || fail 'Supply the frozen Route Views RIB with --rib.'
DIST="$ROOT/results/bgpsec/as-path-distribution.json"
[[ -s "$DIST" ]] || fail 'Missing results/bgpsec/as-path-distribution.json.'
RIB_HASH=cf6b9e8303fbbd18a9e34c47dd93702bebbef974266b15371ab89e2bc192b4d4
if command -v sha256sum >/dev/null; then
  read -r hash _ < <(sha256sum -- "$RIB")
else
  read -r hash _ < <(shasum -a 256 -- "$RIB")
fi
[[ "$hash" == "$RIB_HASH" ]] || fail 'Route Views input fails SHA-256 verification.'
docker volume inspect "$VOL" >/dev/null || fail "Restore the frozen snapshot into $VOL first."
host_path() { if command -v cygpath >/dev/null; then cygpath -am "$1"; else printf '%s\n' "$1"; fi; }
HOST_ROOT=$(host_path "$ROOT")
HOST_RIB=$(host_path "$RIB")
if (( !LOCAL )); then
  docker build -t "$IMG" -f "$HOST_ROOT/pipeline/Dockerfile.liboqs" "$HOST_ROOT/pipeline"
else
  docker image inspect "$IMG" >/dev/null
fi
docker run --rm --pull never --network none \
  --mount "type=volume,source=$VOL,target=/data,readonly" \
  --mount "type=bind,source=$HOST_ROOT,target=/r,readonly" "$IMG" bash -ec '
    set -o pipefail
    test "$(find /data -mindepth 1 -maxdepth 1 -printf "%f\n")" = original
    cd /data/original
    sha256sum --quiet -c /r/repro/dataset-manifest.sha256
    test "$(find . -type f | wc -l)" = "$(wc -l < /r/repro/dataset-manifest.sha256)"
  '
echo INPUTS_OK
(( CHECK == 0 )) || exit 0
run() {
  docker run --rm --pull never --network none \
    --mount "type=volume,source=$VOL,target=/data" \
    --mount "type=bind,source=$HOST_ROOT,target=/r" \
    -e PQ_KEYSTORE=/data/keystore -w /r/pipeline "$IMG" "$@"
}

# The reference is written to the run volume, never read from committed results.
TAG="pqr-$$-$RANDOM"
NET="$TAG-net"
docker network create --internal "$NET" >/dev/null
cleanup() {
  docker rm -f "$TAG-ripe" "$TAG-apnic" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT
ref_mounts=(--network "$NET" --mount "type=bind,source=$HOST_ROOT,target=/r,readonly")
docker run -d --name "$TAG-ripe" --network-alias rpki.ripe.net "${ref_mounts[@]}" \
  --mount "type=volume,source=$VOL,target=/data,readonly" \
  --entrypoint sh "$RPKI_CLIENT" /r/validation-ref/rsyncd/serve.sh /data/original ripe /r/tal
docker run -d --name "$TAG-apnic" --network-alias rpki.apnic.net "${ref_mounts[@]}" \
  --mount "type=volume,source=$VOL,target=/data,readonly" \
  --entrypoint sh "$RPKI_CLIENT" /r/validation-ref/rsyncd/serve.sh /data/original apnic x
sleep 5
docker run --rm "${ref_mounts[@]}" --mount "type=volume,source=$VOL,target=/data" \
  --entrypoint sh "$RPKI_CLIENT" /r/validation-ref/rpki_client_local.sh \
  original-rsa /r/tal/ripe-ncc-ta.tal /r/validation-ref/tals/apnic-original.tal /data/repro-reference
cleanup
trap - EXIT

run bash -o pipefail -e run_full.sh
run bash -o pipefail -e run_cerfix.sh
run bash -o pipefail -e run_multica.sh
run python3 make_experimental_ta.py --ta-template /r/tal/ripe-ncc-ta.cer
run bash -ec 'python3 crl_tafix.py > reports-regen/crl-tafix.json'
run bash -o pipefail -e run_tafix.sh
run bash val_post.sh /data/repro-reference/original-rsa/json
run bash comp_post.sh
docker run --rm --pull never --network none --cpuset-cpus 0 \
  --mount "type=bind,source=$HOST_ROOT,target=/r" -w /r/pipeline "$IMG" \
  python3 bench_ops_all.py --output /r/results/benchmarks/bench-ops-single-thread.json
run python3 analysis.py /data/components /r/results/benchmarks/bench-ops-single-thread.json /r/results/analysis
docker run --rm --pull never --network none \
  --mount "type=bind,source=$HOST_ROOT,target=/r" \
  --mount "type=bind,source=$HOST_RIB,target=/input/rib.20261203.0000.bz2,readonly" \
  -w /r/bgpsec "$IMG" python3 bgpsec_rfc8205.py /input/rib.20261203.0000.bz2 \
  /r/results/bgpsec/as-path-distribution.json /r/results/bgpsec/bgpsec-rfc8205-results.json 10000
run bash -ec 'cp -a /data/repro-reference/original-rsa/. /r/results/validation-ref/rpki-client-9.9/original-rsa/'
run bash /r/repro/export_results.sh
echo REPRO_OK
