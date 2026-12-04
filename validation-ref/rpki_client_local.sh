#!/bin/sh
# Reference validation against the run-local rsync daemons.
set -eu
label=${1:?missing label}
ripe=${2:?missing RIPE TAL}
apnic=${3:?missing APNIC TAL}
root=${4:-/r/results/validation-ref/rpki-client-9.9}
work=$(mktemp -d)
mkdir "$work/cache" "$work/out"
chmod 777 "$work" "$work/cache" "$work/out"
if ! /usr/bin/time -v timeout 3000 rpki-client -j -v -P 1796353200 \
  -d "$work/cache" -t "$ripe" -t "$apnic" "$work/out" > "$work/rplog.txt" 2> "$work/time.txt"; then
  tail -n 30 "$work/rplog.txt" "$work/time.txt" >&2
  exit 1
fi
test -s "$work/out/json"
dest="$root/$label"
mkdir -p "$dest"
cp "$work/out/json" "$work/rplog.txt" "$work/time.txt" "$dest/"
for extra in csv metrics; do
  if [ -f "$work/out/$extra" ]; then cp "$work/out/$extra" "$dest/"; fi
done
echo FRESH_REFERENCE_OK
