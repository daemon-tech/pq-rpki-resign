#!/bin/bash
set -u
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq rsync >/dev/null 2>&1
rsync --version | head -1
for src in ripe apnic; do
  if [ "$src" = ripe ]; then url="rsync://rpki.ripe.net/repository/"; else url="rsync://rpki.apnic.net/repository/"; fi
  echo "=== $src START $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
  s=$(date +%s)
  rsync -a --stats --timeout=300 "$url" "/data/original/$src/" > "/logs/$src-rsync.log" 2>&1
  rc=$?
  e=$(date +%s)
  echo "=== $src END $(date -u +%Y-%m-%dT%H:%M:%SZ) exit=$rc seconds=$((e-s)) ==="
done
echo "=== disk ==="
du -sh /data/original/*