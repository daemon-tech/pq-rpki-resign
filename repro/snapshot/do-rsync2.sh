#!/bin/bash
set -u
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null 2>&1 && apt-get install -y -qq rsync >/dev/null 2>&1
sync_one() {
  name=$1; url=$2; dest=$3
  for attempt in 1 2 3 4 5 6; do
    echo "=== $name attempt $attempt START $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
    s=$(date +%s)
    rsync -a --partial --stats --timeout=300 "$url" "$dest" > "/logs/$name-rsync-a$attempt.log" 2>&1
    rc=$?
    e=$(date +%s)
    echo "=== $name attempt $attempt END $(date -u +%Y-%m-%dT%H:%M:%SZ) exit=$rc seconds=$((e-s)) ==="
    [ $rc -eq 0 ] && break
    sleep 5
  done
}
sync_one ripe rsync://rpki.ripe.net/repository/ /data/original/ripe/ &
sync_one apnic-member rsync://rpki.apnic.net/member_repository/ /data/original/apnic-member/ &
wait
echo "=== disk ==="
du -sh /data/original/*