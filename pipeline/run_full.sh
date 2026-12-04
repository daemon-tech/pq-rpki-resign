#!/bin/bash
# Full re-sign of the 2026 snapshot for all algorithms, data on the Docker volume (ext4).
set -u
export PQ_KEYSTORE=/data/keystore
cd /r/pipeline
OUT=/data/full
mkdir -p $OUT reports-full
W=$(python3 -c 'import os; print(os.cpu_count())')
echo "workers=$W"
for alg in original-copy ecdsa-p256 falcon512 mldsa44 mldsa65; do
  echo "=== $alg start $(date -u +%T) ==="
  s=$(date +%s.%N)
  python3 resign_pipeline.py resign --input-root /data/original --output-root $OUT --algorithm $alg --limit 1000000 --workers $W --chunk-size 64 2>/tmp/err_full_$alg.txt | grep -v faulthandler > /tmp/rep_full_$alg.json
  e=$(date +%s.%N)
  python3 -c "print('wall_seconds=%.1f' % ($e - $s))"
  python3 - "$alg" <<'EOF'
import json, sys
alg = sys.argv[1]
t = open(f"/tmp/rep_full_{alg}.json").read()
try:
    d = json.loads(t[t.index("{"):])
except Exception:
    print(t[-1500:]); sys.exit()
print("  files:", d.get("files"), "failed:", len(d.get("failed_objects", [])))
for f in d.get("failed_objects", [])[:3]: print("   ", f[:300])
EOF
  cp /tmp/rep_full_$alg.json reports-full/full-$alg.json
  echo "  output files: $(find $OUT/$alg -type f | wc -l) bytes: $(du -sb $OUT/$alg | cut -f1)"
done
echo FULLDONE