#!/bin/bash
# Idempotent fix pass: re-sign ALL .cer with corrected subject-PP mapping, then regenerate manifests.
set -u
export PQ_KEYSTORE=/data/keystore
cd /r/pipeline
(cd /data/original && find . -name '*.cer' | sed 's|^\./||' | sort) > /data/cer-paths.txt
echo "cer paths: $(wc -l < /data/cer-paths.txt)"
mkdir -p reports-cerfix reports-regen
if [ "${1:-}" != --manifests-only ]; then
for alg in ecdsa-p256 falcon512 mldsa44 mldsa65; do
  s=$(date +%s)
  python3 resign_pipeline.py resign --input-root /data/original --output-root /data/full --algorithm $alg --limit 1000000 --workers 8 --chunk-size 64 --paths-file /data/cer-paths.txt 2>/tmp/err_$alg.txt | grep -v faulthandler > reports-cerfix/cerfix-$alg.json
  echo "cerfix $alg seconds=$(( $(date +%s) - s ))"
  python3 -c "import json;t=open('reports-cerfix/cerfix-$alg.json').read();d=json.loads(t[t.index('{'):]);print(' files',d.get('files'),'failed',len(d.get('failed_objects',[])),d.get('failed_objects',[])[:2])"
done
fi
for alg in ecdsa-p256 falcon512 mldsa44 mldsa65; do
  s=$(date +%s)
  log=reports-regen/regen-$alg.log
  if ! python3 regen_manifests.py --tree /data/full/$alg --original /data/original --algorithm $alg --report reports-regen/regen-$alg.json > "$log" 2>&1; then
    tail -n 40 "$log" >&2
    exit 1
  fi
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); s=d["stats"]; print(s); sys.exit(bool(d.get("problems") or s.get("manifest_entries_bad")))' "reports-regen/regen-$alg.json"
  echo "regen $alg seconds=$(( $(date +%s) - s ))"
done
echo FIXDONE
