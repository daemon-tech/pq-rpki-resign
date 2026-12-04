#!/bin/bash
# Per-CA-key fix (ca_identity.py) + manifest regeneration of touched directories, all 4 trees in parallel.
export PQ_KEYSTORE=/data/keystore
cd /r/pipeline
mkdir -p reports-multica
one() {
  alg=$1
  python3 multica_fix.py --algorithm $alg --report reports-multica/multica-$alg.json --manifest-list reports-multica/mfts-$alg.txt > reports-multica/multica-$alg.log 2>&1
  python3 regen_manifests.py --tree /data/full/$alg --original /data/original --algorithm $alg --only-file reports-multica/mfts-$alg.txt --report reports-multica/regen-$alg.json > reports-multica/regen-$alg.log 2>&1
  echo "$alg done $(date +%T)"
}
for alg in ecdsa-p256 falcon512 mldsa44 mldsa65; do one $alg & done
wait
echo MULTICADONE