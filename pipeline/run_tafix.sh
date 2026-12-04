#!/bin/bash
export PQ_KEYSTORE=/data/keystore
cd /r/pipeline
for alg in ecdsa-p256 falcon512 mldsa44 mldsa65; do
  python3 regen_manifests.py --tree /data/full/$alg --original /data/original --algorithm $alg --only ripe/ripe-ncc-ta.mft --report reports-regen/regen-ta-$alg.json 2>&1 | grep -E '"(ta_issued_manifests|manifest_entries_verified_ok|manifest_entries_bad)"' | tr -d '\n '; echo " $alg"
done