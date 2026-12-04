#!/bin/bash
cd /r/pipeline
mkdir -p /data/components /data/rrdp
declare -A TREE=( [original-rsa]=original-copy [ecdsa-p256]=ecdsa-p256 [falcon512]=falcon512 [mldsa44]=mldsa44 [mldsa65]=mldsa65 )
for alg in original-rsa ecdsa-p256 falcon512 mldsa44 mldsa65; do
  t=/data/full/${TREE[$alg]}
  s=$(date +%s)
  python3 components.py $t /data/components/$alg.jsonl /data/experimental-ta/$alg/ripe-ncc-ta.cer $t/apnic/apnic-rpki-root-iana-origin.cer 2>&1 | tail -n 3
  echo "components $alg $(( $(date +%s) - s ))s lines=$(wc -l < /data/components/$alg.jsonl)"
done
for alg in original-rsa ecdsa-p256 falcon512 mldsa44 mldsa65; do
  python3 rrdp_size.py /data/full/${TREE[$alg]} $alg /data/rrdp/$alg.json &
done
wait
echo COMPDONE