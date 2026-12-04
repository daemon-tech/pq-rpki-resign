#!/bin/bash
# Copy results from the pqdata volume into results/ and write checksums (idempotent, copies only).
set -eu
ROOT=/r
R=/r/results
mkdir -p $R/validation $R/components $R/rrdp $R/experimental-ta
cp -f /data/validation/*.json $R/validation/ 2>/dev/null || true
cp -f /data/components/*.jsonl $R/components/
cp -f /data/rrdp/*.json $R/rrdp/
for a in original-rsa ecdsa-p256 falcon512 mldsa44 mldsa65; do mkdir -p $R/experimental-ta/$a; cp -f /data/experimental-ta/$a/ripe-ncc-ta.cer $R/experimental-ta/$a/; done
# dataset manifest of the unmodified snapshot (input) and per-tree digests of the re-signed outputs
if [ ! -s $ROOT/repro/dataset-manifest.sha256 ]; then (cd /data/original && find . -type f | sort | xargs -d '\n' sha256sum) > $ROOT/repro/dataset-manifest.sha256; fi
: > $ROOT/repro/tree-digests.txt
for t in original-copy ecdsa-p256 falcon512 mldsa44 mldsa65; do
  d=/data/full/$t
  echo "$t files=$(find $d -type f | wc -l) bytes=$(du -sb $d | cut -f1) sha256-of-sorted-file-hashes=$(cd $d && find . -type f | sort | xargs -d '\n' sha256sum | sha256sum | cut -d' ' -f1)" >> $ROOT/repro/tree-digests.txt
done
cd $ROOT && find results paper zenodo repro/dataset-manifest.sha256 repro/tree-digests.txt -type f | sort | xargs -d '\n' sha256sum > repro/SHA256SUMS
echo "EXPORTDONE $(wc -l < repro/SHA256SUMS) files checksummed"