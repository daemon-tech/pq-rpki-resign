#!/bin/bash
set -euo pipefail
cd /r/pipeline
ref=${1:?Supply the freshly generated rpki-client JSON}
test -s "$ref"
VT=2026-12-04T03:00:00Z
mkdir -p /data/validation
declare -A TREE=( [original-rsa]=original-copy [ecdsa-p256]=ecdsa-p256 [falcon512]=falcon512 [mldsa44]=mldsa44 [mldsa65]=mldsa65 )
args=()
for alg in original-rsa ecdsa-p256 falcon512 mldsa44 mldsa65; do
  t=/data/full/${TREE[$alg]}
  out=/data/validation/$alg.json
  echo "Validating $alg"
  if ! python3 pq_validator.py --tree "$t" --ta "/data/experimental-ta/$alg/ripe-ncc-ta.cer" --ta "$t/apnic/apnic-rpki-root-iana-origin.cer" --validation-time "$VT" --output "$out" > "/data/validation/$alg.log" 2>&1; then
    tail -n 40 "/data/validation/$alg.log" >&2
    exit 1
  fi
  args+=("$alg=$out")
done
python3 compare_payloads.py "$ref" /data/validation/compare-all.json "${args[@]}"
python3 - <<'PY'
import json
from pathlib import Path
d = json.loads(Path("/data/validation/compare-all.json").read_text())
expected = (
    505889, 3092,
    "db2a7910a2f3a129a6f5de83c9d80b063672ecfcaf6672f6ab364c9dcb0ebf3c",
    "e4d0ef3a3f2cfab34d7ba09d620de91290069b81d3f99f65eb8f7b8c22f9a0a0",
)
actual = tuple(d[key] for key in ("reference_vrps", "reference_aspas", "reference_vrp_sha256", "reference_aspa_sha256"))
if actual != expected:
    raise SystemExit("Fresh reference does not match the published payload counts and hashes")
for alg, row in d["trees"].items():
    if not (row["vrp_set_equal_to_reference"] and row["aspa_map_equal_to_reference"]):
        raise SystemExit(f"{alg}: payload equivalence failed")
print("EQUIVALENCE_OK")
PY
for alg in falcon512 mldsa44 mldsa65; do
  out=/data/validation/negative-$alg.json
  echo "Running RIPE negative checks: $alg"
  python3 negative_tests.py --algorithm "$alg" --output "$out"
  python3 - "$out" <<'PY'
import json
import sys
from pathlib import Path
d = json.loads(Path(sys.argv[1]).read_text())
if not (len(d["cases"]) == 7 and d["all_rejected_as_expected"] and d["restored_matches_baseline"]):
    raise SystemExit(f"{d['algorithm']}: negative-test acceptance criteria failed")
PY
done
echo NEGATIVE_TESTS_OK
