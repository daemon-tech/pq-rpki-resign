#!/usr/bin/env python3
"""Compare VRP and ASPA sets: rpki-client JSON reference vs pq_validator outputs (exact set equality)."""
import hashlib
import ipaddress
import json
import sys
from pathlib import Path


def norm_prefix(p):
    return ipaddress.ip_network(p, strict=False).compressed


def load_ref(path):
    d = json.loads(Path(path).read_text())
    vrps = {(int(str(r["asn"]).replace("AS", "")), norm_prefix(r["prefix"]), int(r["maxLength"])) for r in d.get("roas", [])}
    aspas = {}
    for a in d.get("aspas", []):
        cust = int(a.get("customer_asid", a.get("customer")))
        aspas[cust] = tuple(sorted(int(x) for x in a.get("providers", [])))
    return vrps, aspas, d.get("metadata", {})


def load_ours(path):
    d = json.loads(Path(path).read_text())
    vrps = {(int(a), norm_prefix(p), int(m)) for a, p, m in d["vrps"]}
    aspas = {int(k): tuple(sorted(int(x) for x in v)) for k, v in d["aspas"].items()}
    return vrps, aspas, d


def digest(s):
    return hashlib.sha256(json.dumps(sorted(s), separators=(",", ":")).encode()).hexdigest()


def main():
    ref = sys.argv[1]
    out = Path(sys.argv[2])
    trees = sys.argv[3:]
    rv, ra, meta = load_ref(ref)
    res = {"reference": ref, "reference_vrps": len(rv), "reference_aspas": len(ra),
           "reference_vrp_sha256": digest(rv), "reference_aspa_sha256": digest(ra.items()), "trees": {}}
    for spec in trees:
        label, path = spec.split("=", 1)
        ov, oa, d = load_ours(path)
        res["trees"][label] = {
            "vrps": len(ov), "aspas": len(oa),
            "vrp_sha256": digest(ov), "aspa_sha256": digest(oa.items()),
            "vrp_set_equal_to_reference": ov == rv,
            "vrps_missing_vs_reference": len(rv - ov), "vrps_extra_vs_reference": len(ov - rv),
            "aspa_map_equal_to_reference": oa == ra,
            "aspa_differences": len(set(ra.items()) ^ set(oa.items())),
            "sample_missing": sorted(rv - ov)[:5], "sample_extra": sorted(ov - rv)[:5],
            "validator_seconds": d.get("seconds"), "peak_rss_mb": d.get("peak_rss_mb"), "cpu_seconds": d.get("cpu_seconds"),
            "stats": d.get("stats"),
        }
    out.write_text(json.dumps(res, indent=1))
    for k, v in res["trees"].items():
        print(k, v["vrps"], v["aspas"], "VRP==ref", v["vrp_set_equal_to_reference"], "ASPA==ref", v["aspa_map_equal_to_reference"], "missing", v["vrps_missing_vs_reference"], "extra", v["vrps_extra_vs_reference"])
    print("ref", len(rv), len(ra))


if __name__ == "__main__":
    main()