#!/usr/bin/env python3
"""Size tables, hybrid (composite) sizes, Merkle batching (ETH HotNets'26 config + sweep), crypto cost.

Inputs: components JSONL per tree (components.py), benchmark JSON (bench_ops_all.py).
All sizes are computed per object from MEASURED component lengths of the re-signed trees.
Models (not serialized objects):
  hybrid(A,B): object of PQ tree A plus the traditional/second components of tree B for the same path
               (composite = concatenation of component signatures and keys, as in
               draft-ietf-lamps-pq-composite-sigs; ASN.1 length-octet growth of <=2 bytes/field ignored).
  SLH-DSA-128s root (ETH config): every signature made by a trust-anchor key is 7856 bytes and the TA
               subject key is 32 bytes.
  Merkle batching: per publication point (directory), ROAs/manifests/ASPAs sorted by name, batches of B
               (or whole PP). Each batched object drops its CMS signature, EE-cert signature and EE public
               key and gains ceil(log2(batch))*32 proof bytes; each batch adds a 32-byte root and one
               CA signature (mean measured CA-signature length of that tree).
"""
import json
import math
import sys
from collections import defaultdict
from pathlib import Path

SLH_SIG, SLH_PK = 7856, 32
BATCH = {".roa", ".mft", ".asa"}
TYPES = [".cer", ".crl", ".mft", ".roa", ".asa"]


def load(path):
    rows = {}
    for line in open(path):
        r = json.loads(line)
        rows[r[0]] = r
    return rows


def object_sizes(base, extra=None, slh_root=False):
    """Return dict rel -> (ext, size, ca_sig_len, cms_sig_len, ee_pk_len) for a (possibly hybrid) config."""
    out = {}
    for rel, r in base.items():
        _, ext, size, isig, esig, epk, spk, ta = r[:8]
        if extra is not None:
            e = extra[rel]
            size += max(e[3], 0) + max(e[4], 0) + max(e[5], 0) + max(e[6], 0)
            isig += max(e[3], 0); esig += max(e[4], 0); epk += max(e[5], 0); spk += max(e[6], 0)
        if slh_root and ta:
            size += SLH_SIG - isig
            isig = SLH_SIG
            if ext == ".cer" and r[0].count("/") <= 1 and spk and _is_ta(rel):
                size += SLH_PK - spk
                spk = SLH_PK
        out[rel] = (ext, size, isig, esig, epk)
    return out


TA_FILES = {"apnic/apnic-rpki-root-iana-origin.cer"}


def _is_ta(rel):
    return rel in TA_FILES


def totals(objs):
    t = defaultdict(lambda: [0, 0])
    for rel, (ext, size, *_rest) in objs.items():
        t[ext][0] += 1
        t[ext][1] += size
    return {k: {"files": v[0], "bytes": v[1]} for k, v in t.items()}, sum(v[1] for v in t.values())


def merkle(objs, batch):
    groups = defaultdict(list)
    for rel, o in objs.items():
        if o[0] in BATCH:
            groups[rel.rsplit("/", 1)[0]].append(rel)
    ca_sigs = [o[2] for o in objs.values() if o[0] in BATCH and o[2] > 0]
    root_sig = round(sum(ca_sigs) / len(ca_sigs)) if ca_sigs else 0
    per_type = defaultdict(int)
    for rel, o in objs.items():
        per_type[o[0]] += o[1]
    batches = 0
    for pp, members in groups.items():
        members.sort()
        size = len(members) if batch == "whole-ca" else batch
        for i in range(0, len(members), size):
            b = members[i:i + size]
            depth = math.ceil(math.log2(len(b))) if len(b) > 1 else 0
            for rel in b:
                ext, s, isig, esig, epk = objs[rel]
                per_type[ext] += depth * 32 - (isig + esig + epk)
            per_type[".mft"] += 32 + root_sig  # root + signature carried with the manifest
            batches += 1
    return dict(per_type), sum(per_type.values()), batches, root_sig


def main():
    comp_dir = Path(sys.argv[1]); bench_path = Path(sys.argv[2]); out_dir = Path(sys.argv[3])
    out_dir.mkdir(parents=True, exist_ok=True)
    trees = {k: load(comp_dir / f"{k}.jsonl") for k in ("original-rsa", "ecdsa-p256", "falcon512", "mldsa44", "mldsa65")}
    configs = {
        "RSA-2048 (original)": (trees["original-rsa"], None),
        "ECDSA P-256": (trees["ecdsa-p256"], None),
        "Falcon-512": (trees["falcon512"], None),
        "ML-DSA-44": (trees["mldsa44"], None),
        "ML-DSA-65": (trees["mldsa65"], None),
        "RSA-2048 + ML-DSA-44 (composite)": (trees["mldsa44"], trees["original-rsa"]),
        "ECDSA P-256 + Falcon-512 (composite)": (trees["falcon512"], trees["ecdsa-p256"]),
        "Falcon-512 + ML-DSA-44 (composite)": (trees["mldsa44"], trees["falcon512"]),
    }
    res = {"plain": {}, "eth_config": {}, "sweep": {}, "notes": __doc__}
    base_total = None
    lines = ["# Repository size per configuration (measured per-object components)", "",
             "| Configuration | " + " | ".join(TYPES) + " | Total bytes | vs RSA | vs ECDSA |", "|---" * (len(TYPES) + 4) + "|"]
    plain_totals = {}
    for name, (a, b) in configs.items():
        objs = object_sizes(a, b)
        per, tot = totals(objs)
        plain_totals[name] = tot
        res["plain"][name] = {"per_type": per, "total_bytes": tot}
    rsa = plain_totals["RSA-2048 (original)"]; ec = plain_totals["ECDSA P-256"]
    for name in configs:
        per = res["plain"][name]["per_type"]; tot = plain_totals[name]
        res["plain"][name]["ratio_vs_rsa"] = tot / rsa; res["plain"][name]["ratio_vs_ecdsa"] = tot / ec
        lines.append(f"| {name} | " + " | ".join(str(per.get(t, {}).get("bytes", 0)) for t in TYPES) + f" | {tot} | {tot/rsa:.3f}x | {tot/ec:.3f}x |")
    # per-type ratio table vs RSA
    lines += ["", "## Per-object-type ratio vs RSA-2048 original", "", "| Configuration | " + " | ".join(TYPES) + " |", "|---" * (len(TYPES) + 1) + "|"]
    for name in configs:
        per = res["plain"][name]["per_type"]; rp = res["plain"]["RSA-2048 (original)"]["per_type"]
        lines.append(f"| {name} | " + " | ".join(f"{per[t]['bytes']/rp[t]['bytes']:.3f}" for t in TYPES if t in per) + " |")
    # ETH config: SLH-DSA-128s root for every configuration except all-RSA; plain and batch 64
    lines += ["", "## ETH HotNets'26 configuration (SLH-DSA-128s trust-anchor signatures, batch 64 for ROA/MFT/ASPA)", "",
              "| Configuration | Plain bytes | Plain vs RSA plain | Batch-64 bytes | Batch-64 vs RSA plain | batches | root sig bytes |", "|---|---|---|---|---|---|---|"]
    for name, (a, b) in configs.items():
        slh = name != "RSA-2048 (original)"
        objs = object_sizes(a, b, slh_root=slh)
        _, ptot = totals(objs)
        per, btot, nb, rs = merkle(objs, 64)
        label = ("SLH-DSA-128s root, " if slh else "RSA-2048 root, ") + name
        res["eth_config"][label] = {"plain_bytes": ptot, "batch64_bytes": btot, "plain_vs_rsa_plain": ptot / rsa,
                                    "batch64_vs_rsa_plain": btot / rsa, "batches": nb, "root_signature_bytes": rs,
                                    "batch64_per_type": per}
        lines.append(f"| {label} | {ptot} | {ptot/rsa:.3f}x | {btot} | {btot/rsa:.3f}x | {nb} | {rs} |")
    # sweep (no SLH root, measured trees)
    sizes = [8, 16, 32, 64, 128, "whole-ca"]
    lines += ["", "## Merkle batch-size sweep (no SLH root): total bytes and ratio vs RSA-2048 plain", "",
              "| Configuration | " + " | ".join(str(s) for s in sizes) + " |", "|---" * (len(sizes) + 1) + "|"]
    for name, (a, b) in configs.items():
        objs = object_sizes(a, b)
        row = []
        res["sweep"][name] = {}
        for s in sizes:
            per, tot, nb, rs = merkle(objs, s)
            res["sweep"][name][str(s)] = {"bytes": tot, "ratio_vs_rsa_plain": tot / rsa, "batches": nb,
                                          "per_type_ratio_vs_rsa_plain_type": {t: per[t] / res["plain"]["RSA-2048 (original)"]["per_type"][t]["bytes"] for t in TYPES if t in per}}
            row.append(f"{tot/rsa:.3f}x")
        lines.append(f"| {name} | " + " | ".join(row) + " |")
    # crypto verification cost model (single core, crypto only)
    bench = json.loads(bench_path.read_text())["algorithms"] if bench_path.exists() else {}
    alg_of = {"RSA-2048 (original)": ["rsa-2048"], "ECDSA P-256": ["ecdsa-p256"], "Falcon-512": ["falcon512"],
              "ML-DSA-44": ["mldsa44"], "ML-DSA-65": ["mldsa65"],
              "RSA-2048 + ML-DSA-44 (composite)": ["rsa-2048", "mldsa44"],
              "ECDSA P-256 + Falcon-512 (composite)": ["ecdsa-p256", "falcon512"],
              "Falcon-512 + ML-DSA-44 (composite)": ["falcon512", "mldsa44"]}
    if bench:
        lines += ["", "## Crypto-only verification cost per full validation (single core, median verify time x signature count)", "",
                  "| Configuration | signatures | plain seconds | batch-64 signatures | batch-64 seconds |", "|---|---|---|---|---|"]
        res["verify_cost"] = {}
        for name, (a, b) in configs.items():
            n_sig = sum(2 if r[1] in BATCH else 1 for r in a.values() if r[3] >= 0)
            objs = object_sizes(a, b)
            _, _, nb, _ = merkle(objs, 64)
            n_batched = sum(1 for r in a.values() if r[1] in BATCH)
            n64 = n_sig - 2 * n_batched + nb
            per_sig = sum(bench[x]["verify"]["median_us"] for x in alg_of[name]) / 1e6
            res["verify_cost"][name] = {"signatures": n_sig, "plain_seconds": n_sig * per_sig,
                                        "batch64_signatures": n64, "batch64_seconds": n64 * per_sig}
            lines.append(f"| {name} | {n_sig} | {n_sig*per_sig:.2f} | {n64} | {n64*per_sig:.2f} |")
    (out_dir / "analysis.json").write_text(json.dumps(res, indent=1, default=str))
    (out_dir / "analysis.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))


if __name__ == "__main__":
    main()