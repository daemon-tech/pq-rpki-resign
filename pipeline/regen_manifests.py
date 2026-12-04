#!/usr/bin/env python3
"""Post-pass: regenerate manifests of a re-signed tree (hash lists + correct-order CMS re-sign)."""
import argparse
import json
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import manifest_regen as MR
import resign_pipeline as P
import tbs_order as T


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree", type=Path, required=True, help="re-signed tree root (contains source dirs)")
    ap.add_argument("--original", type=Path, required=True, help="original snapshot root (same relative paths)")
    ap.add_argument("--algorithm", required=True, choices=("ecdsa-p256", "falcon512", "mldsa44", "mldsa65"))
    ap.add_argument("--report", type=Path)
    ap.add_argument("--only", action="append", help="regenerate only these manifest paths (relative to tree)")
    ap.add_argument("--only-file", type=Path, help="file with manifest paths (relative to tree), one per line")
    ap.add_argument("--ta-cert", type=Path, default=HERE.parent / "tal" / "ripe-ncc-ta.cer",
                    help="production TA cert(s) outside the snapshot; manifests whose EE AKI equals its SKI are TA-issued")
    args = ap.parse_args()

    manifests = sorted(args.tree.rglob("*.mft"))
    if args.only:
        manifests = [args.tree / o for o in args.only]
    if args.only_file:
        manifests = [args.tree / l.strip() for l in args.only_file.read_text().splitlines() if l.strip()]
    from ca_identity import CAIdentities
    ids = CAIdentities(args.original, args.ta_cert)
    from asn1crypto import x509 as _x509, cms as _cms
    ta_ski = None
    for e in _x509.Certificate.load(args.ta_cert.read_bytes())["tbs_certificate"]["extensions"]:
        if e["extn_id"].dotted == "2.5.29.14":
            ta_ski = e["extn_value"].parsed.native
    stats = Counter()
    problems = []
    alg = args.algorithm
    for mft in manifests:
        rel = mft.relative_to(args.tree)
        orig_mft = args.original / rel
        if not orig_mft.is_file():
            stats["no_original_manifest"] += 1
            continue
        new_econtent, st = MR.rebuild_manifest_econtent(orig_mft.read_bytes(), mft.parent)
        stats["entries"] += st["entries"]
        stats["hash_updated"] += st["updated"]
        stats["hash_unchanged"] += st["unchanged"]
        stats["missing_files"] += len(st["missing"])
        # keys: same identities as resign_pipeline
        # publication point = directory of manifest
        pp_rel = mft.parent.relative_to(args.tree).as_posix()
        ee_identity = "ee:" + rel.as_posix()
        # TA-issued manifest (EE issued by the production TA, which is outside the snapshot): use the experimental
        # TA key, exactly as resign_pipeline does for TA-issued objects ("ta:<source>"; ECDSA "ca:ta:<source>").
        ee_orig = _cms.ContentInfo.load(orig_mft.read_bytes())["content"]["certificates"][0].chosen
        ee_aki = next((x["extn_value"].parsed["key_identifier"].native for x in ee_orig["tbs_certificate"]["extensions"]
                       if x["extn_id"].dotted == "2.5.29.35"), None)
        # CA key identity by ORIGINAL issuer key (ca_identity.py); equals pp_rel for single-key directories.
        ca_identity = ids.ident(ee_aki) or (("ta:" + rel.parts[0]) if ee_aki == ta_ski else pp_rel)
        if ca_identity != pp_rel and not ca_identity.startswith("ta:"):
            stats["ca_identity_per_key"] += 1
        if ee_aki == ta_ski:
            stats["ta_issued_manifests"] += 1
        if alg == "ecdsa-p256":
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec
            ca = P.ecdsa_key("ca:" + ca_identity)
            ee = P.ecdsa_key(ee_identity)
            ca_sign = lambda m: ca.sign(m, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
            ee_sign = lambda m: ee.sign(m, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
            oid = T.OID_ECDSA_SHA256
            ee_spki = P.ecdsa_spki(ee.public_key())
            ca_ski = P.ecdsa_subject_key_id(ca.public_key())
        else:
            pq = P.ALGORITHMS[alg]
            ca_pub, ca_sec, _ = P.load_or_create_key(pq, ca_identity if ca_identity.startswith("ta:") else "ca:" + ca_identity)
            ee_pub, ee_sec, _ = P.load_or_create_key(pq, ee_identity)
            ca_signer = P.import_signer(pq, ca_sec)
            ee_signer = P.import_signer(pq, ee_sec)
            ca_sign, ee_sign = ca_signer.sign, ee_signer.sign
            oid = T.PQ_OIDS[pq]
            ee_spki = T.pq_spki_der(pq, ee_pub)
            ca_ski = T.ski_of_spki(T.keys.PublicKeyInfo.load(T.pq_spki_der(pq, ca_pub)))
        res = T.resign_cms(orig_mft.read_bytes(), oid, ee_sign, ee_spki, ca_sign, ca_ski, new_econtent)
        P.atomic_write(mft, res.der)
        ok, bad, missing = MR.manifest_hashes_match(res.der, mft.parent)
        if bad:
            problems.append({"manifest": rel.as_posix(), "bad_hashes": bad[:5]})
        stats["manifests_regenerated"] += 1
        stats["manifest_entries_verified_ok"] += ok
        stats["manifest_entries_bad"] += len(bad)
    report = {"algorithm": alg, "tree": str(args.tree), "manifests": len(manifests), "stats": dict(stats),
              "problems": problems[:20]}
    text = json.dumps(report, indent=2)
    if args.report:
        args.report.write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()