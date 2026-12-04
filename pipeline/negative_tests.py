#!/usr/bin/env python3
"""Negative tests: each corruption must be rejected by pq_validator with the expected reason.

Works on a scratch copy of one re-signed tree (default Falcon-512, RIPE source + RIPE experimental TA).
Each case: mutate -> validate -> record -> restore the touched files from backups (idempotent).
Mutations that change a listed file also re-issue the CA's manifest (correct order) unless the case is
specifically about a stale manifest hash.
"""
import argparse
import datetime as dt
import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import tbs_order as T
T.register_pq_oids()
import resign_pipeline as P
import manifest_regen as MR
import pq_validator as V
from asn1crypto import cms, x509, core
from asn1crypto import crl as crl_mod

ALG = {"falcon512": "Falcon-512", "mldsa44": "ML-DSA-44", "mldsa65": "ML-DSA-65"}


class Keys:
    def __init__(self, alg):
        self.pq = ALG[alg]

    def get(self, ident):
        if not P.key_file(self.pq, ident).exists():
            raise RuntimeError("key missing: " + ident)
        pub, sec, _ = P.load_or_create_key(self.pq, ident)
        return pub, P.import_signer(self.pq, sec)

    def ski(self, pub):
        return T.ski_of_spki(T.keys.PublicKeyInfo.load(T.pq_spki_der(self.pq, pub)))


def reissue_manifest(tree, keys, pp_dir):
    mft = next(pp_dir.glob("*.mft"))
    rel = mft.relative_to(tree).as_posix()
    cur = mft.read_bytes()
    new_ec, _ = MR.rebuild_manifest_econtent(cur, pp_dir)
    ca_pub, ca_s = keys.get("ca:" + pp_dir.relative_to(tree).as_posix())
    ee_pub, ee_s = keys.get("ee:" + rel)
    res = T.resign_cms(cur, T.PQ_OIDS[keys.pq], ee_s.sign, T.pq_spki_der(keys.pq, ee_pub), ca_s.sign, keys.ski(ca_pub), new_ec)
    mft.write_bytes(res.der)
    return mft


def resign_roa(tree, keys, roa, ee_mutator=None, new_econtent=None):
    rel = roa.relative_to(tree).as_posix()
    der = roa.read_bytes()
    ci = cms.ContentInfo.load(der)
    sd = ci["content"]
    if ee_mutator:
        ee = sd["certificates"][0].chosen
        ee = x509.Certificate.load(ee.dump())
        ee_mutator(ee)
        sd["certificates"][0] = cms.CertificateChoices({"certificate": ee})
        der = ci.dump(force=True)
    ca_pub, ca_s = keys.get("ca:" + roa.parent.relative_to(tree).as_posix())
    ee_pub, ee_s = keys.get("ee:" + rel)
    res = T.resign_cms(der, T.PQ_OIDS[keys.pq], ee_s.sign, T.pq_spki_der(keys.pq, ee_pub), ca_s.sign, keys.ski(ca_pub), new_econtent)
    roa.write_bytes(res.der)


def ee_serial(roa):
    return V.load_cert("ee", V.load_cms(roa.read_bytes()).ee_der).serial


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--algorithm", default="falcon512", choices=sorted(ALG))
    ap.add_argument("--source-tree", type=Path, default=None)
    ap.add_argument("--scratch", type=Path, default=Path("/data/negtest"))
    ap.add_argument("--validation-time", default="2026-12-04T03:00:00Z")
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()
    alg = args.algorithm
    src = args.source_tree or Path("/data/full") / alg
    tree = args.scratch / alg
    if not tree.exists():
        shutil.copytree(src / "ripe", tree / "ripe", symlinks=True)
    ta = Path("/data/experimental-ta") / alg / "ripe-ncc-ta.cer"
    vt = dt.datetime.fromisoformat(args.validation_time.replace("Z", "+00:00"))
    keys = Keys(alg)

    def run():
        return V.validate(tree, ["ripe"], [ta], vt)

    def reasons_for(res, path):
        return sorted({r["reason"] for r in res["rejections"] if r["object"] == str(path)})

    base = run()
    report = {"algorithm": alg, "tree": str(tree), "validation_time": args.validation_time,
              "baseline": {"vrps": len(base["vrps"]), "aspas": len(base["aspas"]), "stats": base["stats"]}, "cases": []}
    base_vrps = {tuple(v) for v in base["vrps"]}

    # choose victims: ROAs in distinct publication points with >= 2 ROAs, deterministically
    pps = sorted({p.parent for p in (tree / "ripe" / "DEFAULT").rglob("*.roa")})
    victims = []
    for pp in pps:
        roas = sorted(pp.glob("*.roa"))
        if len(roas) >= 1 and next(pp.glob("*.crl"), None) and next(pp.glob("*.mft"), None):
            victims.append((pp, roas[0]))
        if len(victims) >= 6:
            break

    def case(name, expected, pp, target, mutate):
        backup = {p: p.read_bytes() for p in pp.iterdir() if p.is_file()}
        try:
            mutate()
            res = run()
            got = reasons_for(res, target)
            vrps_after = {tuple(v) for v in res["vrps"]}
            ok = expected in got
            entry = {"case": name, "target": str(target.relative_to(tree)), "expected_reason": expected,
                     "rejection_reasons_for_target": got, "rejected_as_expected": ok,
                     "vrps_before": len(base_vrps), "vrps_after": len(vrps_after),
                     "vrps_lost": len(base_vrps - vrps_after), "vrps_gained": len(vrps_after - base_vrps)}
        finally:
            for p in list(pp.iterdir()):
                if p.is_file() and p not in backup:
                    p.unlink()
            for p, data in backup.items():
                p.write_bytes(data)
        report["cases"].append(entry)
        print(json.dumps(entry), flush=True)

    # 1 corrupted CMS signature (manifest re-issued so the failure is the signature, not the hash)
    pp, roa = victims[0]
    def m1():
        ci = cms.ContentInfo.load(roa.read_bytes())
        si = ci["content"]["signer_infos"][0]
        sig = bytearray(si["signature"].native)
        sig[len(sig) // 2] ^= 0x01
        si["signature"] = bytes(sig)
        roa.write_bytes(ci.dump(force=True))
        reissue_manifest(tree, keys, pp)
    case("corrupted_cms_signature", "cms_signature_invalid", pp, roa, m1)

    # 1b corrupted file without manifest update -> stale manifest hash rejects the publication point
    pp, roa = victims[1]
    mft = next(pp.glob("*.mft"))
    def m1b():
        d = bytearray(roa.read_bytes()); d[-5] ^= 0x01; roa.write_bytes(bytes(d))
    case("tampered_object_manifest_hash_mismatch", "manifest_hash_mismatch", pp, mft, m1b)

    # 2 revoked EE certificate: add its serial to the CA's CRL, re-sign CRL, re-issue manifest
    pp, roa = victims[2]
    def m2():
        crlp = next(pp.glob("*.crl"))
        obj = crl_mod.CertificateList.load(crlp.read_bytes())
        tbs = obj["tbs_cert_list"]
        entry = crl_mod.RevokedCertificate({"user_certificate": ee_serial(roa),
                                            "revocation_date": core.UTCTime(dt.datetime(2026, 12, 1, tzinfo=dt.timezone.utc))})
        existing = list(tbs["revoked_certificates"]) if tbs["revoked_certificates"].native else []
        tbs["revoked_certificates"] = crl_mod.RevokedCertificates(existing + [entry])
        ca_pub, ca_s = keys.get("ca:" + pp.relative_to(tree).as_posix())
        res = T.resign_crl(obj.dump(force=True), T.PQ_OIDS[keys.pq], ca_s.sign, keys.ski(ca_pub))
        crlp.write_bytes(res.der)
        reissue_manifest(tree, keys, pp)
    case("revoked_ee_certificate", "ee_cert_revoked", pp, roa, m2)

    # 3 expired object: EE certificate notAfter in the past (re-signed by CA), CMS re-signed, manifest re-issued
    pp, roa = victims[3]
    def m3():
        def mut(ee):
            ee["tbs_certificate"]["validity"]["not_before"] = x509.Time({"utc_time": dt.datetime(2025, 1, 1, tzinfo=dt.timezone.utc)})
            ee["tbs_certificate"]["validity"]["not_after"] = x509.Time({"utc_time": dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)})
        resign_roa(tree, keys, roa, ee_mutator=mut)
        reissue_manifest(tree, keys, pp)
    case("expired_ee_certificate", "ee_cert_expired_or_not_yet_valid", pp, roa, m3)

    # 4 invalid resource delegation: ROA payload prefix outside the EE certificate resources
    pp, roa = victims[4]
    def m4():
        import rpki_payloads as RP
        info = V.load_cms(roa.read_bytes())
        obj = RP.RouteOriginAttestation.load(info.econtent)
        fam = obj["ip_addr_blocks"][0]
        afi = int.from_bytes(fam["address_family"].native[:2], "big")
        # 192.0.2.0/24 (TEST-NET-1) or 2001:db8::/32 (documentation) - never delegated
        bits = tuple(int(b) for b in (format(0xC00002, "024b") if afi == 1 else format(0x20010DB8, "032b")))
        addr = RP.ROAIPAddress({"address": core.BitString(bits)})
        fam["addresses"] = list(fam["addresses"]) + [addr]
        new_ec = obj.dump(force=True)
        resign_roa(tree, keys, roa, new_econtent=new_ec)
        reissue_manifest(tree, keys, pp)
    case("roa_prefix_outside_ee_resources", "roa_prefixes_not_in_ee_resources", pp, roa, m4)

    # 5 invalid CA resource delegation: child CA certificate claims 0.0.0.0/0 + ::/0 (more than its parent)
    child = None
    for p in sorted((tree / "ripe" / "DEFAULT").glob("*.cer"))[:500]:
        ci = V.load_cert(p)
        if ci.resources.get("ip1") not in (None, V.R3779.INHERIT) and ci.resources.get("ip1") != [(0, 2**32 - 1)]:
            child = p
            break
    pp = child.parent
    def m5():
        wide = None
        for e in x509.Certificate.load((tree / "ripe" / "ec334d0f3a18be0021b7b8e842287641acb1731a.cer").read_bytes())["tbs_certificate"]["extensions"]:
            if e["extn_id"].dotted == V.OID_IP:
                wide = e["extn_value"].parsed.dump()
        cert = x509.Certificate.load(child.read_bytes())
        for e in cert["tbs_certificate"]["extensions"]:
            if e["extn_id"].dotted == V.OID_IP:
                e["extn_value"] = core.ParsableOctetString(wide)
        # issuer = CA of the publication point holding the cert
        ca_pub, ca_s = keys.get("ca:" + pp.relative_to(tree).as_posix())
        spki = cert["tbs_certificate"]["subject_public_key_info"].dump()
        res = T.resign_certificate(cert.dump(force=True), spki, T.PQ_OIDS[keys.pq], ca_s.sign, keys.ski(ca_pub), update_ski=False)
        child.write_bytes(res.der)
        reissue_manifest(tree, keys, pp)
    case("child_ca_resources_exceed_issuer", "cert_resources_not_contained_in_issuer", pp, child, m5)

    # 6 wrong signing key: ROA EE certificate signed by an unrelated key (TA key instead of the CA key)
    pp, roa = victims[5]
    def m6():
        rel = roa.relative_to(tree).as_posix()
        ta_pub, ta_s = keys.get("ta:ripe")
        ee_pub, ee_s = keys.get("ee:" + rel)
        ca_pub, _ = keys.get("ca:" + pp.relative_to(tree).as_posix())
        res = T.resign_cms(roa.read_bytes(), T.PQ_OIDS[keys.pq], ee_s.sign, T.pq_spki_der(keys.pq, ee_pub), ta_s.sign, keys.ski(ca_pub))
        roa.write_bytes(res.der)
        reissue_manifest(tree, keys, pp)
    case("ee_cert_signed_by_wrong_key", "ee_cert_signature_invalid", pp, roa, m6)

    # control: after restoring everything, output equals baseline
    final = run()
    report["restored_matches_baseline"] = ({tuple(v) for v in final["vrps"]} == base_vrps)
    report["all_rejected_as_expected"] = all(c["rejected_as_expected"] for c in report["cases"])
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=1), encoding="utf-8")
    print(json.dumps({"all_rejected_as_expected": report["all_rejected_as_expected"],
                      "restored_matches_baseline": report["restored_matches_baseline"]}))


if __name__ == "__main__":
    main()