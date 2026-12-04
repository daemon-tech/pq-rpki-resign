#!/usr/bin/env python3
"""Post-pass: give every original CA key its own experimental key (see ca_identity.py) and re-sign the affected
objects from the ORIGINAL bytes in correct TBS order. Afterwards run regen_manifests.py --only-file on the
manifests listed in the report (directories whose content changed). Backups: /data/backup/multica/<alg>/.
Idempotent: re-running reproduces the same outputs (seeded PQ keys, deterministic ECDSA, persisted keys)."""
import argparse
import json
import shutil
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import resign_pipeline as P
import tbs_order as T
from ca_identity import CAIdentities
T.register_pq_oids()
from asn1crypto import cms, crl, x509


class Keyring:
    def __init__(self, alg):
        self.alg = alg
        self.pq = None if alg == "ecdsa-p256" else P.ALGORITHMS[alg]
        self.oid = T.OID_ECDSA_SHA256 if self.pq is None else T.PQ_OIDS[self.pq]
        self.cache = {}

    def get(self, name):
        """name: full keystore identity ('ca:<id>', 'ta:ripe', 'ee:<rel>'). Returns (spki_der, ski, sign, pub)."""
        if name in self.cache:
            return self.cache[name]
        if self.pq is None:
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec
            k = P.ecdsa_key("ca:ta:ripe" if name == "ta:ripe" else name)
            spki = P.ecdsa_spki(k.public_key())
            v = (spki, P.ecdsa_subject_key_id(k.public_key()),
                 lambda m, k=k: k.sign(m, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)), k.public_key())
        else:
            pub, sec, _ = P.load_or_create_key(self.pq, name)
            spki = T.pq_spki_der(self.pq, pub)
            v = (spki, T.ski_of_spki(T.keys.PublicKeyInfo.load(spki)), P.import_signer(self.pq, sec).sign, pub)
        self.cache[name] = v
        return v

    def ca(self, ident):
        return self.get(ident if ident.startswith("ta:") else "ca:" + ident)

    def verify_cert(self, der, pub):
        return T.verify_output_ecdsa(der, pub) if self.pq is None else T.verify_output_cert_pq(der, self.pq, pub)

    def verify_crl(self, der, pub):
        return T.verify_output_crl_ecdsa(der, pub) if self.pq is None else T.verify_output_crl_pq(der, self.pq, pub)

    def verify_cms(self, der, ee_pub):
        r = T.verify_output_cms(der, ee_pub, "ecdsa") if self.pq is None else T.verify_output_cms_pq(der, self.pq, ee_pub)
        return all(r)


def ext(c, oid):
    try:
        exts = c["extensions"]
    except KeyError:
        exts = c["crl_extensions"]
    for e in exts or []:
        if e["extn_id"].dotted == oid:
            return e["extn_value"].parsed
    return None


def aki_of_tbs(tbs):
    a = ext(tbs, "2.5.29.35")
    return a["key_identifier"].native if a is not None else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--algorithm", required=True, choices=("ecdsa-p256", "falcon512", "mldsa44", "mldsa65"))
    ap.add_argument("--original", type=Path, default=Path("/data/original"))
    ap.add_argument("--full-root", type=Path, default=Path("/data/full"))
    ap.add_argument("--report", type=Path, required=True)
    ap.add_argument("--manifest-list", type=Path, required=True)
    args = ap.parse_args()
    O, N = args.original, args.full_root / args.algorithm
    ids = CAIdentities(O)
    kr = Keyring(args.algorithm)
    stats, problems, touched_dirs = Counter(), [], set()
    for p in sorted(O.rglob("*")):
        sfx = p.suffix
        if sfx not in (".cer", ".crl", ".roa", ".asa"):
            continue
        rel = p.relative_to(O).as_posix()
        data = p.read_bytes()
        try:
            if sfx == ".cer":
                c = x509.Certificate.load(data)
                tbs = c["tbs_certificate"]
                o_ski, o_aki = c.key_identifier, aki_of_tbs(tbs)
                subj_changed = c.ca and ids.changed(o_ski)
                iss_changed = ids.changed(o_aki)
                if not (subj_changed or iss_changed):
                    continue
                if c.ca:
                    subj_spki = kr.ca(ids.ident(o_ski))[0]
                else:  # BGPsec router cert: keep current subject key of the re-signed tree
                    subj_spki = x509.Certificate.load((N / rel).read_bytes())["tbs_certificate"]["subject_public_key_info"].dump()
                iss_id = ids.ident(o_aki) if o_aki is not None else ids.ident(o_ski)
                _, iss_ski, iss_sign, iss_pub = kr.ca(iss_id)
                out = T.resign_certificate(data, subj_spki, kr.oid, iss_sign, iss_ski).der
                ok = kr.verify_cert(out, iss_pub)
                stats["cer_" + ("subject+issuer" if subj_changed and iss_changed else "subject" if subj_changed else "issuer")] += 1
            elif sfx == ".crl":
                o_aki = aki_of_tbs(crl.CertificateList.load(data)["tbs_cert_list"])
                if not ids.changed(o_aki):
                    continue
                _, iss_ski, iss_sign, iss_pub = kr.ca(ids.ident(o_aki))
                out = T.resign_crl(data, kr.oid, iss_sign, iss_ski).der
                ok = kr.verify_crl(out, iss_pub)
                stats["crl"] += 1
            else:
                ee = cms.ContentInfo.load(data)["content"]["certificates"][0].chosen
                o_aki = aki_of_tbs(ee["tbs_certificate"])
                if not ids.changed(o_aki):
                    continue
                _, iss_ski, iss_sign, iss_pub = kr.ca(ids.ident(o_aki))
                ee_spki, _, ee_sign, ee_pub = kr.get("ee:" + rel)
                out = T.resign_cms(data, kr.oid, ee_sign, ee_spki, iss_sign, iss_ski).der
                ok = kr.verify_cms(out, ee_pub) and kr.verify_cert(T.get_cms_ee_cert(out), iss_pub)
                stats[sfx[1:]] += 1
        except Exception as e:  # record, never silently skip
            problems.append({"object": rel, "error": repr(e)[:300]})
            continue
        if not ok:
            problems.append({"object": rel, "error": "verify failed"})
            continue
        bk = Path("/data/backup/multica") / args.algorithm / rel
        if not bk.exists():
            bk.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(N / rel, bk)
        P.atomic_write(N / rel, out)
        stats["written_verified"] += 1
        touched_dirs.add((N / rel).parent)
    mfts = sorted(str(m.relative_to(N)) for d in touched_dirs for m in d.glob("*.mft"))
    args.manifest_list.write_text("\n".join(mfts) + "\n")
    rep = {"algorithm": args.algorithm, "identities": ids.summary(), "stats": dict(stats),
           "touched_dirs": len(touched_dirs), "manifests_to_regen": len(mfts), "problems": problems[:50],
           "problem_count": len(problems)}
    args.report.write_text(json.dumps(rep, indent=1))
    print(json.dumps(rep))


if __name__ == "__main__":
    main()