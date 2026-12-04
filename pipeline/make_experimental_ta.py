#!/usr/bin/env python3
"""Create experimental trust-anchor certificates for the RIPE NCC TA (missing from the snapshot).

Template: the production RIPE NCC TA certificate (downloaded from rsync://rpki.ripe.net/ta/).
- original-rsa: byte copy of the production TA certificate.
- ecdsa-p256 / falcon512 / mldsa44 / mldsa65: template re-signed with the experimental TA key
  "ta:ripe" (PQ) or "ca:ta:ripe" (ECDSA) of that algorithm, self-signed, correct TBS order, no AKI
  (as in the template).
Also checks that the TA's children in each tree (certs whose original issuer is the RIPE TA) carry an
AKI equal to the experimental TA's SKI and verify under the experimental TA key.
"""
import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import resign_pipeline as P
import tbs_order as T
T.register_pq_oids()
from asn1crypto import x509


def ski_of(cert):
    for e in cert["tbs_certificate"]["extensions"]:
        if e["extn_id"].dotted == "2.5.29.14":
            return e["extn_value"].parsed.native


def aki_of(cert):
    for e in cert["tbs_certificate"]["extensions"]:
        if e["extn_id"].dotted == "2.5.29.35":
            return e["extn_value"].parsed["key_identifier"].native
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--ta-template", type=Path, required=True)
    ap.add_argument("--full-root", type=Path, default=Path("/data/full"))
    ap.add_argument("--out-dir", type=Path, default=Path("/data/experimental-ta"))
    args = ap.parse_args()
    template = args.ta_template.read_bytes()
    ta_orig_ski = ski_of(x509.Certificate.load(template))
    report = {}
    for alg in ("original-rsa", "ecdsa-p256", "falcon512", "mldsa44", "mldsa65"):
        out = args.out_dir / alg
        out.mkdir(parents=True, exist_ok=True)
        if alg == "original-rsa":
            der = template
        elif alg == "ecdsa-p256":
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec
            k = P.ecdsa_key("ca:ta:ripe")
            spki = P.ecdsa_spki(k.public_key())
            der = T.resign_certificate(template, spki, T.OID_ECDSA_SHA256,
                                       lambda m: k.sign(m, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))).der
        else:
            pq = P.ALGORITHMS[alg]
            pub, sec, _ = P.load_or_create_key(pq, "ta:ripe")
            signer = P.import_signer(pq, sec)
            der = T.resign_certificate(template, T.pq_spki_der(pq, pub), T.PQ_OIDS[pq], signer.sign).der
        (out / "ripe-ncc-ta.cer").write_bytes(der)
        ta = x509.Certificate.load(der)
        ta_ski = ski_of(ta)
        # children: certificates in the ORIGINAL tree issued by the RIPE TA (original AKI == TA SKI)
        tree = args.full_root / ("original-copy" if alg == "original-rsa" else alg)
        checked = ok = 0
        for p in (Path("/data/original") / "ripe").glob("*.cer"):
            oc = x509.Certificate.load(p.read_bytes())
            if aki_of(oc) != ta_orig_ski:
                continue
            child_path = tree / p.relative_to("/data/original")
            child = x509.Certificate.load(child_path.read_bytes())
            checked += 1
            aki_ok = aki_of(child) == ta_ski
            sig_ok = _verify(child_path.read_bytes(), ta, alg)
            ok += int(aki_ok and sig_ok)
        report[alg] = {"ta_cert": str(out / "ripe-ncc-ta.cer"), "ta_ski": ta_ski.hex(),
                       "ta_children_checked": checked, "ta_children_ok": ok}
    print(json.dumps(report, indent=1))


def _verify(child_der, ta_cert, alg):
    ta_spki = ta_cert["tbs_certificate"]["subject_public_key_info"].dump()
    child = x509.Certificate.load(child_der)
    tbs = child["tbs_certificate"].dump()
    sig = child["signature_value"].native
    if alg == "original-rsa":
        return T.verify_output_rsa(child_der, _pub(ta_spki))
    if alg == "ecdsa-p256":
        return T.verify_output_ecdsa(child_der, _pub(ta_spki))
    raw = ta_cert["tbs_certificate"]["subject_public_key_info"]["public_key"].contents[1:]
    return T.verify_output_cert_pq(child_der, P.ALGORITHMS[alg], raw)


def _pub(spki_der):
    from cryptography.hazmat.primitives.serialization import load_der_public_key
    return load_der_public_key(spki_der)


if __name__ == "__main__":
    main()