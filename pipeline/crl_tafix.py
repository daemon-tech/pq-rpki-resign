#!/usr/bin/env python3
"""Re-sign TA-issued CRLs (original AKI == production TA SKI) with the experimental TA key; backup first."""
import json, shutil, sys
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import resign_pipeline as P
import tbs_order as T
T.register_pq_oids()
from asn1crypto import crl, x509

def ski(c):
    for e in c["tbs_certificate"]["extensions"]:
        if e["extn_id"].dotted == "2.5.29.14":
            return e["extn_value"].parsed.native

def crl_aki(c):
    for e in c["tbs_cert_list"]["crl_extensions"]:
        if e["extn_id"].dotted == "2.5.29.35":
            return e["extn_value"].parsed["key_identifier"].native

ta_orig = ski(x509.Certificate.load((HERE.parent / "tal" / "ripe-ncc-ta.cer").read_bytes()))
targets = [p.relative_to("/data/original") for p in Path("/data/original/ripe").glob("*.crl")
           if crl_aki(crl.CertificateList.load(p.read_bytes())) == ta_orig]
report = {"targets": [str(t) for t in targets]}
for alg in ("ecdsa-p256", "falcon512", "mldsa44", "mldsa65"):
    ta = x509.Certificate.load(Path(f"/data/experimental-ta/{alg}/ripe-ncc-ta.cer").read_bytes())
    for rel in targets:
        src = Path("/data/original") / rel
        dst = Path(f"/data/full/{alg}") / rel
        bk = Path(f"/data/backup/crl_tafix/{alg}") / rel
        bk.parent.mkdir(parents=True, exist_ok=True)
        if not bk.exists():
            shutil.copy2(dst, bk)
        data = src.read_bytes()
        if alg == "ecdsa-p256":
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec
            k = P.ecdsa_key("ca:ta:ripe")
            out = T.resign_crl(data, T.OID_ECDSA_SHA256,
                               lambda m: k.sign(m, ec.ECDSA(hashes.SHA256(), deterministic_signing=True)),
                               P.ecdsa_subject_key_id(k.public_key())).der
            ok = T.verify_output_crl_ecdsa(out, k.public_key())
        else:
            pq = P.ALGORITHMS[alg]
            pub, sec, _ = P.load_or_create_key(pq, "ta:ripe")
            s = P.import_signer(pq, sec)
            spki = T.keys.PublicKeyInfo.load(T.pq_spki_der(pq, pub))
            out = T.resign_crl(data, T.PQ_OIDS[pq], s.sign, T.ski_of_spki(spki)).der
            ok = T.verify_output_crl_pq(out, pq, pub)
        aki_ok = crl_aki(crl.CertificateList.load(out)) == ski(ta)
        P.atomic_write(dst, out)
        report[f"{alg}:{rel}"] = {"sig_ok": bool(ok), "aki_eq_ta_ski": aki_ok, "bytes": len(out)}
print(json.dumps(report))