#!/usr/bin/env python3
"""Per-object byte accounting for a tree: size and signature / public-key component lengths.

Output JSONL rows: [rel_path, ext, size, issuer_sig_len, ee_sig_len, ee_pk_len, subject_pk_len, issued_by_ta]
  .cer: issuer_sig_len = certificate signature, subject_pk_len = raw subject public key bytes
  .crl: issuer_sig_len = CRL signature
  CMS (.roa/.mft/.asa): issuer_sig_len = EE-certificate signature (by CA), ee_sig_len = CMS SignerInfo
        signature (by EE key), ee_pk_len = raw EE public key bytes
  issued_by_ta: 1 if the issuer signature was made by a trust-anchor key (TA-issued cert/CRL/manifest)
Raw key bytes = BIT STRING payload of SubjectPublicKeyInfo (RSA: DER RSAPublicKey; EC: 65-byte point).
"""
import json
import os
import sys
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import tbs_order as T
T.register_pq_oids()
from asn1crypto import cms, x509
from asn1crypto import crl as crl_mod

TA_SKIS = set()


def _aki(exts):
    for e in exts or []:
        if e["extn_id"].dotted == "2.5.29.35":
            return e["extn_value"].parsed["key_identifier"].native
    return None


def row(args):
    root, rel = args
    p = Path(root) / rel
    data = p.read_bytes()
    ext = p.suffix.lower()
    isig = esig = epk = spk = 0
    aki = None
    try:
        if ext == ".cer":
            c = x509.Certificate.load(data)
            isig = len(c["signature_value"].contents) - 1
            spk = len(c["tbs_certificate"]["subject_public_key_info"]["public_key"].contents) - 1
            aki = _aki(c["tbs_certificate"]["extensions"])
            if aki is None:
                aki = b"self"
        elif ext == ".crl":
            o = crl_mod.CertificateList.load(data)
            isig = len(o["signature"].contents) - 1
            aki = _aki(o["tbs_cert_list"]["crl_extensions"])
        elif ext in (".roa", ".mft", ".asa"):
            sd = cms.ContentInfo.load(data)["content"]
            esig = len(sd["signer_infos"][0]["signature"].contents)
            ee = sd["certificates"][0].chosen
            isig = len(ee["signature_value"].contents) - 1
            epk = len(ee["tbs_certificate"]["subject_public_key_info"]["public_key"].contents) - 1
            aki = _aki(ee["tbs_certificate"]["extensions"])
    except Exception as e:
        return [rel, ext, len(data), -1, -1, -1, -1, 0, str(e)[:80]]
    return [rel, ext, len(data), isig, esig, epk, spk, aki.hex() if isinstance(aki, bytes) and aki != b"self" else ("self" if aki == b"self" else "")]


def main():
    root = Path(sys.argv[1])
    out = Path(sys.argv[2])
    tas = [Path(x) for x in sys.argv[3:]]
    ta_skis = set()
    for t in tas:
        c = x509.Certificate.load(t.read_bytes())
        for e in c["tbs_certificate"]["extensions"]:
            if e["extn_id"].dotted == "2.5.29.14":
                ta_skis.add(e["extn_value"].parsed.native.hex())
    rels = sorted(p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file())
    with ProcessPoolExecutor(os.cpu_count()) as ex, out.open("w") as fh:
        for r in ex.map(row, [(str(root), x) for x in rels], chunksize=256):
            aki = r[7] if len(r) > 7 else ""
            r[7] = 1 if (aki == "self" or aki in ta_skis) else 0
            fh.write(json.dumps(r, separators=(",", ":")) + "\n")
    print("rows", len(rels), "->", out)


if __name__ == "__main__":
    main()