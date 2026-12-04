#!/usr/bin/env python3
"""
OID / algorithm census of an RPKI repository (read-only on the data).

For every object file it records:
  - file-extension type (.cer .roa .mft .crl .gbr .asa .tak other)
  - which top-level rsync source it came from (first path component)
  - for .cer : the certificate's signatureAlgorithm OID + SPKI public-key algorithm OID + key size
  - for .crl : the CRL's signatureAlgorithm OID
  - for CMS objects (.roa .mft .gbr .asa .tak):
        encapsulated content type,
        every SignerInfo signatureAlgorithm + digestAlgorithm OID,
        every embedded certificate's signatureAlgorithm + SPKI algorithm + key size
  - .tar / .tar.gz archives (RRDP snapshots): each member treated by its extension

Writes: census-raw.jsonl (one line per object), census.json (aggregates), parse-errors list.
No network access. Standard library + asn1crypto.
"""
import json, os, sys, time, tarfile, hashlib
from collections import Counter, defaultdict
from pathlib import Path

from asn1crypto import x509, cms, core, crl

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else "/data/original")
OUT = Path(sys.argv[2] if len(sys.argv) > 2 else "/results")
OUT.mkdir(parents=True, exist_ok=True)

# ---- OID name maps (RFC 7935 / RFC 8608 / FIPS 204 / FIPS 205 / RFC 4055) ----
SIG_NAMES = {
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.5":  "sha1WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.4.3.2":   "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3":   "ecdsa-with-SHA384",
    "2.16.840.1.101.3.4.3.17": "id-ml-dsa-44",
    "2.16.840.1.101.3.4.3.18": "id-ml-dsa-65",
    "2.16.840.1.101.3.4.3.19": "id-ml-dsa-87",
    "1.3.9999.3.6": "Falcon (draft 1.3.9999.3.6.x)",
    "1.3.9999.3.6.4": "Falcon-512 (draft OID)",
    "1.3.9999.3.6": "Falcon-512 (draft OID)",
}
KEY_NAMES = {
    "1.2.840.113549.1.1.1": "rsaEncryption",
    "1.2.840.113549.1.1.10": "RSASSA-PSS",
    "1.2.840.10045.2.1": "id-ecPublicKey",
    "2.16.840.1.101.3.4.3.17": "id-ml-dsa-44",
    "2.16.840.1.101.3.4.3.18": "id-ml-dsa-65",
    "2.16.840.1.101.3.4.3.19": "id-ml-dsa-87",
}
CURVE_NAMES = {
    "1.2.840.10045.3.1.7": "P-256",
    "1.3.132.0.34": "P-384",
    "1.3.132.0.35": "P-521",
}
# CMS eContentType -> RPKI object kind
ECONTENT = {
    "1.2.840.113549.1.9.16.1.24": "roa",
    "1.2.840.113549.1.9.16.1.26": "manifest",
    "1.2.840.113549.1.9.16.1.35": "ghostbusters",
    "1.2.840.113549.1.9.16.1.49": "aspa",
    "1.2.840.113549.1.9.16.1.50": "signed-tal",
    "1.2.840.113549.1.7.1": "data",
}
EXT_TYPE = {".cer": "cer", ".roa": "roa", ".mft": "mft", ".crl": "crl",
            ".gbr": "gbr", ".asa": "asa", ".tak": "tak"}

def dotted(oid_obj):
    try:
        return oid_obj.dotted
    except Exception:
        pass
    # fall back to manual DER decode of the OID contents
    try:
        raw = oid_obj.contents
        if not raw:
            return "?"
        first = raw[0]
        parts = [str(first // 40), str(first % 40)]
        val = 0
        for b in raw[1:]:
            val = (val << 7) | (b & 0x7F)
            if not (b & 0x80):
                parts.append(str(val)); val = 0
        return ".".join(parts)
    except Exception as e:
        return f"undecodable:{e}"

def oid_of(alg_obj):
    return dotted(alg_obj["algorithm"])

def spki_info(spki):
    alg = oid_of(spki["algorithm"])
    info = {"spki_alg_oid": alg, "spki_alg": KEY_NAMES.get(alg, alg)}
    try:
        if alg == "1.2.840.113549.1.1.1":
            rsa = spki["public_key"].parsed
            n = rsa["modulus"].native
            info["key_bits"] = n.bit_length()
        elif alg == "1.2.840.10045.2.1":
            params = spki["algorithm"]["parameters"]
            curve = dotted(params) if params is not None and params.native is not None else "?"
            try:
                curve = params.dotted
            except Exception:
                pass
            info["curve"] = CURVE_NAMES.get(curve, curve)
            info["key_bits"] = {"P-256": 256, "P-384": 384, "P-521": 521}.get(info["curve"])
        else:
            info["key_bytes"] = len(spki["public_key"].native) if spki["public_key"].native else None
    except Exception as e:
        info["key_size_error"] = str(e)[:120]
    return info

def cert_info(cert):
    tbs_sig = oid_of(cert["tbs_certificate"]["signature"])
    outer_sig = oid_of(cert["signature_algorithm"])
    d = {
        "sig_alg_oid": outer_sig,
        "sig_alg": SIG_NAMES.get(outer_sig, outer_sig),
        "tbs_sig_alg_oid": tbs_sig,
    }
    d.update(spki_info(cert["tbs_certificate"]["subject_public_key_info"]))
    try:
        d["version"] = cert["tbs_certificate"]["version"].native
    except Exception:
        pass
    return d

def crl_info(crl):
    outer_sig = oid_of(crl["signature_algorithm"])
    return {"sig_alg_oid": outer_sig, "sig_alg": SIG_NAMES.get(outer_sig, outer_sig),
            "tbs_sig_alg_oid": oid_of(crl["tbs_cert_list"]["signature"])}

def cms_info(ci):
    d = {}
    sd = ci["content"]
    try:
        ect = dotted(sd["encap_content_info"]["content_type"])
        d["econtent_type_oid"] = ect
        d["econtent_kind"] = ECONTENT.get(ect, ect)
    except Exception as e:
        d["econtent_error"] = str(e)[:120]
    signers = []
    for si in sd["signer_infos"]:
        s = {"sig_alg_oid": oid_of(si["signature_algorithm"]),
             "digest_alg_oid": oid_of(si["digest_algorithm"])}
        s["sig_alg"] = SIG_NAMES.get(s["sig_alg_oid"], s["sig_alg_oid"])
        try:
            s["sig_bytes"] = len(si["signature"].native)
        except Exception:
            pass
        signers.append(s)
    d["signers"] = signers
    embedded = []
    try:
        certs = sd["certificates"]
        if certs is not None and len(certs):
            for c in certs:
                try:
                    if c.name == "certificate":
                        embedded.append(cert_info(c.chosen))
                    else:
                        embedded.append({"other_cert_choice": c.name})
                except Exception as e:
                    embedded.append({"embedded_cert_error": str(e)[:120]})
    except Exception as e:
        d["embedded_certs_error"] = str(e)[:120]
    d["embedded_certs"] = embedded
    return d

def analyse_bytes(data, ext):
    rec = {}
    if ext == ".cer":
        rec["kind"] = "certificate"
        rec["certificate"] = cert_info(x509.Certificate.load(data))
    elif ext == ".crl":
        rec["kind"] = "crl"
        rec["crl"] = crl_info(crl.CertificateList.load(data))
    elif ext in (".roa", ".mft", ".gbr", ".asa", ".tak"):
        rec["kind"] = "cms"
        rec["cms"] = cms_info(cms.ContentInfo.load(data))
    else:
        # unknown extension: try to detect
        for loader, k in ((cms.ContentInfo.load, "cms"), (x509.Certificate.load, "certificate"),
                          (crl.CertificateList.load, "crl")):
            try:
                obj = loader(data)
                if k == "cms":
                    rec["kind"] = "cms"; rec["cms"] = cms_info(obj)
                elif k == "certificate":
                    rec["kind"] = "certificate"; rec["certificate"] = cert_info(obj)
                else:
                    rec["kind"] = "crl"; rec["crl"] = crl_info(obj)
                break
            except Exception:
                continue
        if "kind" not in rec:
            rec["kind"] = "non-asn1"
    return rec

def source_of(rel: Path):
    return rel.parts[0] if len(rel.parts) > 1 else "(root)"

def is_tar(name):
    n = name.lower()
    return n.endswith(".tar") or n.endswith(".tar.gz") or n.endswith(".tgz")

def main():
    t0 = time.perf_counter()
    raw_path = OUT / "census-raw.jsonl"
    errors = []
    ext_counts = Counter()
    ext_counts_by_source = defaultdict(Counter)
    size_by_ext = Counter()
    size_by_ext_source = defaultdict(Counter)
    kind_counts = Counter()
    newest_mtime = 0
    oldest_mtime = None
    n_files = 0
    archives = []

    raw = open(raw_path, "w", encoding="utf-8")

    def handle(data, ext, rel_str, source, container=None):
        rec = {"path": rel_str, "source": source, "ext": ext, "size": len(data)}
        if container:
            rec["container"] = container
        try:
            rec.update(analyse_bytes(data, ext))
        except Exception as e:
            rec["kind"] = "parse-error"
            rec["error"] = f"{type(e).__name__}: {str(e)[:200]}"
            errors.append({"path": rel_str, "container": container, "error": rec["error"]})
        kind_counts[rec["kind"]] += 1
        raw.write(json.dumps(rec, ensure_ascii=False) + "\n")
        return rec

    for dirpath, dirnames, filenames in os.walk(ROOT):
        for fn in filenames:
            p = Path(dirpath) / fn
            rel = p.relative_to(ROOT)
            src = source_of(rel)
            ext = p.suffix.lower()
            try:
                st = p.stat()
            except OSError:
                continue
            n_files += 1
            newest_mtime = max(newest_mtime, st.st_mtime)
            oldest_mtime = st.st_mtime if oldest_mtime is None else min(oldest_mtime, st.st_mtime)
            label = ext if ext in EXT_TYPE else ("archive" if is_tar(fn) else (ext or "(noext)"))
            ext_counts[label] += 1
            ext_counts_by_source[src][label] += 1
            size_by_ext[label] += st.st_size
            size_by_ext_source[src][label] += st.st_size

            if is_tar(fn):
                archives.append(str(rel))
                try:
                    with tarfile.open(p, "r:*") as tf:
                        for m in tf:
                            if not m.isfile():
                                continue
                            mext = Path(m.name).suffix.lower()
                            if mext not in EXT_TYPE:
                                continue
                            data = tf.extractfile(m).read()
                            ext_counts["tar:" + mext] += 1
                            ext_counts_by_source[src]["tar:" + mext] += 1
                            size_by_ext["tar:" + mext] += len(data)
                            handle(data, mext, m.name, src, container=str(rel))
                except Exception as e:
                    errors.append({"path": str(rel), "error": f"tar: {e}"})
                continue

            if ext not in EXT_TYPE:
                continue
            try:
                data = p.read_bytes()
            except OSError as e:
                errors.append({"path": str(rel), "error": str(e)})
                continue
            handle(data, ext, str(rel), src)

    raw.close()

    meta = {
        "root": str(ROOT),
        "files_on_disk_total": n_files,
        "newest_file_mtime_epoch": newest_mtime,
        "newest_file_mtime_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(newest_mtime)) if newest_mtime else None,
        "oldest_file_mtime_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(oldest_mtime)) if oldest_mtime else None,
        "archives_seen": archives,
        "ext_counts": dict(ext_counts),
        "ext_counts_by_source": {k: dict(v) for k, v in ext_counts_by_source.items()},
        "size_bytes_by_ext": dict(size_by_ext),
        "size_bytes_by_ext_source": {k: dict(v) for k, v in size_by_ext_source.items()},
        "kind_counts": dict(kind_counts),
        "parse_errors": errors,
        "census_elapsed_sec": round(time.perf_counter() - t0, 1),
    }
    (OUT / "census-walk.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in meta.items() if k not in ("parse_errors", "archives_seen")}, indent=2))
    print(f"parse_errors={len(errors)} archives={len(archives)}")

if __name__ == "__main__":
    main()
