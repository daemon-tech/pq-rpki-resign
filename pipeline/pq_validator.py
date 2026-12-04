#!/usr/bin/env python3
"""Local RPKI validation harness for reconstructed experimental hierarchies.

Walks the certificate hierarchy from the trust anchors (by AKI -> SKI), verifies every signature
(RSA via cryptography, ECDSA via cryptography, PQ via liboqs), checks validity intervals at a fixed
validation time, manifest presence/signature/hash list, CRL signature and revocation, and RFC 3779
resource containment (subject cert within issuer cert; ROA/ASPA payloads within the EE certificate).
Outputs validated VRP and ASPA sets (JSON) and per-object rejection reasons.
"""
import argparse
import datetime as dt
import hashlib
import json
import os
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import tbs_order as T
T.register_pq_oids()
import manifest_regen as MR
import rfc3779 as R3779
import rpki_payloads as RP
from asn1crypto import cms, x509
from asn1crypto import crl as crl_mod

OID_IP = "1.3.6.1.5.5.7.1.7"
OID_AS = "1.3.6.1.5.5.7.1.8"
OID_SKI = "2.5.29.14"
OID_AKI = "2.5.29.35"
OID_SIA = "1.3.6.1.5.5.7.1.11"
OID_EKU = "2.5.29.37"
SIA_MANIFEST = "1.3.6.1.5.5.7.48.10"
CT_ROA = "1.2.840.113549.1.9.16.1.24"
CT_MFT = "1.2.840.113549.1.9.16.1.26"
CT_ASPA = "1.2.840.113549.1.9.16.1.49"

ALG_BY_OID = {
    "1.2.840.113549.1.1.11": "rsa",
    "1.2.840.113549.1.1.1": "rsa",
    "1.2.840.10045.4.3.2": "ecdsa",
    "1.2.840.10045.2.1": "ecdsa",
}
for _name, _oid in T.PQ_OIDS.items():
    ALG_BY_OID[_oid] = _name

_PQ_VERIFIERS = {}


def _pq_verify(alg, pub, msg, sig):
    v = _PQ_VERIFIERS.get(alg)
    if v is None:
        import oqs
        v = oqs.Signature(alg)
        _PQ_VERIFIERS[alg] = v
    try:
        return bool(v.verify(msg, sig, pub))
    except Exception:
        return False


def verify_sig(alg, issuer_spki_der, message, signature):
    """issuer_spki_der: DER SubjectPublicKeyInfo of the key that should have signed."""
    if alg == "rsa":
        from cryptography import x509 as cx509
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        from cryptography.hazmat.primitives.serialization import load_der_public_key
        key = load_der_public_key(issuer_spki_der)
        try:
            key.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
            return True
        except InvalidSignature:
            return False
    if alg == "ecdsa":
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.serialization import load_der_public_key
        key = load_der_public_key(issuer_spki_der)
        try:
            key.verify(signature, message, ec.ECDSA(hashes.SHA256()))
            return True
        except InvalidSignature:
            return False
    oid, raw = T.pq_spki_public_key(issuer_spki_der)
    return _pq_verify(alg, raw, message, signature)


# ---------------------------------------------------------------- object parsing

class CertInfo:
    __slots__ = ("path", "der", "ski", "aki", "spki", "sig_alg", "not_before", "not_after", "manifest_uri",
                 "resources", "subject", "issuer", "serial", "is_ca", "eku")


def cert_ski(tbs):
    for e in tbs["extensions"]:
        if e["extn_id"].dotted == OID_SKI:
            return e["extn_value"].parsed.native
    return None


def cert_aki(tbs):
    for e in tbs["extensions"]:
        if e["extn_id"].dotted == OID_AKI:
            k = e["extn_value"].parsed["key_identifier"].native
            return k
    return None


def resources_of_cert(tbs):
    res = {}
    for e in tbs["extensions"]:
        oid = e["extn_id"].dotted
        if oid == OID_IP:
            for afi, r in R3779.ip_resources(e["extn_value"].parsed.dump()).items():
                res["ip%d" % afi] = r
        elif oid == OID_AS:
            res["as"] = R3779.as_resources(e["extn_value"].parsed.dump())
    return res


def load_cert(path, der=None):
    der = der if der is not None else Path(path).read_bytes()
    c = x509.Certificate.load(der)
    tbs = c["tbs_certificate"]
    ci = CertInfo()
    ci.path = str(path)
    ci.der = der
    ci.ski = cert_ski(tbs)
    ci.aki = cert_aki(tbs)
    ci.spki = tbs["subject_public_key_info"].dump()
    ci.sig_alg = ALG_BY_OID.get(c["signature_algorithm"]["algorithm"].dotted, c["signature_algorithm"]["algorithm"].dotted)
    ci.not_before = tbs["validity"]["not_before"].native
    ci.not_after = tbs["validity"]["not_after"].native
    ci.manifest_uri = None
    for e in tbs["extensions"]:
        if e["extn_id"].dotted == OID_SIA:
            for a in e["extn_value"].parsed:
                if a["access_method"].dotted == SIA_MANIFEST:
                    ci.manifest_uri = a["access_location"].native
        if e["extn_id"].dotted == OID_EKU:
            ci.eku = [x.dotted for x in e["extn_value"].parsed]
    ci.resources = resources_of_cert(tbs)
    ci.subject = tbs["subject"].human_friendly
    ci.issuer = tbs["issuer"].human_friendly
    ci.serial = tbs["serial_number"].native
    ci.is_ca = bool(tbs["extensions"] and any(e["extn_id"].dotted == "2.5.29.19" and e["extn_value"].parsed["ca"].native
                                             for e in tbs["extensions"]))
    return ci


def verify_cert_sig(cert: CertInfo, issuer_spki: bytes) -> bool:
    c = x509.Certificate.load(cert.der)
    return verify_sig(cert.sig_alg, issuer_spki, c["tbs_certificate"].dump(), c["signature_value"].native)


class CMSInfo:
    pass


def load_cms(der):
    ci = cms.ContentInfo.load(der)
    sd = ci["content"]
    info = CMSInfo()
    info.der = der
    info.sd = sd
    info.signer = sd["signer_infos"][0]
    info.content_type = sd["encap_content_info"]["content_type"].dotted
    info.econtent = T._econtent_octets(sd["encap_content_info"])
    ee = sd["certificates"][0].chosen
    info.ee_der = ee.dump()
    info.sid = info.signer["sid"].chosen.native if info.signer["sid"].name == "subject_key_identifier" else None
    return info


def verify_cms(info: CMSInfo):
    """Returns (cms_sig_ok, digest_ok, ee CertInfo)."""
    ee = load_cert("<embedded-ee>", info.ee_der)
    alg = ALG_BY_OID.get(info.signer["signature_algorithm"]["algorithm"].dotted)
    if alg is None:
        # RSA SignerInfo uses rsaEncryption; handled by table. Unknown:
        alg = "?"
    sig_ok = verify_sig(alg, ee.spki, T.cms_signed_attrs_bytes(info.signer), info.signer["signature"].native) if alg != "?" else False
    digest = hashlib.sha256(info.econtent).digest()
    md_ok = any(a["values"][0].native == digest for a in info.signer["signed_attrs"] if a["type"].native == "message_digest")
    return sig_ok, md_ok, ee


def crl_info(der):
    obj = crl_mod.CertificateList.load(der)
    tbs = obj["tbs_cert_list"]
    aki = None
    for e in tbs["crl_extensions"]:
        if e["extn_id"].dotted == OID_AKI:
            aki = e["extn_value"].parsed["key_identifier"].native
    revoked = set()
    if tbs["revoked_certificates"].native is not None:
        for r in tbs["revoked_certificates"]:
            revoked.add(r["user_certificate"].native)
    alg = ALG_BY_OID.get(obj["signature_algorithm"]["algorithm"].dotted, "?")
    return obj, aki, revoked, alg

# ---------------------------------------------------------------- validation walk

def _utc(x):
    return x if x.tzinfo else x.replace(tzinfo=dt.timezone.utc)


def index_tree(root: Path, sources):
    certs_by_ski = defaultdict(list)
    mft_by_base = defaultdict(list)
    files_by_dir = defaultdict(set)
    all_files = 0
    for src in sources:
        base = root / src
        for dp, dn, fs in os.walk(base):
            for f in fs:
                all_files += 1
                p = Path(dp) / f
                files_by_dir[dp].add(f)
                ext = os.path.splitext(f)[1].lower()
                if ext == ".cer":
                    try:
                        ci = load_cert(p)
                    except Exception:
                        continue
                    if ci.ski:
                        certs_by_ski[ci.ski].append(ci)
                elif ext == ".mft":
                    mft_by_base[f].append(p)
    return certs_by_ski, mft_by_base, all_files


def validate(root: Path, sources, ta_paths, validation_time: dt.datetime):
    certs_by_ski, mft_by_base, all_files = index_tree(root, sources)
    stats = Counter()
    rejections = []
    vrps = set()
    aspas = {}
    aspa_conflicts = []
    validated_objects = set()

    def reject(path, reason):
        stats["reject:" + reason] += 1
        if len(rejections) < 100000:
            rejections.append({"object": str(path), "reason": reason})

    def time_ok(nb, na):
        return _utc(nb) <= validation_time <= _utc(na)

    # queue of (cert, issuer_spki_or_None_for_self, issuer_resources, issuer_revoked_serials)
    queue = []
    for ta in ta_paths:
        ci = load_cert(ta)
        if not time_ok(ci.not_before, ci.not_after):
            reject(ta, "ta_expired_or_not_yet_valid")
            continue
        if not verify_cert_sig(ci, ci.spki):
            reject(ta, "ta_self_signature_invalid")
            continue
        stats["ta_ok"] += 1
        queue.append((ci, ci.resources, set(), True))

    visited = set()
    while queue:
        ca, ca_resources, ca_parent_revoked, is_ta = queue.pop()
        if ca.ski in visited:
            stats["ca_revisited_skipped"] += 1
            continue
        visited.add(ca.ski)
        if ca.serial in ca_parent_revoked:
            reject(ca.path, "ca_cert_revoked")
            continue
        # locate CA publication point via SIA rpkiManifest
        if not ca.manifest_uri:
            reject(ca.path, "ca_without_manifest_sia")
            continue
        base = ca.manifest_uri.rsplit("/", 1)[1]
        hits = mft_by_base.get(base, [])
        if len(hits) != 1:
            reject(ca.path, "manifest_missing" if not hits else "manifest_ambiguous")
            continue
        mft_path = hits[0]
        pp_dir = mft_path.parent
        # manifest
        try:
            minfo = load_cms(mft_path.read_bytes())
        except Exception:
            reject(mft_path, "manifest_unparseable")
            continue
        if minfo.content_type != CT_MFT:
            reject(mft_path, "manifest_wrong_content_type")
            continue
        sig_ok, md_ok, ee = verify_cms(minfo)
        if not (sig_ok and md_ok):
            reject(mft_path, "manifest_cms_signature_invalid" if not sig_ok else "manifest_digest_mismatch")
            continue
        if ee.aki != ca.ski or not verify_cert_sig(ee, ca.spki):
            reject(mft_path, "manifest_ee_cert_invalid")
            continue
        if not (time_ok(ee.not_before, ee.not_after)):
            reject(mft_path, "manifest_ee_expired")
            continue
        manifest = MR.Manifest.load(minfo.econtent)
        if not (time_ok(manifest["this_update"].native, manifest["next_update"].native)):
            reject(mft_path, "manifest_stale_or_not_yet_valid")
            continue
        ok, bad, missing = MR.manifest_hashes_match(minfo.der, pp_dir)
        if bad:
            reject(mft_path, "manifest_hash_mismatch")
            continue
        stats["manifest_entries_missing_files"] += len(missing)
        listed = {e["file"].native for e in manifest["file_list"]}
        stats["manifests_valid"] += 1
        # CRL
        crls = [n for n in listed if n.endswith(".crl")]
        revoked = set()
        crl_ok = True
        for cn in crls:
            cp = pp_dir / cn
            if not cp.is_file():
                continue
            try:
                cobj, caki, crev, calg = crl_info(cp.read_bytes())
            except Exception:
                reject(cp, "crl_unparseable"); crl_ok = False; continue
            if caki != ca.ski or not verify_sig(calg, ca.spki, cobj["tbs_cert_list"].dump(), cobj["signature"].native):
                reject(cp, "crl_signature_or_aki_invalid"); crl_ok = False; continue
            revoked |= crev
            stats["crls_valid"] += 1
        if not crl_ok:
            continue
        if not crls:
            reject(mft_path, "no_crl_listed_in_manifest")
            continue
        # files in publication point listed on manifest
        for name in sorted(listed):
            fp = pp_dir / name
            if not fp.is_file() or name.endswith((".mft", ".crl")):
                continue
            ext = os.path.splitext(name)[1].lower()
            if ext == ".cer":
                try:
                    child = load_cert(fp)
                except Exception:
                    reject(fp, "cert_unparseable"); continue
                if "bgpsec" in name.lower():
                    # BGPsec router cert: not part of the CA hierarchy / VRP/ASPA output
                    stats["bgpsec_router_certs_skipped"] += 1
                    continue
                if child.aki != ca.ski:
                    reject(fp, "cert_aki_mismatch"); continue
                if not verify_cert_sig(child, ca.spki):
                    reject(fp, "cert_signature_invalid"); continue
                if not time_ok(child.not_before, child.not_after):
                    reject(fp, "cert_expired_or_not_yet_valid"); continue
                if child.serial in revoked:
                    reject(fp, "cert_revoked"); continue
                if not R3779.resources_contained(child.resources, ca_resources):
                    reject(fp, "cert_resources_not_contained_in_issuer"); continue
                stats["ca_certs_valid"] += 1
                queue.append((child, _intersect_inherit(child.resources, ca_resources), revoked, False))
            elif ext in (".roa", ".asa", ".aspa"):
                try:
                    oinfo = load_cms(fp.read_bytes())
                except Exception:
                    reject(fp, "cms_unparseable"); continue
                expected_ct = CT_ROA if ext == ".roa" else CT_ASPA
                if oinfo.content_type != expected_ct:
                    reject(fp, "cms_wrong_content_type"); continue
                sig_ok, md_ok, ee = verify_cms(oinfo)
                if not sig_ok:
                    reject(fp, "cms_signature_invalid"); continue
                if not md_ok:
                    reject(fp, "cms_digest_mismatch"); continue
                if ee.aki != ca.ski or not verify_cert_sig(ee, ca.spki):
                    reject(fp, "ee_cert_signature_invalid"); continue
                if not time_ok(ee.not_before, ee.not_after):
                    reject(fp, "ee_cert_expired_or_not_yet_valid"); continue
                if ee.serial in revoked:
                    reject(fp, "ee_cert_revoked"); continue
                if not R3779.resources_contained(ee.resources, ca_resources):
                    reject(fp, "ee_resources_not_contained_in_issuer"); continue
                if ext == ".roa":
                    try:
                        payload = RP.parse_roa(oinfo.econtent)
                    except Exception:
                        reject(fp, "roa_payload_unparseable"); continue
                    if not _roa_resources_ok(payload, ee.resources):
                        reject(fp, "roa_prefixes_not_in_ee_resources"); continue
                    vrps |= payload
                    stats["roas_valid"] += 1
                else:
                    try:
                        customer, providers = RP.parse_aspa(oinfo.econtent)
                    except Exception:
                        reject(fp, "aspa_payload_unparseable"); continue
                    if not R3779.ranges_contained([(customer, customer)], ee.resources.get("as", [])):
                        reject(fp, "aspa_customer_not_in_ee_resources"); continue
                    prev = aspas.get(customer)
                    if prev is not None and prev != providers:
                        aspa_conflicts.append(customer)
                    aspas[customer] = tuple(sorted(set(prev or ()) | set(providers)))
                    stats["aspas_valid"] += 1
                validated_objects.add(str(fp.relative_to(root)))
            else:
                stats["other_listed_files"] += 1
    return {
        "stats": dict(stats),
        "vrps": sorted([list(v) for v in vrps]),
        "aspas": {str(k): list(v) for k, v in sorted(aspas.items())},
        "aspa_conflicts": sorted(set(aspa_conflicts)),
        "rejections": rejections,
        "files_in_tree": all_files,
    }


def _intersect_inherit(child, parent):
    out = {}
    for k, v in child.items():
        out[k] = parent.get(k, []) if v == R3779.INHERIT else v
    return out


def _ip_int(prefix):
    import ipaddress
    net = ipaddress.ip_network(prefix, strict=False)
    width = net.max_prefixlen
    lo = int(net.network_address)
    hi = int(net.broadcast_address)
    return ("ip1" if width == 32 else "ip2"), lo, hi


def _roa_resources_ok(vrps, ee_resources):
    for asn, prefix, ml in vrps:
        kind, lo, hi = _ip_int(prefix)
        if not R3779.ranges_contained([(lo, hi)], ee_resources.get(kind, [])):
            return False
        # RFC 6482: a ROA EE certificate carries only the IP resource extension (no AS resources),
        # so the origin AS is not checked against the EE certificate.
    return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tree", type=Path, required=True)
    ap.add_argument("--sources", default="ripe,apnic,apnic-member")
    ap.add_argument("--ta", action="append", required=True, help="trust anchor certificate path")
    ap.add_argument("--validation-time", required=True, help="ISO 8601 UTC, e.g. 2026-12-03T00:00:00Z")
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()
    vt = dt.datetime.fromisoformat(args.validation_time.replace("Z", "+00:00"))
    import time
    t0 = time.perf_counter()
    res = validate(args.tree, args.sources.split(","), [Path(p) for p in args.ta], vt)
    res["seconds"] = round(time.perf_counter() - t0, 2)
    try:
        import resource
        res["peak_rss_mb"] = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)
        res["cpu_seconds"] = round(resource.getrusage(resource.RUSAGE_SELF).ru_utime + resource.getrusage(resource.RUSAGE_SELF).ru_stime, 2)
    except Exception:
        pass
    res["vrp_count"] = len(res["vrps"])
    res["aspa_count"] = len(res["aspas"])
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(res, indent=1), encoding="utf-8")
    summary = {k: res.get(k) for k in ("vrp_count", "aspa_count", "seconds", "files_in_tree", "peak_rss_mb", "cpu_seconds")}
    summary["stats"] = res["stats"]
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()