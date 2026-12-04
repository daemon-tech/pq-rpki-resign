#!/usr/bin/env python3
"""
Correct-order re-signing of X.509 certificates (and, later, CRLs / CMS).

Order (the fix for the TBS signing-order bug):
  1. build the NEW TBS: new subject SPKI, new signature-algorithm OID (TBS + outer),
     updated SKI (SHA-1 of the new subject public key BIT STRING contents, RFC 5280 4.2.1.2 method 1),
     updated AKI keyIdentifier when the issuer key changed.
  2. sign the NEW TBS bytes.
  3. insert the signature into the outer signatureValue.
  4. verify by re-parsing the OUTPUT with an independent library
     (cryptography for RSA / ECDSA; liboqs for PQ, when available).

No dependence on asn1_rpki.py.
"""
import hashlib
from dataclasses import dataclass
from typing import Optional

from asn1crypto import algos, core, keys, x509

OID_SHA256_RSA = "1.2.840.113549.1.1.11"
OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2"
OID_RSA_KEY = "1.2.840.113549.1.1.1"
OID_EC_KEY = "1.2.840.10045.2.1"
OID_SKI = "2.5.29.14"
OID_AKI = "2.5.29.35"


@dataclass
class ResignResult:
    der: bytes
    tbs_der: bytes          # the exact bytes that were signed
    signature: bytes


def _sig_alg(oid: str) -> algos.SignedDigestAlgorithm:
    # ECDSA AlgorithmIdentifier parameters MUST be absent; RSA uses NULL (RFC 3279 / 5758 / 7935).
    if oid == OID_ECDSA_SHA256 or oid in PQ_OIDS.values():
        return algos.SignedDigestAlgorithm({"algorithm": oid})
    return algos.SignedDigestAlgorithm({"algorithm": oid, "parameters": core.Null()})


def ski_of_spki(spki: keys.PublicKeyInfo) -> bytes:
    """RFC 5280 4.2.1.2 method (1): SHA-1 of the subjectPublicKey BIT STRING value (excluding tag, length, unused bits)."""
    return hashlib.sha1(spki["public_key"].contents[1:]).digest()  # contents = unused-bits byte + key bits


def _set_ski(tbs: x509.TbsCertificate, ski: bytes) -> None:
    exts = tbs["extensions"]
    found = False
    if exts is not None and len(exts):
        for ext in exts:
            if ext["extn_id"].dotted == OID_SKI:
                ext["extn_value"] = core.ParsableOctetString(core.OctetString(ski).dump())
                found = True
    if not found:
        raise ValueError("certificate has no Subject Key Identifier extension")


def _set_aki(tbs: x509.TbsCertificate, aki: bytes) -> None:
    exts = tbs["extensions"]
    if exts is not None and len(exts):
        for ext in exts:
            if ext["extn_id"].dotted == OID_AKI:
                aki_obj = ext["extn_value"].parsed
                aki_obj["key_identifier"] = aki
                ext["extn_value"] = core.ParsableOctetString(aki_obj.dump())
                return
    # Self-signed trust anchors (e.g. apnic-rpki-root-iana-origin.cer) have no AKI extension.
    # RFC 6487 does not require one for a self-signed TA; leave the certificate without AKI.
    tbs_subject = tbs["subject"].dump()
    if tbs_subject == tbs["issuer"].dump():
        return
    raise ValueError("certificate has no Authority Key Identifier extension")


def build_new_tbs(
    cert_der: bytes,
    new_spki_der: bytes,
    sig_alg_oid: str,
    new_aki: Optional[bytes] = None,
    update_ski: bool = True,
) -> "tuple[x509.Certificate, bytes]":
    """Return (certificate object with modified TBS and algorithm ids, DER of the NEW TBS)."""
    register_pq_oids()
    cert = x509.Certificate.load(cert_der)
    tbs = cert["tbs_certificate"]
    new_spki = keys.PublicKeyInfo.load(new_spki_der)
    tbs["subject_public_key_info"] = new_spki
    alg = _sig_alg(sig_alg_oid)
    tbs["signature"] = alg
    cert["signature_algorithm"] = _sig_alg(sig_alg_oid)
    if update_ski:
        _set_ski(tbs, ski_of_spki(new_spki))
    if new_aki is not None:
        _set_aki(tbs, new_aki)
    tbs_der = tbs.dump(force=True)
    return cert, tbs_der


def resign_certificate(
    cert_der: bytes,
    new_spki_der: bytes,
    sig_alg_oid: str,
    sign_fn,
    new_aki: Optional[bytes] = None,
    update_ski: bool = True,
) -> ResignResult:
    """Correct order: new TBS -> sign new TBS -> insert signature."""
    cert, tbs_der = build_new_tbs(cert_der, new_spki_der, sig_alg_oid, new_aki, update_ski)
    signature = sign_fn(tbs_der)
    cert["signature_value"] = signature
    return ResignResult(cert.dump(force=True), tbs_der, signature)


def resign_certificate_old_order(
    cert_der: bytes,
    new_spki_der: bytes,
    sig_alg_oid: str,
    sign_fn,
) -> ResignResult:
    """The BUG, reproduced for the regression test: sign the ORIGINAL TBS, then modify the TBS."""
    original_tbs = x509.Certificate.load(cert_der)["tbs_certificate"].dump()
    signature = sign_fn(original_tbs)
    cert, tbs_der = build_new_tbs(cert_der, new_spki_der, sig_alg_oid)
    cert["signature_value"] = signature
    return ResignResult(cert.dump(force=True), tbs_der, signature)


# ---------------- independent verification of the OUTPUT ----------------

def output_tbs_and_sig(cert_der: bytes) -> "tuple[bytes, bytes]":
    cert = x509.Certificate.load(cert_der)
    return cert["tbs_certificate"].dump(), cert["signature_value"].native


def verify_output_ecdsa(cert_der: bytes, issuer_public_key) -> bool:
    """Verify the output certificate's signature over its OWN TBS with `cryptography` (independent of asn1crypto)."""
    from cryptography import x509 as cx509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    cert = cx509.load_der_x509_certificate(cert_der)
    try:
        issuer_public_key.verify(cert.signature, cert.tbs_certificate_bytes, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def verify_output_rsa(cert_der: bytes, issuer_public_key) -> bool:
    from cryptography import x509 as cx509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    cert = cx509.load_der_x509_certificate(cert_der)
    try:
        issuer_public_key.verify(cert.signature, cert.tbs_certificate_bytes, padding.PKCS1v15(), hashes.SHA256())
        return True
    except InvalidSignature:
        return False


# ======================= CRL =======================

def _crl_set_aki(tbs, aki: bytes) -> None:
    exts = tbs["crl_extensions"]
    if exts is not None and len(exts):
        for ext in exts:
            if ext["extn_id"].dotted == OID_AKI:
                aki_obj = ext["extn_value"].parsed
                aki_obj["key_identifier"] = aki
                ext["extn_value"] = core.ParsableOctetString(aki_obj.dump())
                return
    raise ValueError("CRL has no Authority Key Identifier extension")


def build_new_tbs_crl(crl_der: bytes, sig_alg_oid: str, new_aki: Optional[bytes] = None):
    from asn1crypto import crl as crl_mod
    obj = crl_mod.CertificateList.load(crl_der)
    tbs = obj["tbs_cert_list"]
    tbs["signature"] = _sig_alg(sig_alg_oid)
    obj["signature_algorithm"] = _sig_alg(sig_alg_oid)
    if new_aki is not None:
        _crl_set_aki(tbs, new_aki)
    return obj, tbs.dump(force=True)


def resign_crl(crl_der: bytes, sig_alg_oid: str, sign_fn, new_aki: Optional[bytes] = None) -> ResignResult:
    """Correct order: new TBSCertList (new alg OID, new AKI) -> sign it -> insert signature."""
    obj, tbs_der = build_new_tbs_crl(crl_der, sig_alg_oid, new_aki)
    signature = sign_fn(tbs_der)
    obj["signature"] = signature
    return ResignResult(obj.dump(force=True), tbs_der, signature)


def resign_crl_old_order(crl_der: bytes, sig_alg_oid: str, sign_fn, new_aki: Optional[bytes] = None) -> ResignResult:
    """BUG reproduced for regression test: sign original TBSCertList, then modify it."""
    from asn1crypto import crl as crl_mod
    original_tbs = crl_mod.CertificateList.load(crl_der)["tbs_cert_list"].dump()
    signature = sign_fn(original_tbs)
    obj, tbs_der = build_new_tbs_crl(crl_der, sig_alg_oid, new_aki)
    obj["signature"] = signature
    return ResignResult(obj.dump(force=True), tbs_der, signature)


def verify_output_crl_ecdsa(crl_der: bytes, issuer_public_key) -> bool:
    from cryptography import x509 as cx509
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec

    obj = cx509.load_der_x509_crl(crl_der)
    try:
        issuer_public_key.verify(obj.signature, obj.tbs_certlist_bytes, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


# ======================= CMS (ROA / manifest / ASPA) =======================

def _econtent_octets(encap) -> bytes:
    """eContent is [0] EXPLICIT OCTET STRING; the digest is over the OCTET STRING contents."""
    return encap["content"].contents


def _set_message_digest(signed_attrs, digest: bytes) -> None:
    for attr in signed_attrs:
        if attr["type"].native == "message_digest":
            attr["values"][0] = digest
            return
    raise ValueError("signedAttrs has no message-digest attribute")


def cms_signed_attrs_bytes(signer_info) -> bytes:
    """DER of signedAttrs re-tagged as SET OF (RFC 5652 5.4)."""
    return signer_info["signed_attrs"].untag().dump(force=True)


def resign_cms(
    cms_der: bytes,
    sig_alg_oid: str,
    ee_sign_fn,
    new_ee_spki_der: bytes,
    ee_cert_sign_fn,
    ee_cert_issuer_aki: Optional[bytes] = None,
    new_econtent: Optional[bytes] = None,
) -> ResignResult:
    """Correct order for a CMS signed object.

    1. Re-issue the embedded EE certificate: new EE SPKI + new alg OID (+ AKI of issuing CA),
       signed by the issuing CA key  (ee_cert_sign_fn).
    2. Optionally replace eContent (e.g. regenerated manifest file list).
    3. Recompute the message-digest attribute over the (new) eContent.
    4. Sign the DER of the NEW signedAttrs with the EE key (ee_sign_fn).
    5. Insert signature, update SignerInfo signature algorithm and SID (= new EE SKI).
    """
    from asn1crypto import cms

    ci = cms.ContentInfo.load(cms_der)
    sd = ci["content"]
    signer = sd["signer_infos"][0]

    # 1. EE certificate
    if sd["certificates"] is None or len(sd["certificates"]) == 0:
        raise ValueError("CMS object has no embedded EE certificate")
    ee_choice = sd["certificates"][0]
    ee_res = resign_certificate(
        ee_choice.chosen.dump(), new_ee_spki_der, sig_alg_oid, ee_cert_sign_fn, ee_cert_issuer_aki, update_ski=True
    )
    sd["certificates"][0] = cms.CertificateChoices({"certificate": x509.Certificate.load(ee_res.der)})
    new_ee_ski = ski_of_spki(keys.PublicKeyInfo.load(new_ee_spki_der))

    # 2. eContent
    encap = sd["encap_content_info"]
    if new_econtent is not None:
        encap["content"] = new_econtent

    # 3. message-digest attribute over the (new) eContent
    digest = hashlib.sha256(_econtent_octets(encap)).digest()
    _set_message_digest(signer["signed_attrs"], digest)

    # 4. sign NEW signedAttrs
    to_sign = cms_signed_attrs_bytes(signer)
    signature = ee_sign_fn(to_sign)

    # 5. insert
    signer["signature"] = signature
    signer["signature_algorithm"] = _cms_sig_alg(sig_alg_oid)
    signer["digest_algorithm"] = algos.DigestAlgorithm({"algorithm": "sha256"})
    if signer["sid"].name == "subject_key_identifier":
        signer["sid"] = cms.SignerIdentifier({"subject_key_identifier": new_ee_ski})
    return ResignResult(ci.dump(force=True), to_sign, signature)


def _cms_sig_alg(sig_alg_oid: str):
    # RFC 4056 / RFC 5754: RSA in CMS SignerInfo uses rsaEncryption; ECDSA uses ecdsa-with-SHA256.
    if sig_alg_oid == OID_SHA256_RSA:
        return algos.SignedDigestAlgorithm({"algorithm": OID_RSA_KEY, "parameters": core.Null()})
    return _sig_alg(sig_alg_oid)


def verify_output_cms(cms_der: bytes, ee_public_key, kind: str) -> "tuple[bool, bool]":
    """Independently check the OUTPUT CMS object with `cryptography`.

    Returns (cms_signature_valid_over_signed_attrs, message_digest_matches_econtent).
    kind: 'rsa' or 'ecdsa'.
    """
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding
    from asn1crypto import cms

    ci = cms.ContentInfo.load(cms_der)
    sd = ci["content"]
    signer = sd["signer_infos"][0]
    to_verify = cms_signed_attrs_bytes(signer)
    sig = signer["signature"].native
    try:
        if kind == "rsa":
            ee_public_key.verify(sig, to_verify, padding.PKCS1v15(), hashes.SHA256())
        else:
            ee_public_key.verify(sig, to_verify, ec.ECDSA(hashes.SHA256()))
        sig_ok = True
    except InvalidSignature:
        sig_ok = False
    digest = hashlib.sha256(_econtent_octets(sd["encap_content_info"])).digest()
    md_ok = False
    for attr in signer["signed_attrs"]:
        if attr["type"].native == "message_digest":
            md_ok = attr["values"][0].native == digest
    return sig_ok, md_ok


def resign_cms_old_order(
    cms_der: bytes,
    sig_alg_oid: str,
    ee_sign_fn,
    new_ee_spki_der: bytes,
    ee_cert_sign_fn,
    ee_cert_issuer_aki: Optional[bytes] = None,
    new_econtent: Optional[bytes] = None,
) -> ResignResult:
    """BUG reproduced for the regression test: sign the ORIGINAL signedAttrs, then apply all
    changes (new EE cert, new eContent, recomputed message-digest) and insert the old signature."""
    from asn1crypto import cms

    sd0 = cms.ContentInfo.load(cms_der)["content"]
    original_to_sign = cms_signed_attrs_bytes(sd0["signer_infos"][0])
    signature = ee_sign_fn(original_to_sign)

    res = resign_cms(cms_der, sig_alg_oid, lambda d: signature, new_ee_spki_der,
                     ee_cert_sign_fn, ee_cert_issuer_aki, new_econtent)
    return ResignResult(res.der, res.tbs_der, signature)


def get_cms_econtent(cms_der: bytes) -> bytes:
    from asn1crypto import cms
    return _econtent_octets(cms.ContentInfo.load(cms_der)["content"]["encap_content_info"])


def get_cms_ee_cert(cms_der: bytes) -> bytes:
    from asn1crypto import cms
    return cms.ContentInfo.load(cms_der)["content"]["certificates"][0].chosen.dump()


def get_cms_sid(cms_der: bytes) -> bytes:
    from asn1crypto import cms
    return cms.ContentInfo.load(cms_der)["content"]["signer_infos"][0]["sid"].chosen.native


# ======================= Post-quantum (liboqs) =======================
# Experimental OIDs used by the existing post-quantum-rpki code (asn1_rpki.py). These are NOT
# IANA/NIST assignments (NIST ML-DSA OIDs are 2.16.840.1.101.3.4.3.17/18/19); labelled experimental.
PQ_OIDS = {
    "Falcon-512": "1.3.9999.3.6.4",
    "ML-DSA-44": "1.3.6.1.4.1.2.267.1.6.5",
    "ML-DSA-65": "1.3.6.1.4.1.2.267.1.6.7",
}
_PQ_REGISTERED = False


def register_pq_oids() -> None:
    """Teach asn1crypto our experimental PQ OIDs and treat their keys as opaque bit strings."""
    global _PQ_REGISTERED
    if _PQ_REGISTERED:
        return
    classes = (keys.PublicKeyAlgorithmId, algos.SignedDigestAlgorithmId, algos.DigestAlgorithmId)
    for cls in classes:
        if getattr(cls, "_map", None) is None:
            continue
        if cls._reverse_map is None:
            cls()._setup()
        for name, oid in PQ_OIDS.items():
            cls._map[oid] = name.lower().replace("-", "_")
            cls._reverse_map[name.lower().replace("-", "_")] = oid
    opaque = frozenset(n.lower().replace("-", "_") for n in PQ_OIDS)
    original = keys.PublicKeyInfo._public_key_spec

    def _spec(self, _orig=original, _opaque=opaque):
        if self["algorithm"]["algorithm"].native in _opaque:
            return (keys.OctetBitString, None)
        return _orig(self)

    keys.PublicKeyInfo._public_key_spec = _spec
    if keys.PublicKeyInfo._spec_callbacks is not None:
        keys.PublicKeyInfo._spec_callbacks["public_key"] = _spec
    _PQ_REGISTERED = True


def pq_spki_der(alg_name: str, public_key: bytes) -> bytes:
    """SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier(oid, absent params), BIT STRING(raw PQ key) }."""
    register_pq_oids()
    spki = keys.PublicKeyInfo({
        "algorithm": {"algorithm": PQ_OIDS[alg_name]},
        "public_key": public_key,
    })
    return spki.dump(force=True)


def pq_spki_public_key(spki_der: bytes) -> "tuple[str, bytes]":
    """Return (algorithm OID, raw public key bytes) from an SPKI, via asn1crypto re-parse."""
    register_pq_oids()
    spki = keys.PublicKeyInfo.load(spki_der)
    return spki["algorithm"]["algorithm"].dotted, spki["public_key"].contents[1:]


class OqsSigner:
    """liboqs keypair wrapper. sign_fn signs arbitrary bytes; verify uses a fresh verifier object."""

    def __init__(self, alg_name: str):
        import oqs
        self.alg_name = alg_name
        self._sig = oqs.Signature(alg_name)
        self.public_key = self._sig.generate_keypair()

    def sign(self, data: bytes) -> bytes:
        return self._sig.sign(data)

    @property
    def spki_der(self) -> bytes:
        return pq_spki_der(self.alg_name, self.public_key)


def verify_pq(alg_name: str, public_key: bytes, message: bytes, signature: bytes) -> bool:
    import oqs
    with oqs.Signature(alg_name) as v:
        try:
            return bool(v.verify(message, signature, public_key))
        except Exception:
            return False


def cert_spki_der(cert_der: bytes) -> bytes:
    return x509.Certificate.load(cert_der)["tbs_certificate"]["subject_public_key_info"].dump()


def verify_output_cert_pq(cert_der: bytes, alg_name: str, issuer_public_key: bytes) -> bool:
    """Re-parse the OUTPUT certificate; verify its signature over its OWN tbsCertificate with liboqs."""
    cert = x509.Certificate.load(cert_der)
    tbs = cert["tbs_certificate"].dump()
    sig = cert["signature_value"].native
    return verify_pq(alg_name, issuer_public_key, tbs, sig)


def verify_output_crl_pq(crl_der: bytes, alg_name: str, issuer_public_key: bytes) -> bool:
    from asn1crypto import crl as crl_mod
    obj = crl_mod.CertificateList.load(crl_der)
    return verify_pq(alg_name, issuer_public_key, obj["tbs_cert_list"].dump(), obj["signature"].native)


def verify_output_cms_pq(cms_der: bytes, alg_name: str, ee_public_key: bytes) -> "tuple[bool, bool]":
    """(CMS signature valid over DER SET OF signedAttrs, message-digest attr == SHA-256(eContent))."""
    from asn1crypto import cms
    sd = cms.ContentInfo.load(cms_der)["content"]
    signer = sd["signer_infos"][0]
    sig_ok = verify_pq(alg_name, ee_public_key, cms_signed_attrs_bytes(signer), signer["signature"].native)
    digest = hashlib.sha256(_econtent_octets(sd["encap_content_info"])).digest()
    md_ok = any(a["values"][0].native == digest for a in signer["signed_attrs"] if a["type"].native == "message_digest")
    return sig_ok, md_ok