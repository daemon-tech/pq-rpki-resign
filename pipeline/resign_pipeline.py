#!/usr/bin/env python3
"""Re-sign an RPKI input tree and compare serial and process runs."""
import argparse
import base64
import concurrent.futures
import hashlib
import json
import math
import os
import re
import sys
import statistics
import multiprocessing
import platform
import time
from collections import Counter
from pathlib import Path

DEFAULT_INPUT = Path("/data/original")
PIPELINE = Path(__file__).resolve().parent
KEYSTORE = Path(os.environ.get("PQ_KEYSTORE", str(PIPELINE / "keystore")))
_WORKER = {}
_CERT_KEY_MAP = {}
ALGORITHMS = {"falcon512": "Falcon-512", "mldsa44": "ML-DSA-44", "mldsa65": "ML-DSA-65"}
KEY_LENGTHS = {"ML-DSA-44": (1312, 2560), "ML-DSA-65": (1952, 4032), "Falcon-512": (897, 1281)}
ALGORITHM_CHOICES = ("original-copy", "ecdsa-p256", *ALGORITHMS)

sys.path.insert(0, str(PIPELINE))
from asn1_rpki import (  # noqa: E402
    create_resigned_object, detect_rpki_object_type, extract_tbs_for_signing,
    extract_ee_certificate_tbs_from_cms, replace_cms_signature,
)


def key_file(algorithm, identity):
    tag = hashlib.sha256((algorithm + "\0" + identity).encode()).hexdigest()
    return KEYSTORE / (tag + ".json")


def get_secret(signer):
    secret = getattr(signer, "secret_key", None)
    if secret:
        return bytes(secret)
    export = getattr(signer, "export_secret_key", None)
    if export:
        return bytes(export())
    raise RuntimeError("liboqs-python did not expose the generated secret key")


def load_liboqs():
    import ctypes
    import ctypes.util
    import oqs
    library_name = ctypes.util.find_library("oqs")
    if not library_name:
        for module in (oqs, sys.modules.get("oqs.oqs")):
            if module is None:
                continue
            for value in vars(module).values():
                if isinstance(value, ctypes.CDLL):
                    library_name = value._name
                    break
            if library_name:
                break
    if not library_name:
        raise RuntimeError("could not locate the loaded liboqs shared library")
    return ctypes.CDLL(library_name)


def generate_c_keypair(algorithm):
    import ctypes
    public_len, secret_len = KEY_LENGTHS[algorithm]
    lib = load_liboqs()
    new_sig = lib.OQS_SIG_new
    new_sig.argtypes = [ctypes.c_char_p]
    new_sig.restype = ctypes.c_void_p
    sig = new_sig(algorithm.encode())
    if not sig:
        raise RuntimeError("OQS_SIG_new failed for " + algorithm)
    public = (ctypes.c_ubyte * public_len)()
    secret = (ctypes.c_ubyte * secret_len)()
    keypair = lib.OQS_SIG_keypair
    keypair.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ubyte), ctypes.POINTER(ctypes.c_ubyte)]
    keypair.restype = ctypes.c_int
    try:
        if keypair(sig, public, secret) != 0:
            raise RuntimeError("OQS_SIG_keypair failed for " + algorithm)
        return bytes(public), bytes(secret)
    finally:
        free_sig = lib.OQS_SIG_free
        free_sig.argtypes = [ctypes.c_void_p]
        free_sig.restype = None
        free_sig(sig)


def seeded_keypair(algorithm, identity):
    from oqs import Signature

    signer = Signature(algorithm)
    seed_source = ("pq-routing-key-v1\0" + algorithm + "\0" + identity).encode()
    seed_length = getattr(signer, "length_keypair_seed", 32)
    if not isinstance(seed_length, int) or seed_length < 1:
        seed_length = 32
    seed = hashlib.shake_256(seed_source).digest(seed_length)
    generation = "generated-and-persisted"
    try:
        public = signer.generate_keypair(seed=seed)
        generation = "seeded"
    except (TypeError, ValueError, NotImplementedError):
        public = signer.generate_keypair()
    secret_from_return = public[1] if isinstance(public, tuple) and len(public) > 1 else None
    if isinstance(public, tuple):
        public = public[0]
    try:
        secret = bytes(secret_from_return) if secret_from_return is not None else get_secret(signer)
    except RuntimeError:
        public, secret = generate_c_keypair(algorithm)
        generation = "c-api-generated-and-persisted"
    return bytes(public), secret, generation


def load_or_create_key(algorithm, identity):
    path = key_file(algorithm, identity)
    if path.exists():
        item = json.loads(path.read_text(encoding="utf-8"))
        return base64.b64decode(item["public_key"]), base64.b64decode(item["secret_key"]), item["generation"]
    public, secret, generation = seeded_keypair(algorithm, identity)
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps({
        "algorithm": algorithm, "identity": identity, "generation": generation,
        "public_key": base64.b64encode(public).decode(),
        "secret_key": base64.b64encode(secret).decode(),
    }), encoding="utf-8")
    os.replace(temp, path)
    return public, secret, generation


def import_signer(algorithm, secret):
    cache_key = (algorithm, hashlib.sha256(secret).digest())
    cache = _WORKER.setdefault("pq_signers", {})
    if cache_key in cache:
        return cache[cache_key]
    from oqs import Signature
    try:
        signer = Signature(algorithm, secret_key=secret)
        cache[cache_key] = signer
        return signer
    except Exception:
        pass
    try:
        signer = Signature(algorithm)
        if hasattr(signer, "secret_key"):
            signer.secret_key = secret
            cache[cache_key] = signer
            return signer
    except Exception:
        pass
    signer = CtypesSigner(algorithm, secret)
    cache[cache_key] = signer
    return signer


class CtypesSigner:
    """liboqs C API fallback for versions without secret-key import in Python."""
    def __init__(self, algorithm, secret):
        import ctypes
        self.ctypes = ctypes
        self.lib = load_liboqs()
        self.handle = self.lib.OQS_SIG_new
        self.handle.argtypes = [ctypes.c_char_p]
        self.handle.restype = ctypes.c_void_p
        self.sig = self.handle(algorithm.encode())
        if not self.sig:
            raise RuntimeError("OQS_SIG_new failed for " + algorithm)
        self.secret = (ctypes.c_ubyte * len(secret)).from_buffer_copy(secret)
        self.sign_fn = self.lib.OQS_SIG_sign
        self.sign_fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ubyte), ctypes.POINTER(ctypes.c_size_t), ctypes.POINTER(ctypes.c_ubyte), ctypes.c_size_t, ctypes.POINTER(ctypes.c_ubyte)]
        self.sign_fn.restype = ctypes.c_int

    def sign(self, message):
        c = self.ctypes
        msg = (c.c_ubyte * len(message)).from_buffer_copy(message)
        out = (c.c_ubyte * 16384)()
        out_len = c.c_size_t()
        rc = self.sign_fn(self.sig, out, c.byref(out_len), msg, len(message), self.secret)
        if rc != 0:
            raise RuntimeError("OQS_SIG_sign failed with status " + str(rc))
        return bytes(out[:out_len.value])

    def verify(self, message, signature, public_key):
        c = self.ctypes
        msg = (c.c_ubyte * len(message)).from_buffer_copy(message)
        sig = (c.c_ubyte * len(signature)).from_buffer_copy(signature)
        pub = (c.c_ubyte * len(public_key)).from_buffer_copy(public_key)
        fn = self.lib.OQS_SIG_verify
        fn.argtypes = [c.c_void_p, c.POINTER(c.c_ubyte), c.c_size_t, c.POINTER(c.c_ubyte), c.c_size_t, c.POINTER(c.c_ubyte)]
        fn.restype = c.c_int
        return fn(self.sig, msg, len(message), sig, len(signature), pub) == 0


def publication_points(root, files):
    dirs = set()
    for path in files:
        if path.suffix.lower() in (".mft", ".crl"):
            dirs.add(path.parent)
    result = {}
    for path in files:
        # Walk ancestors from the file's own directory upward; first hit is the nearest publication point.
        chosen = None
        for d in (path.parent, *path.parent.parents):
            if d in dirs:
                chosen = d
                break
        result[path] = chosen if chosen is not None else path.parent
    return result


def atomic_write(path, data):
    temp = path.with_name(path.name + "." + str(os.getpid()) + ".tmp")
    temp.write_bytes(data)
    os.replace(temp, path)


def ecdsa_key(identity):
    from cryptography.hazmat.primitives.asymmetric import ec
    path = key_file("ecdsa-p256", identity)
    if path.exists():
        value = int(json.loads(path.read_text(encoding="utf-8"))["private_value"], 16)
        return ec.derive_private_key(value, ec.SECP256R1())
    key = ec.generate_private_key(ec.SECP256R1())
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps({"algorithm": "ecdsa-p256", "identity": identity,
                                "private_value": format(key.private_numbers().private_value, "x")}),
                    encoding="utf-8")
    os.replace(temp, path)
    return key


def ecdsa_spki(public_key):
    from cryptography.hazmat.primitives import serialization
    # cryptography emits the RFC 5480 SPKI (id-ecPublicKey + namedCurve secp256r1) directly.
    return public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def ecdsa_subject_key_id(public_key):
    import tbs_order
    from asn1crypto import keys
    return tbs_order.ski_of_spki(keys.PublicKeyInfo.load(ecdsa_spki(public_key)))


def initialize_worker(algorithm, keys, object_keys, cert_public_keys, cert_key_map=None):
    """Initialize process-local signers/cryptography keys once per worker."""
    _WORKER.clear()
    _WORKER.update({"algorithm": algorithm, "keys": keys, "object_keys": object_keys,
                    "cert_public_keys": cert_public_keys})
    if cert_key_map is not None:
        _WORKER["cert_key_map"] = cert_key_map
    if algorithm == "ecdsa-p256":
        identities = {"ca:" + identity for identity in keys}
        identities.update("ee:" + identity for identity in object_keys)
        identities.update(("ca:" + value) if value else ("cert:" + identity)
                          for identity, value in cert_public_keys.items())
        _WORKER["private"] = {identity: ecdsa_key(identity) for identity in identities}
    elif algorithm in ALGORITHMS:
        for public, secret in list(keys.values()) + list(object_keys.values()):
            import_signer(ALGORITHMS[algorithm], secret)



def _is_self_signed(data):
    from asn1crypto import x509
    tbs = x509.Certificate.load(data)["tbs_certificate"]
    return tbs["subject"].dump() == tbs["issuer"].dump()

def subject_pp_of_cert(data):
    """Local relative path of the publication point that this CA certificate describes (its SIA
    caRepository, id-ad-caRepository 1.3.6.1.5.5.7.48.5). Returns e.g. 'DEFAULT' or 'aca', or None."""
    from urllib.parse import urlparse
    from asn1crypto import x509
    try:
        cert = x509.Certificate.load(data)
        for ext in cert["tbs_certificate"]["extensions"] or []:
            if ext["extn_id"].dotted == "1.3.6.1.5.5.7.1.11":  # subjectInfoAccess
                for ad in ext["extn_value"].parsed:
                    if ad["access_method"].dotted == "1.3.6.1.5.5.7.48.5":
                        uri = ad["access_location"].native
                        if isinstance(uri, str):
                            parsed = urlparse(uri)
                            parts = parsed.path.strip("/").split("/", 1)
                            module = parts[0]
                            rest = parts[1].strip("/") if len(parts) > 1 else ""
                            if module not in ("repository", "member_repository"):
                                return None
                            # Local snapshot layout: ripe/, apnic/ (repository) and apnic-member/ (member_repository).
                            if module == "member_repository":
                                source = "apnic-member"
                            else:
                                source = "ripe" if "ripe" in parsed.netloc else "apnic"
                            return source + ("/" + rest if rest else "")
    except Exception:
        pass
    return None


def cert_original_ski(data):
    from asn1crypto import x509
    cert = x509.Certificate.load(data)
    for e in cert["tbs_certificate"]["extensions"] or []:
        if e["extn_id"].dotted == "2.5.29.14":
            return e["extn_value"].parsed.native
    return None


def cert_original_aki(data):
    from asn1crypto import x509
    cert = x509.Certificate.load(data)
    for e in cert["tbs_certificate"]["extensions"] or []:
        if e["extn_id"].dotted == "2.5.29.35":
            kid = e["extn_value"].parsed["key_identifier"]
            return kid.native if kid is not None else None
    return None


def build_cert_key_map(files, root, points):
    """Map original certificate SKI -> (subject publication point rel, issuer original AKI).
    Built once from the ORIGINAL .cer files so re-signed certificates keep the original
    issuer/subject key relationships (one keypair per CA publication point)."""
    ski_to_pp = {}
    for path in files:
        if path.suffix.lower() != ".cer":
            continue
        try:
            data = path.read_bytes()
            ski = cert_original_ski(data)
            pp = subject_pp_of_cert(data)
            if ski is None or pp is None:
                continue
            ski_to_pp[ski] = pp  # pp already includes the local source directory (see subject_pp_of_cert)
        except Exception:
            continue
    return ski_to_pp


def sign_one(task):
    path, root, out_root, algorithm, ca_rel = task
    keys, object_keys, cert_public_keys = _WORKER["keys"], _WORKER["object_keys"], _WORKER["cert_public_keys"]
    data = path.read_bytes()
    rel = path.relative_to(root)
    target = out_root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    ext = path.suffix.lower()
    if algorithm == "original-copy" or ext not in (".cer", ".crl", ".roa", ".mft", ".asa", ".aspa"):
        atomic_write(target, data)
        return rel.as_posix(), len(data), "copied", 0, 0, None
    kind = detect_rpki_object_type(data, str(path))
    if algorithm == "ecdsa-p256":
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        import tbs_order
        ca_identity = "ca:" + ca_rel.as_posix()
        ca_private = _WORKER["private"][ca_identity]
        ca_public = ca_private.public_key()
        ca_ski = ecdsa_subject_key_id(ca_public)
        ca_sign = lambda message: ca_private.sign(message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
        if ext in (".roa", ".mft", ".asa", ".aspa"):
            identity = "ee:" + rel.as_posix()
            ee_private = _WORKER["private"][identity]
            ee_sign = lambda message: ee_private.sign(message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
            resigned = tbs_order.resign_cms(data, tbs_order.OID_ECDSA_SHA256, ee_sign,
                                             ecdsa_spki(ee_private.public_key()), ca_sign, ca_ski)
            output = resigned.der
            cms_sig_ok, digest_ok = tbs_order.verify_output_cms(output, ee_private.public_key(), "ecdsa")
            ee_cert = tbs_order.get_cms_ee_cert(output)
            ee_cert_ok = tbs_order.verify_output_ecdsa(ee_cert, ca_public)
            atomic_write(target, output)
            return rel.as_posix(), len(output), kind, sum((cms_sig_ok, digest_ok, ee_cert_ok)), 3, None
        if ext == ".crl":
            resigned = tbs_order.resign_crl(data, tbs_order.OID_ECDSA_SHA256, ca_sign, ca_ski)
            output = resigned.der
            verified = tbs_order.verify_output_crl_ecdsa(output, ca_public)
        else:
            cert_map = _WORKER.get("cert_key_map", {})
            subject_pp = cert_map.get(cert_original_ski(data))
            issuer_pp = cert_map.get(cert_original_aki(data))
            subject_private = _WORKER["private"].get("ca:" + subject_pp) if subject_pp else None
            subject_private = subject_private or ca_private
            issuer_private = _WORKER["private"].get("ca:" + issuer_pp) if issuer_pp else None
            if issuer_private is None and issuer_pp is None and _is_self_signed(data):
                issuer_private = subject_private  # self-signed trust anchor signs itself
            issuer_private = issuer_private or _WORKER["private"].get("ca:ta:" + rel.parts[0]) or subject_private
            issuer_sign = lambda message: issuer_private.sign(message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
            resigned = tbs_order.resign_certificate(data, ecdsa_spki(subject_private.public_key()),
                                                     tbs_order.OID_ECDSA_SHA256, issuer_sign,
                                                     ecdsa_subject_key_id(issuer_private.public_key()))
            output = resigned.der
            verified = tbs_order.verify_output_ecdsa(output, issuer_private.public_key())
        atomic_write(target, output)
        return rel.as_posix(), len(output), kind, int(verified), 1, None
    # Post-quantum: correct signing order via tbs_order (new TBS/TBSCertList/signedAttrs -> sign -> insert).
    import tbs_order
    pq_name = ALGORITHMS[algorithm]
    oid = tbs_order.PQ_OIDS[pq_name]
    ca_public, ca_secret = keys[ca_rel.as_posix()]
    ca_signer = import_signer(pq_name, ca_secret)
    ca_ski = tbs_order.ski_of_spki(tbs_order.keys.PublicKeyInfo.load(tbs_order.pq_spki_der(pq_name, ca_public)))
    if ext in (".roa", ".mft", ".asa", ".aspa"):
        ee_public, ee_secret = object_keys[rel.as_posix()]
        ee_signer = import_signer(pq_name, ee_secret)
        resigned = tbs_order.resign_cms(data, oid, ee_signer.sign, tbs_order.pq_spki_der(pq_name, ee_public),
                                         ca_signer.sign, ca_ski)
        output = resigned.der
        cms_sig_ok, digest_ok = tbs_order.verify_output_cms_pq(output, pq_name, ee_public)
        ee_cert_ok = tbs_order.verify_output_cert_pq(tbs_order.get_cms_ee_cert(output), pq_name, ca_public)
        atomic_write(target, output)
        return rel.as_posix(), len(output), kind, sum((cms_sig_ok, digest_ok, ee_cert_ok)), 3, None
    if ext == ".crl":
        resigned = tbs_order.resign_crl(data, oid, ca_signer.sign, ca_ski)
        output = resigned.der
        verified = tbs_order.verify_output_crl_pq(output, pq_name, ca_public)
    else:  # .cer
        # subject key = CA key of the publication point this certificate describes (SIA caRepository);
        # issuer key  = CA key of the publication point of the ORIGINAL issuer (original AKI -> original SKI).
        cert_map = _WORKER.get("cert_key_map", {})
        own_ski = cert_original_ski(data)
        own_aki = cert_original_aki(data)
        subject_pp = cert_map.get(own_ski) if own_ski is not None else None
        subject_public = keys[subject_pp][0] if subject_pp in keys else ca_public
        issuer_pp = cert_map.get(own_aki) if own_aki is not None else None
        # Self-signed trust anchor (subject == issuer, e.g. APNIC root): issuer key = its own subject key.
        if own_aki is None and _is_self_signed(data) and subject_pp in keys:
            issuer_pp = subject_pp
        # TA-issued (issuer not in snapshot) or unresolved: experimental TA key, identity "ta:<source>"
        if issuer_pp in keys:
            issuer_public, issuer_secret = keys[issuer_pp]
        else:
            source = rel.parts[0]
            issuer_public, issuer_secret = keys.get("ta:" + source, (subject_public, None))
            if issuer_secret is None:
                issuer_public, issuer_secret = subject_public, ca_secret
        issuer_signer = import_signer(pq_name, issuer_secret)
        issuer_ski = tbs_order.ski_of_spki(tbs_order.keys.PublicKeyInfo.load(tbs_order.pq_spki_der(pq_name, issuer_public)))
        resigned = tbs_order.resign_certificate(data, tbs_order.pq_spki_der(pq_name, subject_public), oid,
                                                 issuer_signer.sign, issuer_ski)
        output = resigned.der
        verified = tbs_order.verify_output_cert_pq(output, pq_name, issuer_public)
    atomic_write(target, output)
    return rel.as_posix(), len(output), kind, int(verified), 1, None


def _sign_safe(task):
    try:
        return sign_one(task)
    except Exception as error:
        return (task[0].relative_to(task[1]).as_posix(), 0, "error", 0, 0,
                f"{type(error).__name__}: {error}")


def run_tree(files, root, out_root, algorithm, workers, chunk_size, points, keys, object_keys, cert_public_keys):
    out_root.mkdir(parents=True, exist_ok=True)
    tasks = []
    for path in files:
        ca = points[path]
        ca_rel = ca.relative_to(root)
        tasks.append((path, root, out_root, algorithm, ca_rel))
    if workers == 1:
        initialize_worker(algorithm, keys, object_keys, cert_public_keys, _CERT_KEY_MAP)
        return list(map(_sign_safe, tasks))
    context = multiprocessing.get_context("spawn")
    with concurrent.futures.ProcessPoolExecutor(
        max_workers=workers, mp_context=context, initializer=initialize_worker,
        initargs=(algorithm, keys, object_keys, cert_public_keys, _CERT_KEY_MAP),
    ) as pool:
        return list(pool.map(_sign_safe, tasks, chunksize=chunk_size))


def certificate_public_keys(files, root, points, ca_keys, algorithm, selected):
    """Use the subject CA key for issued CA certificates; map CMS issuer names to publication points."""
    if algorithm == "original-copy":
        return {}
    from asn1crypto import cms, crl, x509
    ca_for_subject = {}
    for path in files:
        if path.suffix.lower() not in (".roa", ".mft", ".asa", ".aspa"):
            continue
        try:
            ci = cms.ContentInfo.load(path.read_bytes())
            certs = ci["content"]["certificates"]
            if certs and len(certs):
                ee = certs[0].chosen
                issuer_dn = ee["tbs_certificate"]["issuer"].dump()
                ca_rel = points[path].relative_to(root).as_posix()
                ca_for_subject[issuer_dn] = ca_rel
        except Exception:
            continue
    for path in files:
        if path.suffix.lower() == ".crl":
            try:
                issuer_dn = crl.CertificateList.load(path.read_bytes())["tbs_cert_list"]["issuer"].dump()
                ca_rel = points[path].relative_to(root).as_posix()
                ca_for_subject[issuer_dn] = ca_rel
            except Exception:
                continue
    result = {}
    for path in selected:
        if path.suffix.lower() != ".cer":
            continue
        try:
            cert = x509.Certificate.load(path.read_bytes())
            subject = cert["tbs_certificate"]["subject"].dump()
            ca_rel = ca_for_subject.get(subject)
            rel = path.relative_to(root).as_posix()
            if algorithm == "ecdsa-p256":
                result[rel] = ca_rel or points[path].relative_to(root).as_posix()
            else:
                result[rel] = ca_keys[ca_rel][0] if ca_rel in ca_keys else load_or_create_key(algorithm, "cert:" + rel)[0]
        except Exception:
            continue
    return result


def certificate_issuer_points(files, root, points, selected):
    """Find publication points whose CA keys belong in certificates in the subset."""
    from asn1crypto import cms, crl, x509
    subjects = set()
    for path in selected:
        if path.suffix.lower() == ".cer":
            try:
                cert = x509.Certificate.load(path.read_bytes())
                subjects.add(cert["tbs_certificate"]["subject"].dump())
            except Exception:
                pass
    needed = set()
    for path in files:
        if path.suffix.lower() not in (".roa", ".mft", ".asa", ".aspa"):
            continue
        try:
            certs = cms.ContentInfo.load(path.read_bytes())["content"]["certificates"]
            if certs and len(certs):
                issuer = certs[0].chosen["tbs_certificate"]["issuer"].dump()
                if issuer in subjects:
                    needed.add(points[path])
        except Exception:
            continue
    for path in files:
        if path.suffix.lower() == ".crl":
            try:
                issuer = crl.CertificateList.load(path.read_bytes())["tbs_cert_list"]["issuer"].dump()
                if issuer in subjects:
                    needed.add(points[path])
            except Exception:
                continue
    return needed


def inventory(root, expected_paths=None):
    files = sorted((p for p in root.rglob("*") if p.is_file() and
                    (expected_paths is None or p.relative_to(root).as_posix() in expected_paths)),
                   key=lambda p: p.relative_to(root).as_posix())
    by_type = Counter()
    total = 0
    sizes = {}
    for p in files:
        n = p.stat().st_size
        total += n
        ext = p.suffix.lower() or "(no extension)"
        by_type[(ext, "count")] += 1
        by_type[(ext, "bytes")] += n
        sizes[p.relative_to(root).as_posix()] = n
    return {"paths": set(sizes), "sizes": sizes, "total_bytes": total, "types": by_type}


def compare(seq_root, par_root, expected_paths):
    a, b = inventory(seq_root, expected_paths), inventory(par_root, expected_paths)
    keys_a, keys_b = a["paths"], b["paths"]
    common = keys_a & keys_b
    extensions = {ext for ext, _ in a["types"]} | {ext for ext, _ in b["types"]}
    paired = {p: b["sizes"][p] - a["sizes"][p] for p in sorted(common)}
    differences = Counter(delta for delta in paired.values() if delta)
    report = {
        "identical_paths": keys_a == keys_b,
        "identical_expected_paths": keys_a == keys_b == expected_paths,
        "missing_paths_sequential": len(expected_paths - keys_a),
        "missing_paths_parallel": len(expected_paths - keys_b),
        "paths_sequential": len(keys_a), "paths_parallel": len(keys_b),
        "total_bytes_sequential": a["total_bytes"], "total_bytes_parallel": b["total_bytes"],
        "identical_total_bytes": a["total_bytes"] == b["total_bytes"],
        "per_type_identical": a["types"] == b["types"],
        "per_object_type": {ext: {"count_sequential": a["types"][(ext, "count")],
                                   "count_parallel": b["types"][(ext, "count")],
                                   "bytes_sequential": a["types"][(ext, "bytes")],
                                   "bytes_parallel": b["types"][(ext, "bytes")]} for ext in sorted(extensions)},
        "paired_objects": len(paired),
        "paired_objects_with_size_differences": sum(delta != 0 for delta in paired.values()),
        "paired_size_delta_sum_bytes": sum(paired.values()),
        "paired_objects_with_size_difference": sum(1 for d in paired.values() if d),
        "size_difference_histogram_bytes_parallel_minus_sequential": dict(sorted(differences.items())),
    }
    total_delta = b["total_bytes"] - a["total_bytes"]
    report["total_delta_parallel_minus_sequential"] = total_delta
    report["size_histogram_sum_bytes"] = sum(delta * count for delta, count in differences.items())
    report["total_delta_explained_by_paired_size_variability"] = (
        keys_a == keys_b and total_delta == report["size_histogram_sum_bytes"]
    )
    report["total_delta_explanation"] = (
        "no total-byte difference" if total_delta == 0 else
        "the paired per-object size histogram exactly accounts for the total difference" if report["total_delta_explained_by_paired_size_variability"] else
        "the per-object size histogram does not fully account for the total difference"
    )
    return report


def verification_counts(results):
    counts = {}
    for item in results:
        kind, passed, checked = item[2], item[3], item[4]
        if checked:
            row = counts.setdefault(kind, {"passes": 0, "checks": 0})
            row["passes"] += passed
            row["checks"] += checked
    return counts


def percentile(values, fraction):
    ordered = sorted(values)
    return ordered[max(0, math.ceil(fraction * len(ordered)) - 1)]


def timing_stats(values):
    return {"iterations": len(values), "median_seconds": statistics.median(values),
            "p95_seconds": percentile(values, .95)}


def benchmark_operations(algorithm, iterations):
    message = b"pq-routing operation benchmark"
    if algorithm == "ecdsa-p256":
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        private = ecdsa_key("bench:ecdsa-p256")
        public = private.public_key()
        def sign(): return private.sign(message, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
        def verify(signature): public.verify(signature, message, ec.ECDSA(hashes.SHA256()))
    else:
        pq_algorithm = ALGORITHMS[algorithm]
        public, secret, _ = load_or_create_key(pq_algorithm, "bench:" + algorithm)
        signer = import_signer(pq_algorithm, secret)
        def sign(): return signer.sign(message)
        def verify(signature):
            if not signer.verify(message, signature, public):
                raise RuntimeError("benchmark signature verification failed")
    timings = {"sign": [], "verify": []}
    for _ in range(iterations):
        start = time.perf_counter()
        signature = sign()
        timings["sign"].append(time.perf_counter() - start)
        start = time.perf_counter()
        verify(signature)
        timings["verify"].append(time.perf_counter() - start)
    return {name: timing_stats(values) for name, values in timings.items()}


def benchmark_metadata():
    python_version = platform.python_version()
    python_lib_version = "unknown"
    liboqs_version = "unknown"
    optimized = "unknown"
    try:
        import oqs
        python_lib_version = getattr(oqs, "__version__", "unknown")
        if python_lib_version == "unknown":
            try:
                from importlib.metadata import version
                python_lib_version = version("liboqs-python")
            except Exception:
                pass
        optimization_indicators = [name for name in dir(oqs)
                                    if "AVX2" in name.upper() or "OPTIM" in name.upper()]
        try:
            lib = load_liboqs()
            fn = lib.OQS_version
            fn.restype = __import__("ctypes").c_char_p
            liboqs_version = fn().decode()
            if optimization_indicators:
                optimized = "unknown (Python wrapper exposes indicators: " + ", ".join(optimization_indicators) + ")"
            elif hasattr(lib, "OQS_CPU_has_extension"):
                optimized = "unknown (CPU feature probe exported, enum value unavailable)"
        except Exception:
            pass
    except Exception:
        pass
    cpu = platform.processor() or os.environ.get("PROCESSOR_IDENTIFIER", "unknown")
    if cpu == "unknown" and Path("/proc/cpuinfo").exists():
        try:
            cpu = next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                       if line.lower().startswith(("model name", "hardware")))
        except (StopIteration, OSError):
            pass
    return {"cpu_model": cpu, "core_count": os.cpu_count(), "python_version": python_version,
            "liboqs_version": liboqs_version, "liboqs_python_version": python_lib_version,
            "liboqs_avx2_or_optimized": optimized}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("resign", "bench-ops"), nargs="?", default="resign")
    parser.add_argument("--input-root", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--output-root", type=Path, default=PIPELINE / "runs")
    parser.add_argument("--algorithm", choices=ALGORITHM_CHOICES, default="mldsa44")
    parser.add_argument("--limit", type=int, default=5000)
    parser.add_argument("--workers", type=int, default=max(2, os.cpu_count() or 2))
    parser.add_argument("--chunk-size", type=int, default=64)
    parser.add_argument("--iterations", type=int, default=1000)
    parser.add_argument("--compare-runs", action="store_true")
    parser.add_argument("--paths-file", type=Path, default=None,
                        help="only process the relative paths listed in this file (keys are still derived from the full input root)")
    args = parser.parse_args()
    if args.chunk_size < 1:
        parser.error("--chunk-size must be positive")
    if args.command == "bench-ops":
        if args.algorithm == "original-copy":
            parser.error("bench-ops requires ecdsa-p256 or a post-quantum algorithm")
        if args.iterations < 1:
            parser.error("--iterations must be positive")
        initialize_worker(args.algorithm, {}, {}, {})
        print(json.dumps({"mode": "single-threaded-operation-benchmark", "algorithm": args.algorithm,
                          "metadata": benchmark_metadata(), "operations": benchmark_operations(args.algorithm, args.iterations)}, indent=2))
        return
    all_files = sorted((p for p in args.input_root.rglob("*") if p.is_file()), key=lambda p: p.relative_to(args.input_root).as_posix())
    files = all_files[:args.limit]
    if args.paths_file is not None:
        wanted = {line.strip() for line in args.paths_file.read_text(encoding="utf-8").splitlines() if line.strip()}
        files = [p for p in all_files if p.relative_to(args.input_root).as_posix() in wanted]
    points = publication_points(args.input_root, all_files)
    ca_dirs = {points[p] for p in files} | certificate_issuer_points(all_files, args.input_root, points, files)
    keys = {}
    object_keys = {}
    generations = {}
    if args.algorithm not in ("original-copy", "ecdsa-p256"):
        pq_algorithm = ALGORITHMS[args.algorithm]
        for ca in sorted(ca_dirs, key=lambda p: p.relative_to(args.input_root).as_posix()):
            ca_rel = ca.relative_to(args.input_root)
            identity = "ca:" + ca_rel.as_posix()
            public, secret, generation = load_or_create_key(pq_algorithm, identity)
            keys[ca_rel.as_posix()] = (public, secret)
            generations[ca_rel.as_posix()] = generation
        for path in files:
            if path.suffix.lower() in (".roa", ".mft", ".asa", ".aspa"):
                rel = path.relative_to(args.input_root).as_posix()
                public, secret, _ = load_or_create_key(pq_algorithm, "ee:" + rel)
                object_keys[rel] = (public, secret)
    else:
        keys = {ca.relative_to(args.input_root).as_posix(): (b"", b"") for ca in ca_dirs}
        object_keys = {p.relative_to(args.input_root).as_posix(): (b"", b"") for p in files
                       if p.suffix.lower() in (".roa", ".mft", ".asa", ".aspa")}
    # Certificate key map from ORIGINAL certs: original SKI -> subject publication point.
    global _CERT_KEY_MAP
    _CERT_KEY_MAP = build_cert_key_map(all_files, args.input_root, points)
    needed_pp = set()
    for path in files:
        if path.suffix.lower() == ".cer":
            data = path.read_bytes()
            for kid in (cert_original_ski(data), cert_original_aki(data)):
                if kid is not None and kid in _CERT_KEY_MAP:
                    needed_pp.add(_CERT_KEY_MAP[kid])
    needed_pp.update("ta:" + p.relative_to(args.input_root).parts[0] for p in files)
    if args.algorithm not in ("original-copy", "ecdsa-p256"):
        for identity in sorted(needed_pp - set(keys)):
            public, secret, generation = load_or_create_key(pq_algorithm, identity if identity.startswith("ta:") else "ca:" + identity)
            keys[identity] = (public, secret)
            generations[identity] = generation
    elif args.algorithm == "ecdsa-p256":
        for identity in needed_pp:
            keys.setdefault(identity, (b"", b""))
    cert_public_keys = certificate_public_keys(all_files, args.input_root, points, keys, args.algorithm, files)
    if args.algorithm == "ecdsa-p256":
        identities = {"ca:" + identity for identity in keys}
        identities.update("ee:" + identity for identity in object_keys)
        identities.update(("ca:" + value) if value else ("cert:" + identity)
                          for identity, value in cert_public_keys.items())
        for identity in identities:
            ecdsa_key(identity)
    if args.compare_runs:
        seq_dir, par_dir = args.output_root / args.algorithm / "sequential", args.output_root / args.algorithm / "parallel"
        start = time.perf_counter()
        seq_results = run_tree(files, args.input_root, seq_dir, args.algorithm, 1, args.chunk_size, points, keys, object_keys, cert_public_keys)
        seq_seconds = time.perf_counter() - start
        start = time.perf_counter()
        par_results = run_tree(files, args.input_root, par_dir, args.algorithm, args.workers, args.chunk_size, points, keys, object_keys, cert_public_keys)
        par_seconds = time.perf_counter() - start
        report = compare(seq_dir, par_dir, {p.relative_to(args.input_root).as_posix() for p in files})
        subset_paths = [p.relative_to(args.input_root).as_posix() for p in files]
        subset_bytes = ("\n".join(subset_paths) + "\n").encode()
        (args.output_root / args.algorithm / "subset-paths.txt").write_bytes(subset_bytes)
        report.update({"algorithm": args.algorithm, "workers_sequential": 1,
                       "workers_parallel": args.workers, "fixed_subset_files": len(files),
                       "chunk_size": args.chunk_size, "wall_clock_seconds_sequential": seq_seconds,
                       "wall_clock_seconds_parallel": par_seconds,
                       "speedup_sequential_over_parallel": seq_seconds / par_seconds if par_seconds else None,
                       "subset_paths_sha256": hashlib.sha256(subset_bytes).hexdigest(),
                       "key_generation_modes": dict(Counter(generations.values()))})
        report["verify_pass_count_sequential"] = sum(item[3] for item in seq_results if len(item) > 3)
        report["verify_pass_count_parallel"] = sum(item[3] for item in par_results if len(item) > 3)
        report["verify_check_count_sequential"] = sum(item[4] for item in seq_results if len(item) > 4)
        report["verify_check_count_parallel"] = sum(item[4] for item in par_results if len(item) > 4)
        report["verify_by_object_type_sequential"] = verification_counts(seq_results)
        report["verify_by_object_type_parallel"] = verification_counts(par_results)
        report["identical_verify_pass_counts"] = report["verify_pass_count_sequential"] == report["verify_pass_count_parallel"]
        report["failed_objects_sequential"] = [item[0] + ": " + item[5] for item in seq_results if item[5]]
        report["failed_objects_parallel"] = [item[0] + ": " + item[5] for item in par_results if item[5]]
        import stripped_compare
        report["stripped_comparison"] = stripped_compare.compare_stripped(seq_dir, par_dir, set(subset_paths))
        sc = report["stripped_comparison"]
        report["comparison_passed"] = all((report["identical_expected_paths"],
                                            sc["non_signature_fields_identical"],
                                            sc["total_byte_difference_explained_by_signature_lengths"],
                                            report["identical_verify_pass_counts"],
                                            report["verify_by_object_type_sequential"] == report["verify_by_object_type_parallel"],
                                            report["verify_check_count_sequential"] == report["verify_check_count_parallel"],
                                            not report["failed_objects_sequential"], not report["failed_objects_parallel"]))
        path = args.output_root / args.algorithm / "compare-runs.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(json.dumps(report, indent=2))
    else:
        out = args.output_root / args.algorithm
        results = run_tree(files, args.input_root, out, args.algorithm, args.workers, args.chunk_size, points, keys, object_keys, cert_public_keys)
        report = {"files": len(files), "output": str(out), "algorithm": args.algorithm,
                  "failed_objects": [item[0] + ": " + item[5] for item in results if item[5]]}
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
