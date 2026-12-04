#!/usr/bin/env python3
"""Signature-stripped DER comparison and signature-length statistics for sequential/parallel runs."""
import statistics
from collections import defaultdict
from pathlib import Path

from asn1crypto import cms, crl as crl_mod, x509


def _strip_cert(cert) -> list:
    sig = cert["signature_value"].native
    cert["signature_value"] = b""
    return [len(sig)]


def strip_signatures(data: bytes, ext: str):
    """Return (DER with every signature value emptied, list of signature byte lengths)."""
    if ext == ".cer":
        cert = x509.Certificate.load(data)
        lens = _strip_cert(cert)
        return cert.dump(force=True), lens
    if ext == ".crl":
        obj = crl_mod.CertificateList.load(data)
        sig = obj["signature"].native
        obj["signature"] = b""
        return obj.dump(force=True), [len(sig)]
    if ext in (".roa", ".mft", ".asa", ".aspa", ".gbr"):
        ci = cms.ContentInfo.load(data)
        sd = ci["content"]
        lens = []
        for signer in sd["signer_infos"]:
            lens.append(len(signer["signature"].native))
            signer["signature"] = b""
        if sd["certificates"] is not None:
            for choice in sd["certificates"]:
                if choice.name == "certificate":
                    lens += _strip_cert(choice.chosen)
        return ci.dump(force=True), lens
    return data, []


def compare_stripped(seq_root: Path, par_root: Path, expected_paths):
    identical, differing = 0, []
    sig_lengths = defaultdict(list)
    total_seq = total_par = 0
    sig_seq = sig_par = 0
    for rel in sorted(expected_paths):
        a_path, b_path = seq_root / rel, par_root / rel
        if not a_path.is_file() or not b_path.is_file():
            differing.append(rel + " (missing)")
            continue
        ext = Path(rel).suffix.lower()
        a, b = a_path.read_bytes(), b_path.read_bytes()
        sa, la = strip_signatures(a, ext)
        sb, lb = strip_signatures(b, ext)
        if sa == sb:
            identical += 1
        else:
            differing.append(rel)
        total_seq += len(a); total_par += len(b)
        sig_seq += sum(la); sig_par += sum(lb)
        sig_lengths[("sequential", ext)].extend(la)
        sig_lengths[("parallel", ext)].extend(lb)
    total_delta = total_par - total_seq
    sig_delta = sig_par - sig_seq
    dist = {}
    for (run, ext), vals in sorted(sig_lengths.items()):
        if vals:
            dist[f"{run}:{ext}"] = {"n": len(vals), "min": min(vals), "median": statistics.median(vals),
                                    "mean": round(statistics.mean(vals), 2), "max": max(vals)}
    return {
        "stripped_identical_objects": identical,
        "stripped_differing_objects": len(differing),
        "stripped_differing_examples": differing[:10],
        "non_signature_fields_identical": not differing and identical == len(expected_paths),
        "total_bytes_sequential": total_seq,
        "total_bytes_parallel": total_par,
        "total_byte_difference_parallel_minus_sequential": total_delta,
        "signature_bytes_sequential": sig_seq,
        "signature_bytes_parallel": sig_par,
        "signature_byte_difference_parallel_minus_sequential": sig_delta,
        "total_byte_difference_explained_by_signature_lengths": total_delta == sig_delta and not differing,
        "signature_length_distribution": dist,
    }