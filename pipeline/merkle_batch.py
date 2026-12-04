#!/usr/bin/env python3
"""Model RPKI repo size under Merkle batching; this does not emit RPKI objects."""
import argparse
import hashlib
import json
import math
from collections import Counter, defaultdict
from pathlib import Path

ALGORITHMS = {
    "ML-DSA-44": {"signature": 2420, "public_key": 1312},
    "ML-DSA-65": {"signature": 3309, "public_key": 1952},
    # Falcon signatures are variable length; use the documented maximum as estimate.
    "Falcon-512": {"signature": 752, "public_key": 897},
}
BATCH_EXTS = {".roa", ".mft", ".asa", ".aspa"}
OBJECT_TYPES = {".cer": "certificates", ".roa": "ROAs", ".mft": "manifests",
                ".crl": "CRLs", ".asa": "ASPAs", ".aspa": "ASPAs"}
OBJECT_CATEGORIES = ("certificates", "ROAs", "manifests", "CRLs", "ASPAs")


def files_below(root):
    return sorted((p for p in root.rglob("*") if p.is_file()), key=lambda p: p.relative_to(root).as_posix())


def ca_groups(root, files):
    points = {p.parent for p in files if p.suffix.lower() in (".mft", ".crl")}
    groups = defaultdict(list)
    for path in files:
        ca = path.parent
        while ca not in points and ca != root and ca.parent != ca:
            ca = ca.parent
        if ca not in points:
            ca = path.parent
        groups[ca].append(path)
    return groups


def merkle_root_and_proof_depth(objects):
    """Hash object bytes into a SHA-256 Merkle tree and return its root/depth."""
    leaves = [hashlib.sha256(b"\x00" + data).digest() for _, data in objects]
    if not leaves:
        return None, 0
    depth = 0
    level = leaves
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hashlib.sha256(b"\x01" + level[i] + level[i + 1]).digest() for i in range(0, len(level), 2)]
        depth += 1
    return level[0].hex(), depth


def measured_components(path):
    """Return CMS signature bytes, EE-certificate signature bytes, EE public-key bytes."""
    try:
        from asn1crypto import cms
        ci = cms.ContentInfo.load(path.read_bytes())
        sd = ci["content"]
        cms_sig = sum(len(si["signature"].native or b"") for si in sd["signer_infos"])
        ee_sig = 0
        ee_pk = 0
        certs = sd["certificates"]
        if certs and len(certs):
            cert = certs[0].chosen
            ee_sig = len(cert["signature_value"].native or b"")
            ee_pk = len(cert["tbs_certificate"]["subject_public_key_info"]["public_key"].contents or b"")
        return cms_sig, ee_sig, ee_pk
    except Exception:
        return None


def measured_certificate_components(path):
    try:
        from asn1crypto import x509
        cert = x509.Certificate.load(path.read_bytes())
        sig = len(cert["signature_value"].native or b"")
        public_key = len(cert["tbs_certificate"]["subject_public_key_info"]["public_key"].contents or b"")
        return sig, public_key
    except Exception:
        return None


def measured_crl_signature(path):
    try:
        from asn1crypto import crl
        obj = crl.CertificateList.load(path.read_bytes())
        return len(obj["signature"].contents or b"")
    except Exception:
        return None


def estimated_components(algorithm):
    c = ALGORITHMS[algorithm]
    # Current signer replaces CMS signature and EE certificate signature, and
    # uses one public key in the embedded EE certificate.
    return c["signature"], c["signature"], c["public_key"]


def load_signed_sizes(specs):
    output = {}
    for spec in specs:
        algorithm, sep, folder = spec.partition("=")
        if not sep or algorithm not in ALGORITHMS:
            raise ValueError("--signed-root must be ALGORITHM=PATH")
        root = Path(folder)
        if not root.is_dir():
            raise ValueError("signed root does not exist: " + str(root))
        output[algorithm] = {"root": root, "sizes": {p.relative_to(root).as_posix(): p.stat().st_size for p in files_below(root)}}
    return output


def analyse(root, batch_mode, batch_size, signature_storage, signature_record_overhead, signed_sizes, force_estimated=False):
    files = files_below(root)
    original_total = sum(p.stat().st_size for p in files)
    groups = ca_groups(root, files)
    batched = [p for p in files if p.suffix.lower() in BATCH_EXTS]
    result = {}
    for algorithm, constants in ALGORITHMS.items():
        measured_record = signed_sizes.get(algorithm)
        measured = measured_record["sizes"] if measured_record else None
        estimated = force_estimated or measured is None
        if measured is None:
            signed_total = original_total
            for path in batched:
                original = measured_components(path) or (256, 256, 271)
                replacement = estimated_components(algorithm)
                signed_total += sum(replacement) - sum(original)
            for path in files:
                if path.suffix.lower() == ".cer":
                    original = measured_certificate_components(path) or (256, 271)
                    signed_total += constants["signature"] + constants["public_key"] - sum(original)
                elif path.suffix.lower() == ".crl":
                    original = measured_crl_signature(path)
                    signed_total += constants["signature"] - (original if original is not None else 256)
        else:
            signed_total = sum(measured.values())

        unbatched_total = signed_total
        batched_total = signed_total
        removed = proof_bytes = root_signature_bytes = root_records = 0
        removed_signature_bytes = removed_public_key_bytes = 0
        type_baseline = Counter()
        type_unbatched = Counter()
        type_deltas = Counter()
        for path in files:
            category = OBJECT_TYPES.get(path.suffix.lower())
            if not category:
                continue
            rel = path.relative_to(root).as_posix()
            original_size = path.stat().st_size
            type_baseline[category] += original_size
            if measured is not None and rel in measured:
                type_unbatched[category] += measured[rel]
            else:
                type_unbatched[category] += original_size
                if path.suffix.lower() == ".cer":
                    type_unbatched[category] += constants["signature"] + constants["public_key"] - sum(measured_certificate_components(path) or (256, 271))
                elif path.suffix.lower() == ".crl":
                    original_sig = measured_crl_signature(path)
                    type_unbatched[category] += constants["signature"] - (original_sig if original_sig is not None else 256)
                elif path.suffix.lower() in BATCH_EXTS:
                    cms_sig, ee_sig, ee_pk = measured_components(path) or (256, 256, 271)
                    type_unbatched[category] += 2 * constants["signature"] + constants["public_key"] - cms_sig - ee_sig - ee_pk
        roots = []
        root_signature_estimates = []
        for ca, members in groups.items():
            objects = sorted((p for p in members if p.suffix.lower() in BATCH_EXTS), key=lambda p: p.relative_to(root).as_posix())
            if not objects:
                continue
            root_signature_size = constants["signature"]
            root_signature_basis = "algorithm constant (Falcon uses maximum length)"
            if measured_record and not estimated:
                measured_ca_signatures = []
                for path in objects:
                    components = measured_components(measured_record["root"] / path.relative_to(root))
                    if components is not None:
                        measured_ca_signatures.append(components[1])
                if measured_ca_signatures:
                    root_signature_size = round(sum(measured_ca_signatures) / len(measured_ca_signatures))
                    root_signature_basis = "mean measured EE certificate CA-signature length"
            root_signature_estimates.append({"ca": ca.relative_to(root).as_posix(),
                                             "signature_bytes": root_signature_size,
                                             "basis": root_signature_basis})
            size = len(objects) if batch_mode == "whole-ca" else batch_size
            for start in range(0, len(objects), size):
                batch = objects[start:start + size]
                leaf_data = []
                for p in batch:
                    rel_path = p.relative_to(root)
                    signed_path = measured_record["root"] / rel_path if measured_record else p
                    leaf_data.append((rel_path.as_posix(), (signed_path if signed_path.exists() else p).read_bytes()))
                merkle, _ = merkle_root_and_proof_depth(leaf_data)
                depth = math.ceil(math.log2(len(batch))) if len(batch) > 1 else 0
                roots.append({"ca": ca.relative_to(root).as_posix(), "objects": len(batch), "root": merkle})
                root_records += 1
                root_signature_bytes += root_signature_size
                for path in batch:
                    components = None if estimated else measured_components(measured_record["root"] / path.relative_to(root))
                    if components is None:
                        components = estimated_components(algorithm)
                        estimated = True
                    cms_sig, ee_sig, ee_pk = components
                    # The CMS signature, embedded EE certificate signature, and
                    # embedded EE public key are replaced by proof + one root signature.
                    removed += cms_sig + ee_sig + ee_pk
                    removed_signature_bytes += cms_sig + ee_sig
                    removed_public_key_bytes += ee_pk
                    proof_for_object = depth * 32
                    proof_bytes += proof_for_object
                    category = OBJECT_TYPES.get(path.suffix.lower(), "other")
                    type_deltas[category] -= cms_sig + ee_sig + ee_pk
                    type_deltas[category] += proof_for_object
                metadata_category = "manifests" if signature_storage == "manifest" else "sidecar"
                type_deltas[metadata_category] += 32 + root_signature_size + signature_record_overhead
        root_hash_bytes = root_records * 32
        batched_total = signed_total + proof_bytes + root_hash_bytes + root_signature_bytes + root_records * signature_record_overhead - removed
        type_rows = {}
        for category in sorted(set(OBJECT_CATEGORIES) | set(type_baseline) | set(type_unbatched) | set(type_deltas)):
            baseline = type_baseline[category]
            before = type_unbatched[category]
            after = before + type_deltas[category]
            type_rows[category] = {
                "rsa_2048_original_baseline_bytes": baseline,
                "signed_without_batching_bytes": before,
                "signed_without_batching_ratio_vs_rsa_2048": round(before / baseline, 6) if baseline else None,
                "signed_with_batching_bytes": after,
                "signed_with_batching_ratio_vs_rsa_2048": round(after / baseline, 6) if baseline else None,
            }
        result[algorithm] = {
            "status": "estimated" if estimated else "measured",
            "original_rsa_2048_baseline_bytes": original_total,
            "signed_without_batching_bytes": unbatched_total,
            "signed_without_batching_multiplier_vs_original": round(unbatched_total / original_total, 6) if original_total else None,
            "signed_with_batching_bytes": batched_total,
            "signed_with_batching_multiplier_vs_original": round(batched_total / original_total, 6) if original_total else None,
            "per_object_pq_components_removed_bytes": removed,
            "removed_pq_signature_bytes": removed_signature_bytes,
            "removed_embedded_public_key_bytes": removed_public_key_bytes,
            "inclusion_proof_bytes": proof_bytes,
            "batch_root_signatures": root_records,
            "batch_root_hash_bytes": root_hash_bytes,
            "batch_root_signature_bytes": root_signature_bytes,
            "root_record_overhead_bytes": root_records * signature_record_overhead,
            "root_storage": signature_storage,
            "root_signature_size_estimates": root_signature_estimates[:10],
            "batched_component_policy": "remove each CMS signature, embedded EE certificate signature, and embedded EE public key; retain all other encoded object bytes in this size model",
            "batches": len(roots), "roots_sample": roots[:10],
            "per_object_type_ratios": type_rows,
        }
    return {"model": True, "input_root": str(root), "size_source": "reported per algorithm as measured or estimated",
            "batch_mode": batch_mode, "batch_size": batch_size if batch_mode == "fixed" else "whole CA",
            "batched_extensions": sorted(BATCH_EXTS), "ca_publication_points": len(groups),
            "batched_object_count": len(batched), "root_signature_storage": signature_storage,
            "note": "Each batch adds a 32-byte root and one PQ signature; proof hashes are counted at 32 bytes each. Record framing defaults to zero. Root placement is an accounting choice; the analysis does not serialize certificates, CMS objects, proofs, or manifest entries.",
            "algorithms": result}


def markdown_report(reports):
    rows = ["| Status | Batch | Algorithm | Object type | RSA-2048 bytes | Without batching | Ratio | With batching | Ratio |",
            "|---|---:|---|---|---:|---:|---:|---:|---:|"]
    for report in reports:
        batch = "whole CA" if report["batch_mode"] == "whole-ca" else str(report["batch_size"])
        for algorithm, result in report["algorithms"].items():
            for kind, values in result["per_object_type_ratios"].items():
                rows.append("| {status} | {batch} | {algorithm} | {kind} | {base} | {before} | {ratio_before} | {after} | {ratio_after} |".format(
                    status=result["status"], batch=batch, algorithm=algorithm, kind=kind,
                    base=values["rsa_2048_original_baseline_bytes"], before=values["signed_without_batching_bytes"],
                    ratio_before=values["signed_without_batching_ratio_vs_rsa_2048"],
                    after=values["signed_with_batching_bytes"], ratio_after=values["signed_with_batching_ratio_vs_rsa_2048"]))
    rows.extend(["", "Accounting includes removed per-object PQ CMS and EE-certificate signature bytes, separately reported removed EE public-key bytes, SHA-256 inclusion proof bytes, one 32-byte root, and one root signature per batch. These are size-model results; statuses say whether input components came from measured re-signed trees or algorithm constants."])
    return "\n".join(rows) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-root", type=Path, default=Path("/data/original"))
    parser.add_argument("--mode", choices=("fixed", "whole-ca"), default="fixed")
    parser.add_argument("--batch-size", type=int, default=64)
    parser.add_argument("--root-storage", choices=("manifest", "sidecar"), default="manifest")
    parser.add_argument("--root-record-overhead", type=int, default=0, help="extra framing bytes per root signature record")
    parser.add_argument("--signed-root", action="append", default=[], metavar="ALGORITHM=PATH")
    parser.add_argument("--estimated", action="store_true", help="ignore signed trees and use algorithm size constants")
    parser.add_argument("--sweep", nargs="*", metavar="BATCH_SIZE", help="run fixed batch sizes (default list: 8,16,32,64,128) plus whole CA; accepts comma-separated sizes")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.batch_size < 1:
        parser.error("--batch-size must be positive")
    signed = {} if args.estimated else load_signed_sizes(args.signed_root)
    if args.sweep is not None:
        values = args.sweep or ["8", "16", "32", "64", "128"]
        sizes = []
        for value in values:
            sizes.extend(int(part) for part in value.split(",") if part)
        if any(size < 1 for size in sizes):
            parser.error("--sweep batch sizes must be positive")
        reports = [analyse(args.input_root, "fixed", size, args.root_storage,
                           args.root_record_overhead, signed, args.estimated) for size in sizes]
        reports.append(analyse(args.input_root, "whole-ca", args.batch_size, args.root_storage,
                               args.root_record_overhead, signed, args.estimated))
        report = {"mode": "sweep", "measurement_label": "measured where signed tree data and components are available; estimated otherwise",
                  "reports": reports, "markdown_table": markdown_report(reports)}
        if args.output is None:
            args.output = Path(__file__).resolve().parent / "merkle-sweep.json"
    else:
        report = analyse(args.input_root, args.mode, args.batch_size, args.root_storage,
                         args.root_record_overhead, signed, args.estimated)
        report["measurement_label"] = "measured where signed tree data and components are available; estimated otherwise"
    encoded = json.dumps(report, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded, encoding="utf-8")
        if args.sweep is not None:
            args.output.with_suffix(".md").write_text(report["markdown_table"], encoding="utf-8")
    print(encoded)


if __name__ == "__main__":
    main()
