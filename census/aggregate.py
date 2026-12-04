#!/usr/bin/env python3
"""Aggregate the read-only RPKI census JSONL into JSON and Markdown."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path


BASELINE_SIG_OID = "1.2.840.113549.1.1.11"
RSA_KEY_OID = "1.2.840.113549.1.1.1"
ECDSA_SHA256_OID = "1.2.840.10045.4.3.2"
CMS_EXTENSIONS = {".roa", ".mft", ".gbr", ".asa", ".tak"}


def histogram(rows, fields):
    counts = Counter()
    examples = {}
    for row in rows:
        key = tuple(row.get(field) for field in fields)
        counts[key] += 1
        examples[key] = {field: row.get(field) for field in fields}
    return [dict(examples[key], count=count) for key, count in sorted(counts.items(), key=lambda item: tuple("" if v is None else str(v) for v in item[0]))]


def aggregate(raw_path, walk_path, snapshot):
    totals = {"count": 0, "total_bytes": 0}
    by_extension = defaultdict(lambda: {"count": 0, "total_bytes": 0})
    by_source = defaultdict(lambda: {"count": 0, "total_bytes": 0})
    by_extension_source = defaultdict(lambda: defaultdict(lambda: {"count": 0, "total_bytes": 0}))
    certs, crls, cms_signers, embedded_certs, econtent_kinds = [], [], [], [], []
    signature_oids = []
    parse_errors = []

    with raw_path.open(encoding="utf-8") as raw:
        for line in raw:
            if not line.strip():
                continue
            record = json.loads(line)
            ext = record.get("ext", "(unknown)")
            source = record.get("source", "(unknown)")
            size = record.get("size", 0)
            totals["count"] += 1
            totals["total_bytes"] += size
            for bucket in (by_extension[ext], by_source[source], by_extension_source[ext][source]):
                bucket["count"] += 1
                bucket["total_bytes"] += size

            if record.get("kind") == "parse-error" or record.get("error"):
                parse_errors.append({"path": record.get("path"), "error": record.get("error", "parse error")})

            cert = record.get("certificate", {})
            if ext == ".cer" and cert:
                certs.append({
                    "path": record.get("path"),
                    "sig_alg_oid": cert.get("sig_alg_oid"),
                    "sig_alg": cert.get("sig_alg", cert.get("sig_alg_oid")),
                    "spki_alg_oid": cert.get("spki_alg_oid"),
                    "spki_alg": cert.get("spki_alg", cert.get("spki_alg_oid")),
                    "key_bits": cert.get("key_bits"),
                    "curve": cert.get("curve"),
                })
                signature_oids.append(cert.get("sig_alg_oid"))

            crl = record.get("crl", {})
            if ext == ".crl" and crl:
                crls.append({"sig_alg_oid": crl.get("sig_alg_oid"), "sig_alg": crl.get("sig_alg", crl.get("sig_alg_oid"))})
                signature_oids.append(crl.get("sig_alg_oid"))

            cms_info = record.get("cms", {}) if ext in CMS_EXTENSIONS else {}
            if cms_info:
                econtent_kinds.append({"econtent_kind": cms_info.get("econtent_kind")})
                for signer in cms_info.get("signers", []):
                    cms_signers.append({
                        "sig_alg_oid": signer.get("sig_alg_oid"),
                        "sig_alg": signer.get("sig_alg", signer.get("sig_alg_oid")),
                        "digest_alg_oid": signer.get("digest_alg_oid"),
                    })
                    signature_oids.append(signer.get("sig_alg_oid"))
                for embedded in cms_info.get("embedded_certs", []):
                    if embedded.get("sig_alg_oid") or embedded.get("spki_alg_oid"):
                        embedded_certs.append({
                            "sig_alg_oid": embedded.get("sig_alg_oid"),
                            "sig_alg": embedded.get("sig_alg", embedded.get("sig_alg_oid")),
                            "spki_alg_oid": embedded.get("spki_alg_oid"),
                            "spki_alg": embedded.get("spki_alg", embedded.get("spki_alg_oid")),
                            "key_bits": embedded.get("key_bits"),
                            "curve": embedded.get("curve"),
                        })

    walk = json.loads(walk_path.read_text(encoding="utf-8"))
    baseline_count = sum(
        1 for cert in certs
        if cert["sig_alg_oid"] == BASELINE_SIG_OID
        and cert["spki_alg_oid"] == RSA_KEY_OID
        and cert["key_bits"] == 2048
    )
    cer_count = by_extension[".cer"]["count"]
    # Exceptions: certificates signed with sha256WithRSAEncryption whose SPKI is an ECDSA P-256 key.
    # In this snapshot these are the BGPsec router certificates (RFC 8209), not RPKI CA/EE certificates.
    exceptions = [
        {"path": cert.get("path"), "sig_alg": cert["sig_alg"], "spki_alg": cert["spki_alg"],
         "curve": cert.get("curve"),
         "bgpsec_router_certificate": "bgpsec" in (cert.get("path") or "").lower()}
        for cert in certs
        if not (cert["sig_alg_oid"] == BASELINE_SIG_OID and cert["spki_alg_oid"] == RSA_KEY_OID
                and cert["key_bits"] == 2048)
    ]
    exceptions_all_bgpsec = bool(exceptions) and all(e["bgpsec_router_certificate"] for e in exceptions)
    baseline_ok = bool(cer_count and (baseline_count == cer_count
                                      or (baseline_count + len(exceptions) == cer_count and exceptions_all_bgpsec)))
    result = {
        "snapshot_time": snapshot,
        "newest_file_mtime_utc": walk.get("newest_file_mtime_utc"),
        "objects": totals,
        "by_extension": dict(by_extension),
        "by_source": dict(by_source),
        "by_extension_source": {ext: dict(sources) for ext, sources in by_extension_source.items()},
        "certificates": {"signature_spki_key_histogram": histogram(certs, ("sig_alg_oid", "sig_alg", "spki_alg_oid", "spki_alg", "key_bits", "curve"))},
        "crls": {"signature_algorithm_histogram": histogram(crls, ("sig_alg_oid", "sig_alg"))},
        "cms": {
            "signer_signature_algorithm_histogram": histogram(cms_signers, ("sig_alg_oid", "sig_alg")),
            "signer_digest_algorithm_histogram": histogram(cms_signers, ("digest_alg_oid",)),
            "econtent_kind_histogram": histogram(econtent_kinds, ("econtent_kind",)),
            "embedded_ee_certificate_histogram": histogram(embedded_certs, ("sig_alg_oid", "sig_alg", "spki_alg_oid", "spki_alg", "key_bits", "curve")),
        },
        "parse_errors": {"count": len(parse_errors), "examples": parse_errors[:5]},
        "verdict": {
            "baseline_algorithm": {
                "signature_algorithm_oid": BASELINE_SIG_OID,
                "public_key_algorithm_oid": RSA_KEY_OID,
                "key_bits": 2048,
                "count": baseline_count,
                "certificate_count": cer_count,
                "share": baseline_count / cer_count if cer_count else None,
                "rsa_2048_confirmed_as_deployed_baseline": baseline_ok,
                "non_rsa_spki_exceptions": exceptions,
                "exceptions_all_bgpsec_router_certificates": exceptions_all_bgpsec,
            },
            "ecdsa_with_sha256": {"oid": ECDSA_SHA256_OID, "count": sum(oid == ECDSA_SHA256_OID for oid in signature_oids), "exists": ECDSA_SHA256_OID in signature_oids},
        },
    }
    return result


def markdown_table(headers, rows):
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    lines.extend("| " + " | ".join(str(value) for value in row) + " |" for row in rows)
    return "\n".join(lines)


def report(data):
    lines = [
        "# RPKI Census Report", "",
        f"Snapshot time: {data['snapshot_time']}",
        f"Newest file mtime (from census-walk.json): {data['newest_file_mtime_utc']}", "",
        "## Objects", "",
        markdown_table(["Scope", "Name", "Objects", "Bytes"], [["All", "", data["objects"]["count"], data["objects"]["total_bytes"]]] + [
            ["Extension", name, value["count"], value["total_bytes"]] for name, value in sorted(data["by_extension"].items())
        ] + [["Source", name, value["count"], value["total_bytes"]] for name, value in sorted(data["by_source"].items())]), "",
        "## Extension by source", "",
        markdown_table(["Extension", "Source", "Objects", "Bytes"], [
            [ext, source, value["count"], value["total_bytes"]]
            for ext, sources in sorted(data["by_extension_source"].items())
            for source, value in sorted(sources.items())
        ]), "",
        "## Algorithm histograms", "",
    ]
    sections = (
        ("Certificate signature and SPKI key", data["certificates"]["signature_spki_key_histogram"], ("sig_alg_oid", "sig_alg", "spki_alg_oid", "spki_alg", "key_bits", "curve")),
        ("CRL signature algorithm", data["crls"]["signature_algorithm_histogram"], ("sig_alg_oid", "sig_alg")),
        ("CMS signer signature algorithm", data["cms"]["signer_signature_algorithm_histogram"], ("sig_alg_oid", "sig_alg")),
        ("CMS signer digest algorithm", data["cms"]["signer_digest_algorithm_histogram"], ("digest_alg_oid",)),
        ("CMS eContent kind", data["cms"]["econtent_kind_histogram"], ("econtent_kind",)),
        ("Embedded EE certificate signature and SPKI key", data["cms"]["embedded_ee_certificate_histogram"], ("sig_alg_oid", "sig_alg", "spki_alg_oid", "spki_alg", "key_bits", "curve")),
    )
    for title, entries, fields in sections:
        lines += [f"### {title}", "", markdown_table(list(fields) + ["count"], [[entry.get(field) for field in fields] + [entry["count"]] for entry in entries]), ""]
    verdict = data["verdict"]
    baseline = verdict["baseline_algorithm"]
    share = "n/a" if baseline["share"] is None else f"{baseline['share']:.1%}"
    confirmed = "confirmed" if baseline["rsa_2048_confirmed_as_deployed_baseline"] else "not confirmed"
    lines += [
        "## Errors and verdict", "",
        f"Parse errors: {data['parse_errors']['count']} (up to five examples are listed in census.json).", "",
        f"Baseline signature/key count: {baseline['count']} of {baseline['certificate_count']} .cer objects ({share}). ECDSA-with-SHA256 objects: {verdict['ecdsa_with_sha256']['count']}.",
        f"ECDSA-with-SHA256 present: {'yes' if verdict['ecdsa_with_sha256']['exists'] else 'no'}.",
        f"RSA-2048 is {confirmed} as the deployed baseline.",
    ]
    exc = baseline.get("non_rsa_spki_exceptions", [])
    if exc:
        kinds = "all BGPsec router certificates" if baseline.get("exceptions_all_bgpsec_router_certificates") else "not all identified as BGPsec router certificates"
        lines.append(f"Exceptions: {len(exc)} .cer object(s) carry an ECDSA P-256 subject public key but are signed with sha256WithRSAEncryption ({kinds}).")
    lines.append("")
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    here = Path(__file__).resolve().parent
    parser.add_argument("--raw", type=Path, default=here / "census-raw.jsonl")
    parser.add_argument("--walk", type=Path, default=here / "census-walk.json")
    parser.add_argument("--output-dir", type=Path, default=here)
    parser.add_argument("--snapshot", required=True, help="Snapshot time to include in the report")
    args = parser.parse_args()
    data = aggregate(args.raw, args.walk, args.snapshot)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "census.json").write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (args.output_dir / "census-report.md").write_text(report(data), encoding="utf-8")


if __name__ == "__main__":
    main()
