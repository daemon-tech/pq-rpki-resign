#!/usr/bin/env python3
"""Regenerate RPKI manifests (RFC 9286) for a re-signed tree.

For every manifest in the re-signed tree, rebuild its eContent fileList so each entry's hash is
SHA-256 of the corresponding RE-SIGNED file in the same directory. The manifest CMS is then re-signed
in the correct order (new signedAttrs -> sign -> insert) by tbs_order.resign_cms(new_econtent=...).
"""
import hashlib
from pathlib import Path

from asn1crypto import cms, core


class FileAndHash(core.Sequence):
    _fields = [("file", core.IA5String), ("hash", core.BitString)]


class FileList(core.SequenceOf):
    _child_spec = FileAndHash


class Manifest(core.Sequence):
    _fields = [
        ("version", core.Integer, {"implicit": 0, "optional": True}),
        ("manifest_number", core.Integer),
        ("this_update", core.GeneralizedTime),
        ("next_update", core.GeneralizedTime),
        ("file_hash_alg", core.ObjectIdentifier),
        ("file_list", FileList),
    ]


def manifest_econtent(cms_der: bytes) -> bytes:
    sd = cms.ContentInfo.load(cms_der)["content"]
    return sd["encap_content_info"]["content"].contents


def rebuild_manifest_econtent(mft_der: bytes, directory: Path):
    """Return (new eContent bytes, stats dict). Hashes are recomputed from files in `directory`."""
    manifest = Manifest.load(manifest_econtent(mft_der))
    stats = {"entries": 0, "updated": 0, "unchanged": 0, "missing": []}
    new_list = []
    for entry in manifest["file_list"]:
        name = entry["file"].native
        stats["entries"] += 1
        target = directory / name
        old_hash = entry["hash"].contents[1:]  # skip unused-bits octet
        if target.is_file():
            new_hash = hashlib.sha256(target.read_bytes()).digest()
            stats["updated" if new_hash != old_hash else "unchanged"] += 1
            e = FileAndHash({"file": name})
            h = core.BitString()
            h.contents = b"\x00" + new_hash  # unused-bits octet + hash
            h._unused_bits = 0
            e["hash"] = h
            new_list.append(e)
        else:
            stats["missing"].append(name)
            new_list.append(entry)
    manifest["file_list"] = new_list
    return manifest.dump(force=True), stats


def manifest_hashes_match(mft_der: bytes, directory: Path):
    """Check every manifest entry hash against the file in `directory`. Returns (ok, bad, missing)."""
    manifest = Manifest.load(manifest_econtent(mft_der))
    bad, missing, ok = [], [], 0
    for entry in manifest["file_list"]:
        name = entry["file"].native
        target = directory / name
        if not target.is_file():
            missing.append(name)
        elif hashlib.sha256(target.read_bytes()).digest() == entry["hash"].contents[1:]:
            ok += 1
        else:
            bad.append(name)
    return ok, bad, missing