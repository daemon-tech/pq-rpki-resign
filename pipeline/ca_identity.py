#!/usr/bin/env python3
"""Original CA key (SKI) -> experimental CA key identity, shared by multica_fix.py and regen_manifests.py.

resign_pipeline.py keys CAs by publication-point directory ("ca:<dir>"). That is one key per CA only when a
directory hosts exactly one CA key. Two cases break it in the 2026 snapshot:
  * shared directories: one APNIC member directory hosts several CA certificates with DIFFERENT original keys
    (several manifests/CRLs in one directory);
  * external publication points: CA certificates whose SIA caRepository is outside the snapshot
    (e.g. rsync.paas.rpki.ripe.net); the pipeline fell back to the issuer's directory key.
Here every such original key gets its own identity "<dir>@<ski-hex>" (or "ext@<ski-hex>"); single-key
directories keep the pipeline identity "<dir>"; the RIPE NCC TA (outside the snapshot) is "ta:ripe".
Identities are returned WITHOUT the "ca:" prefix, as regen_manifests.py expects.
"""
import json
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import resign_pipeline as P
from asn1crypto import x509


class CAIdentities:
    def __init__(self, original_root: Path, ta_cert: Path = HERE.parent / "tal" / "ripe-ncc-ta.cer"):
        self.loc = {}          # orig SKI -> local pp dir (or None)
        self.cert_path = {}    # orig SKI -> list of rel paths of CA certs carrying it
        dirs_with_pp = set()
        for p in original_root.rglob("*"):
            if p.suffix in (".mft", ".crl"):
                dirs_with_pp.add(p.parent.relative_to(original_root).as_posix())
        for p in original_root.rglob("*.cer"):
            data = p.read_bytes()
            c = x509.Certificate.load(data)
            if not c.ca:
                continue
            ski = c.key_identifier
            loc = P.subject_pp_of_cert(data)
            self.loc[ski] = loc if loc in dirs_with_pp else None
            self.cert_path.setdefault(ski, []).append(p.relative_to(original_root).as_posix())
        per_dir = defaultdict(set)
        for ski, loc in self.loc.items():
            if loc:
                per_dir[loc].add(ski)
        self.shared_dirs = {d for d, s in per_dir.items() if len(s) > 1}
        self.ta_ski = x509.Certificate.load(ta_cert.read_bytes()).key_identifier

    def ident(self, ski):
        if ski is None:
            return None
        if ski == self.ta_ski:
            return "ta:ripe"
        if ski not in self.loc:
            return None
        loc = self.loc[ski]
        if loc is None:
            return "ext@" + ski.hex()
        if loc in self.shared_dirs:
            return loc + "@" + ski.hex()
        return loc

    def changed(self, ski):
        i = self.ident(ski)
        return i is not None and "@" in i

    def summary(self):
        return {"ca_keys": len(self.loc), "shared_dirs": len(self.shared_dirs),
                "keys_in_shared_dirs": sum(1 for s, l in self.loc.items() if l in self.shared_dirs),
                "external_pp_keys": sum(1 for l in self.loc.values() if l is None)}


if __name__ == "__main__":
    print(json.dumps(CAIdentities(Path(sys.argv[1] if len(sys.argv) > 1 else "/data/original")).summary()))