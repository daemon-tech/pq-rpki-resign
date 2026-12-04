#!/usr/bin/env python3
"""Exact RRDP (RFC 8182) snapshot.xml size for a tree: uncompressed and gzip -6 (streamed)."""
import base64
import json
import sys
import zlib
from pathlib import Path

URI = {"ripe": "rsync://rpki.ripe.net/repository/", "apnic": "rsync://rpki.apnic.net/repository/",
       "apnic-member": "rsync://rpki.apnic.net/member_repository/"}


def main():
    root = Path(sys.argv[1]); label = sys.argv[2]; out = Path(sys.argv[3])
    res = {"tree": str(root), "label": label, "sources": {}}
    for src, base in URI.items():
        head = ('<snapshot xmlns="http://www.ripe.net/rpki/rrdp" version="1" '
                'session_id="00000000-0000-4000-8000-000000000000" serial="1">\n').encode()
        tail = b"</snapshot>\n"
        comp = zlib.compressobj(6, zlib.DEFLATED, 31)
        raw = len(head) + len(tail)
        gz = len(comp.compress(head))
        files = 0; obj_bytes = 0
        for p in sorted((root / src).rglob("*")):
            if not p.is_file():
                continue
            data = p.read_bytes()
            rel = p.relative_to(root / src).as_posix()
            rec = b'<publish uri="' + (base + rel).encode() + b'">' + base64.b64encode(data) + b"</publish>\n"
            raw += len(rec); gz += len(comp.compress(rec)); files += 1; obj_bytes += len(data)
        gz += len(comp.compress(tail)) + len(comp.flush())
        res["sources"][src] = {"files": files, "object_bytes": obj_bytes, "snapshot_xml_bytes": raw, "snapshot_gzip6_bytes": gz}
    res["total"] = {k: sum(v[k] for v in res["sources"].values()) for k in ("files", "object_bytes", "snapshot_xml_bytes", "snapshot_gzip6_bytes")}
    out.write_text(json.dumps(res, indent=1))
    print(label, json.dumps(res["total"]))


if __name__ == "__main__":
    main()