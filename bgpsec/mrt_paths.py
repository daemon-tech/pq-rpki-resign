#!/usr/bin/env python3
"""Extract AS paths from an MRT TABLE_DUMP_V2 RIB (RFC 6396).

Outputs a JSON summary: number of RIB entries, AS path length distribution (count of AS path
segments counted as hops, AS_SET counted as one hop), and writes the per-entry hop counts to a
binary array is not needed; distribution is enough. Also counts paths with AS_SET and 4-byte ASNs.
"""
import bz2
import json
import struct
import sys
from collections import Counter

TABLE_DUMP_V2 = 13
PEER_INDEX_TABLE = 1
RIB_SUBTYPES = {2: 4, 4: 16, 3: 4, 5: 16}  # subtype -> address bytes (AFI)


def read_records(fh):
    while True:
        hdr = fh.read(12)
        if len(hdr) < 12:
            return
        ts, typ, sub, ln = struct.unpack(">IHHI", hdr)
        body = fh.read(ln)
        if len(body) < ln:
            return
        yield typ, sub, body


def parse_as_path(data):
    """Return (hop_count, has_as_set) for AS_PATH attribute value. hop = number of AS numbers."""
    hops = 0
    has_set = False
    i = 0
    # detect 2- vs 4-byte ASNs by segment structure is ambiguous; TABLE_DUMP_V2 uses 4-byte ASNs (RFC 6396 4.3.4)
    while i + 2 <= len(data):
        seg_type = data[i]
        seg_len = data[i + 1]
        i += 2
        if seg_type == 1:
            has_set = True
            hops += 1 if seg_len else 0
        else:
            hops += seg_len
        i += 4 * seg_len
    return hops, has_set


def parse_attrs(data):
    i = 0
    as_path = None
    aspath_attr_len = 0
    total_attr_len = len(data)
    while i + 3 <= len(data):
        flags = data[i]
        atype = data[i + 1]
        if flags & 0x10:
            ln = struct.unpack(">H", data[i + 2:i + 4])[0]
            i += 4
        else:
            ln = data[i + 2]
            i += 3
        val = data[i:i + ln]
        i += ln
        if atype == 2:
            as_path = val
            aspath_attr_len = ln + (4 if flags & 0x10 else 3)
        elif atype == 17 and as_path is None:
            as_path = val  # AS4_PATH
    return as_path, aspath_attr_len, total_attr_len


def main():
    path = sys.argv[1]
    out = sys.argv[2]
    dist = Counter()
    pair = Counter()  # (hops, other_attr_bytes, prefix_bits)
    entries = 0
    prefixes = set()
    as_set_paths = 0
    no_aspath = 0
    fh = bz2.open(path, "rb")
    for typ, sub, body in read_records(fh):
        if typ != TABLE_DUMP_V2 or sub not in (2, 4):
            continue
        i = 4  # sequence number
        plen = body[i]
        i += 1
        nbytes = (plen + 7) // 8
        prefix = body[i:i + nbytes]
        i += nbytes
        afi = 4 if sub == 2 else 6
        prefixes.add((afi, plen, prefix))
        count = struct.unpack(">H", body[i:i + 2])[0]
        i += 2
        for _ in range(count):
            peer_index, orig_time, alen = struct.unpack(">HIH", body[i:i + 8])
            i += 8
            attrs = body[i:i + alen]
            i += alen
            entries += 1
            ap, aplen, totlen = parse_attrs(attrs)
            if ap is None:
                no_aspath += 1
                continue
            hops, has_set = parse_as_path(ap)
            if has_set:
                as_set_paths += 1
            dist[hops] += 1
            pair[(hops, totlen - aplen, plen, afi)] += 1
    total = sum(dist.values())
    res = {
        "source_file": path,
        "rib_entries_ipv4_ipv6": entries,
        "unique_prefixes": len(prefixes),
        "entries_without_as_path": no_aspath,
        "entries_with_as_set": as_set_paths,
        "paths_counted": total,
        "hop_distribution": {str(k): dist[k] for k in sorted(dist)},
        "joint_hops_otherattrs_prefixlen_afi": [[h, o, pl, afi, c] for (h, o, pl, afi), c in sorted(pair.items())],
    }
    json.dump(res, open(out, "w"), indent=1)
    print(json.dumps({k: v for k, v in res.items() if k != "hop_distribution"}))
    cum = 0
    for k in sorted(dist):
        cum += dist[k]
        if k <= 12:
            print(f"hops={k} count={dist[k]} share={dist[k]/total:.4f} cum={cum/total:.4f}")


if __name__ == "__main__":
    main()