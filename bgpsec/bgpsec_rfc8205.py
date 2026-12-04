#!/usr/bin/env python3
"""BGPsec (RFC 8205) signing/verification on real AS paths from a Route Views RIB.

1. Reservoir-sample N real AS paths (fixed seed) from the MRT TABLE_DUMP_V2 RIB; AS_SET paths are not
   signable in BGPsec and are excluded; consecutive prepends are collapsed into pCount.
2. For each algorithm (ECDSA P-256 = suite 1 of RFC 8208; Falcon-512, ML-DSA-44, ML-DSA-65 experimental
   suites) every AS on the path signs in order origin -> collector peer, Data_To_Sign per RFC 8205 s4.2
   (Figure 8): Target AS | Sig Seg N-1 | SP Seg N | ... | Sig Seg 1 | SP Seg 2 | SP Seg 1 | Suite | AFI | SAFI | NLRI.
   The collector AS (route-views2, AS6447) is the final target. Verification (s5.2) recomputes each hop's
   Data_To_Sign from the received attribute and verifies every signature.
3. Encodes the BGPsec_PATH attribute (type 33) and estimates full UPDATE size; negative test flips one
   byte in one signature and checks verification fails.
4. Applies the size model to the FULL RIB path-length distribution (as-path-distribution.json).
"""
import bz2
import hashlib
import json
import random
import statistics
import struct
import sys
import time
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import mrt_paths as M

COLLECTOR_AS = 6447
SUITE = {"ecdsa-p256": 1, "falcon512": 0xF1, "mldsa44": 0xF2, "mldsa65": 0xF3}


def sample_paths(rib, n, seed=20261203):
    rng = random.Random(seed)
    res = []
    seen = 0
    for typ, sub, body in M.read_records(bz2.open(rib, "rb")):
        if typ != 13 or sub not in (2, 4):
            continue
        i = 4; plen = body[i]; i += 1; nb = (plen + 7) // 8; prefix = body[i:i + nb]; i += nb
        count = struct.unpack(">H", body[i:i + 2])[0]; i += 2
        for _ in range(count):
            peer_index, ot, alen = struct.unpack(">HIH", body[i:i + 8]); i += 8
            attrs = body[i:i + alen]; i += alen
            ap, aplen, tot = M.parse_attrs(attrs)
            if ap is None:
                continue
            path = []; has_set = False; j = 0
            while j + 2 <= len(ap):
                st, sl = ap[j], ap[j + 1]; j += 2
                asns = [struct.unpack(">I", ap[j + 4 * k:j + 4 * k + 4])[0] for k in range(sl)]
                j += 4 * sl
                if st == 1:
                    has_set = True
                path += asns
            if has_set or not path:
                continue
            item = (path, 1 if sub == 2 else 2, plen, prefix, tot - aplen)
            seen += 1
            if len(res) < n:
                res.append(item)
            else:
                k = rng.randrange(seen)
                if k < n:
                    res[k] = item
    return res, seen


def collapse(path):
    segs = []
    for a in path:
        if segs and segs[-1][0] == a:
            segs[-1][1] += 1
        else:
            segs.append([a, 1])
    return segs  # collector-peer first ... origin last


class Signer:
    def __init__(self, alg):
        self.alg = alg
        self.keys = {}

    def key(self, asn):
        k = self.keys.get(asn)
        if k is None:
            if self.alg == "ecdsa-p256":
                from cryptography.hazmat.primitives.asymmetric import ec
                from cryptography.hazmat.primitives import serialization
                priv = ec.generate_private_key(ec.SECP256R1())
                pub = priv.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
                k = (priv, pub)
            else:
                import oqs
                name = {"falcon512": "Falcon-512", "mldsa44": "ML-DSA-44", "mldsa65": "ML-DSA-65"}[self.alg]
                s = oqs.Signature(name)
                pub = s.generate_keypair()
                k = (s, pub)
            k = (k[0], k[1], hashlib.sha1(k[1]).digest())  # SKI = SHA-1 of the public key (RFC 8209)
            self.keys[asn] = k
        return k

    def sign(self, asn, msg):
        priv = self.key(asn)[0]
        if self.alg == "ecdsa-p256":
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec
            return priv.sign(msg, ec.ECDSA(hashes.SHA256()))
        return priv.sign(hashlib.sha256(msg).digest())  # RFC 8205 s4.2: sign the SHA-256 digest

    def verify(self, asn, msg, sig):
        priv, pub, _ = self.key(asn)
        if self.alg == "ecdsa-p256":
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import ec
            from cryptography.exceptions import InvalidSignature
            try:
                priv.public_key().verify(sig, msg, ec.ECDSA(hashes.SHA256()))
                return True
            except InvalidSignature:
                return False
        import oqs
        if not hasattr(self, "_v"):
            self._v = oqs.Signature({"falcon512": "Falcon-512", "mldsa44": "ML-DSA-44", "mldsa65": "ML-DSA-65"}[self.alg])
        return self._v.verify(hashlib.sha256(msg).digest(), sig, pub)


def sp_seg(asn, pcount):
    return struct.pack(">BBI", pcount, 0, asn)


def sig_seg(ski, sig):
    return ski + struct.pack(">H", len(sig)) + sig


def fig8(target, sp_segs, sig_segs, suite, afi, nlri):
    n = len(sp_segs)
    out = struct.pack(">I", target)
    for k in range(n, 0, -1):          # k = N .. 1 (1 = origin)
        if k >= 2:
            out += sig_segs[k - 2]       # Signature Segment k-1
        out += sp_segs[k - 1]            # Secure_Path Segment k
    return out + struct.pack(">B", suite) + struct.pack(">HB", afi, 1) + nlri


def sign_path(signer, segs_origin_first, afi, nlri, suite):
    sp, sigs = [], []
    for idx, (asn, pc) in enumerate(segs_origin_first):
        sp.append(sp_seg(asn, pc))
        target = segs_origin_first[idx + 1][0] if idx + 1 < len(segs_origin_first) else COLLECTOR_AS
        msg = fig8(target, sp, sigs, suite, afi, nlri)
        sig = signer.sign(asn, msg)
        sigs.append(sig_seg(signer.key(asn)[2], sig))
    return sp, sigs


def verify_path(signer, segs_origin_first, sp, sigs, afi, nlri, suite):
    ok = True
    for idx, (asn, pc) in enumerate(segs_origin_first):
        target = segs_origin_first[idx + 1][0] if idx + 1 < len(segs_origin_first) else COLLECTOR_AS
        msg = fig8(target, sp[:idx + 1], sigs[:idx], suite, afi, nlri)
        raw = sigs[idx]
        sl = struct.unpack(">H", raw[20:22])[0]
        ok &= signer.verify(asn, msg, raw[22:22 + sl])
    return ok


def bgpsec_attr_len(n_segs, sig_lens):
    secure_path = 2 + 6 * n_segs
    sig_block = 2 + 1 + sum(20 + 2 + s for s in sig_lens)
    body = secure_path + sig_block
    return (3 if body < 256 else 4) + body  # flags, type 33, 1- or 2-byte (extended) length


def update_size(n_segs, sig_lens, other_attr_bytes, plen, afi):
    nlri = 1 + (plen + 7) // 8
    mp_body = 2 + 1 + 1 + (4 if afi == 1 else 16) + 1 + nlri  # AFI SAFI nhlen nexthop reserved NLRI
    mp_reach = (3 if mp_body < 256 else 4) + mp_body
    return 19 + 2 + 2 + other_attr_bytes + mp_reach + bgpsec_attr_len(n_segs, sig_lens)


def main():
    rib = sys.argv[1]; dist_path = Path(sys.argv[2]); out = Path(sys.argv[3]); n = int(sys.argv[4]) if len(sys.argv) > 4 else 10000
    t0 = time.time()
    sample, eligible = sample_paths(rib, n)
    res = {"rib": rib, "sample_size": len(sample), "eligible_paths": eligible, "collector_as": COLLECTOR_AS,
           "sample_seed": 20261203, "algorithms": {}}
    print("sampled", len(sample), "of", eligible, "in", round(time.time() - t0, 1), "s", flush=True)
    for alg, suite in SUITE.items():
        signer = Signer(alg)
        sizes, sig_lens_all, sign_t, ver_t, hops = [], [], [], [], []
        fails = 0
        neg_ok = 0; neg_n = 0
        for path, afi, plen, prefix, other in sample:
            segs = collapse(path)[::-1]  # origin first
            nlri = bytes([plen]) + prefix
            for asn, _ in segs:
                signer.key(asn)
            s0 = time.perf_counter()
            sp, sigs = sign_path(signer, segs, afi, nlri, suite)
            s1 = time.perf_counter()
            ok = verify_path(signer, segs, sp, sigs, afi, nlri, suite)
            s2 = time.perf_counter()
            fails += (not ok)
            sl = [len(x) - 22 for x in sigs]
            sig_lens_all += sl
            sizes.append(update_size(len(segs), sl, other, plen, afi))
            sign_t.append((s1 - s0) / len(segs)); ver_t.append((s2 - s1) / len(segs)); hops.append(len(segs))
            if neg_n < 200:  # negative test: flip a signature byte at a random hop
                bad = list(sigs); k = neg_n % len(bad); b = bytearray(bad[k]); b[-1] ^= 0x01; bad[k] = bytes(b)
                neg_n += 1; neg_ok += (not verify_path(signer, segs, sp, bad, afi, nlri, suite))
        sizes_sorted = sorted(sizes)
        res["algorithms"][alg] = {
            "paths": len(sample), "verify_failures": fails, "negative_tests": neg_n, "negative_tests_rejected": neg_ok,
            "distinct_as_keys": len(signer.keys),
            "signature_bytes": {"min": min(sig_lens_all), "mean": round(statistics.fmean(sig_lens_all), 2), "max": max(sig_lens_all)},
            "sign_us_per_hop_median": round(statistics.median(sign_t) * 1e6, 1),
            "verify_us_per_hop_median": round(statistics.median(ver_t) * 1e6, 1),
            "update_bytes": {"median": statistics.median(sizes), "p95": sizes_sorted[int(0.95 * (len(sizes) - 1))], "max": max(sizes)},
            "share_over_4096": sum(s > 4096 for s in sizes) / len(sizes),
            "share_over_65535": sum(s > 65535 for s in sizes) / len(sizes),
            "mean_signed_hops": round(statistics.fmean(hops), 3),
        }
        print(alg, json.dumps(res["algorithms"][alg]), flush=True)
    # full-RIB size model from the joint distribution (hop count = AS numbers incl. prepends; BGPsec collapses
    # prepends, so this is an upper bound on segments)
    dist = json.loads(dist_path.read_text())
    joint = dist["joint_hops_otherattrs_prefixlen_afi"]
    total = sum(c for *_x, c in joint)
    model = {}
    for alg in SUITE:
        mean_sig = res["algorithms"][alg]["signature_bytes"]["mean"]
        over4k = over64k = 0
        first_hops_over_4k = None
        for h, other, plen, abytes, c in joint:
            s = update_size(h, [mean_sig] * h, other, plen, 1 if abytes == 4 else 2)
            if s > 4096:
                over4k += c
            if s > 65535:
                over64k += c
        for h in range(1, 300):
            if update_size(h, [mean_sig] * h, 30, 24, 1) > 4096:
                first_hops_over_4k = h
                break
        model[alg] = {"paths": total, "share_over_4096": over4k / total, "share_over_65535": over64k / total,
                      "hops_at_which_typical_update_exceeds_4096": first_hops_over_4k, "mean_signature_bytes_used": mean_sig}
        print("full-RIB", alg, json.dumps(model[alg]), flush=True)
    res["full_rib_model"] = model
    out.write_text(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()