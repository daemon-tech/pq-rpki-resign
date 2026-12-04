#!/usr/bin/env python3
"""Single-threaded sign/verify micro-benchmark: RSA-2048, ECDSA P-256, Falcon-512, ML-DSA-44, ML-DSA-65.

Message = 32-byte SHA-256-sized input (RPKI signs the DER TBS / signedAttrs; cost is essentially
independent of message length for these signature schemes beyond hashing). Reports median, mean,
p5, p95 microseconds and operations/second from the median. Pinned to one CPU via taskset in the runner.
"""
import argparse
import json
import os
import platform
import statistics
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))


def stats(values):
    v = sorted(values)
    n = len(v)
    med = statistics.median(v)
    return {
        "iterations": n,
        "median_us": round(med * 1e6, 2),
        "mean_us": round(statistics.fmean(v) * 1e6, 2),
        "p5_us": round(v[int(0.05 * (n - 1))] * 1e6, 2),
        "p95_us": round(v[int(0.95 * (n - 1))] * 1e6, 2),
        "ops_per_second_from_median": round(1.0 / med, 1),
    }


def make(alg):
    msg = bytes(range(32))
    if alg == "rsa-2048":
        from cryptography.hazmat.primitives.asymmetric import rsa, padding
        from cryptography.hazmat.primitives import hashes
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub = key.public_key()
        pad = padding.PKCS1v15()
        return (lambda: key.sign(msg, pad, hashes.SHA256())), (lambda s: pub.verify(s, msg, pad, hashes.SHA256()))
    if alg == "ecdsa-p256":
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives import hashes
        key = ec.generate_private_key(ec.SECP256R1())
        pub = key.public_key()
        return (lambda: key.sign(msg, ec.ECDSA(hashes.SHA256(), deterministic_signing=True))), (lambda s: pub.verify(s, msg, ec.ECDSA(hashes.SHA256())))
    import oqs
    name = {"falcon512": "Falcon-512", "mldsa44": "ML-DSA-44", "mldsa65": "ML-DSA-65"}[alg]
    signer = oqs.Signature(name)
    pub = signer.generate_keypair()
    verifier = oqs.Signature(name)
    return (lambda: signer.sign(msg)), (lambda s: verifier.verify(msg, s, pub))


def bench(alg, iterations, warmup):
    sign, verify = make(alg)
    for _ in range(warmup):
        verify(sign())
    st, vt, sizes = [], [], []
    for _ in range(iterations):
        t0 = time.perf_counter_ns()
        sig = sign()
        t1 = time.perf_counter_ns()
        verify(sig)
        t2 = time.perf_counter_ns()
        st.append((t1 - t0) / 1e9)
        vt.append((t2 - t1) / 1e9)
        sizes.append(len(sig))
    return {"sign": stats(st), "verify": stats(vt),
            "signature_bytes": {"min": min(sizes), "median": statistics.median(sizes), "mean": round(statistics.fmean(sizes), 2), "max": max(sizes)}}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iterations", type=int, default=1000)
    ap.add_argument("--warmup", type=int, default=50)
    ap.add_argument("--output", type=Path)
    args = ap.parse_args()
    meta = {"python": platform.python_version(), "cpu_affinity": sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else None}
    try:
        import oqs
        meta["liboqs_python"] = getattr(oqs, "__version__", None)
    except Exception:
        pass
    try:
        import cryptography
        meta["cryptography"] = cryptography.__version__
    except Exception:
        pass
    out = {"mode": "single-threaded sign/verify micro-benchmark", "metadata": meta, "algorithms": {}}
    for alg in ("rsa-2048", "ecdsa-p256", "falcon512", "mldsa44", "mldsa65"):
        out["algorithms"][alg] = bench(alg, args.iterations, args.warmup)
        print(alg, json.dumps({k: out["algorithms"][alg][k]["median_us"] for k in ("sign", "verify")}), flush=True)
    text = json.dumps(out, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()