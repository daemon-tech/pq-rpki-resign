# pq-rpki-resign

Post-quantum re-signing of a reconstructed experimental hierarchy derived from production RPKI data.

**[Read the technical report (PDF)](paper/pq-rpki-resign.pdf)**

**Published report:** [Zenodo DOI 10.5281/zenodo.24843475](https://doi.org/10.5281/zenodo.24843475)

## What this is

This repository contains the code and results of a 2026 measurement study. A production rsync snapshot of the RIPE NCC and APNIC RPKI repositories (176,111 objects, taken 2026-12-04) is re-signed object by object under four signature configurations: ECDSA P-256, Falcon-512, ML-DSA-44 and ML-DSA-65. Each re-signed tree is a reconstructed experimental hierarchy derived from production RPKI data, anchored by experimental trust anchors.

The repository holds the re-signing pipeline, a validation harness, tests, result files, the technical report and its editable sources, and a Zenodo metadata template. It does not contain the RPKI snapshot or the re-signed trees. The snapshot is identified by a SHA-256 manifest (`repro/dataset-manifest.sha256`).

The post-quantum algorithm OIDs are experimental and not IANA-assigned. The re-signed objects are not valid in the production RPKI.

## Relation to the December 2025 work

The December 2025 study is in [daemon-tech/post-quantum-rpki](https://github.com/daemon-tech/post-quantum-rpki) and is left unchanged. In that study, the "ecdsa-baseline" totals 189,642,815 bytes, which is exactly the size of the original subset directory (118,068 files). The December 2025 baseline was therefore the unmodified RSA-2048 original objects, not an ECDSA re-sign (`results/provenance/dec2025-corpus.md`). This repository adds an ECDSA P-256 re-sign (RFC 6979 deterministic) as its own tree, covers all 176,111 objects of the RIPE NCC and APNIC snapshot, and checks semantic equivalence of the validated output.

## Key results

Baseline. RSA-2048 is confirmed as the deployed baseline. Exceptions: 3 .cer objects carry an ECDSA P-256 subject public key but are signed with sha256WithRSAEncryption (all BGPsec router certificates). Source: `results/census/census-report.md`.

**Semantic equivalence (VRPs and ASPAs only).** The reference is rpki-client 9.9 on the unmodified snapshot. The local harness produced identical VRP and ASPA payloads and canonical SHA-256 hashes for all five trees, matching that reference. It skips the three BGPsec router certificates, so this does not establish router-key output equivalence. The harness also recorded 390 manifest-missing rejections per tree. Source: [payload comparison](results/validation/compare-all.json).

| Tree | VRPs | ASPAs |
|---|---|---|
| Original (RSA-2048) | 505,889 | 3,092 |
| ECDSA P-256 | 505,889 | 3,092 |
| Falcon-512 | 505,889 | 3,092 |
| ML-DSA-44 | 505,889 | 3,092 |
| ML-DSA-65 | 505,889 | 3,092 |

Negative tests. On a scratch copy of the RIPE part of each re-signed tree (baseline 347,694 VRPs, 2,328 ASPAs), 7 of 7 cases were rejected with the expected reason for Falcon-512, ML-DSA-44 and ML-DSA-65: corrupted CMS signature, stale manifest hash, revoked EE certificate, expired EE certificate, ROA prefix outside EE resources, child CA resources exceeding the issuer, and EE certificate signed by the wrong key. After restoring the mutations, the output equals the baseline. Sources: `results/validation/negative-*.json`.

Repository size (object bytes). Source: `results/analysis/analysis.md`.

| Configuration | Total bytes | vs RSA-2048 | vs ECDSA P-256 |
|---|---|---|---|
| RSA-2048 (original) | 287,037,145 | 1.000x | 1.410x |
| ECDSA P-256 | 203,513,101 | 0.709x | 1.000x |
| Falcon-512 | 487,024,434 | 1.697x | 2.393x |
| ML-DSA-44 | 1,052,133,304 | 3.665x | 5.170x |
| ML-DSA-65 | 1,396,447,081 | 4.865x | 6.862x |

RRDP snapshot.xml. Source: `results/rrdp/*.json`.

| Tree | snapshot.xml bytes | gzip -6 bytes |
|---|---|---|
| RSA-2048 | 406,479,986 | 176,059,743 |
| ECDSA P-256 | 295,174,758 | 93,202,308 |
| Falcon-512 | 673,185,810 | 390,010,250 |
| ML-DSA-44 | 1,426,692,538 | 966,134,408 |
| ML-DSA-65 | 1,885,768,114 | 1,317,181,435 |

Merkle batching, model with batch size 64 and an SLH-DSA-128s trust-anchor signature. Ratios vs RSA-2048 plain: Falcon-512 0.973x, ML-DSA-44 1.653x, ML-DSA-65 2.040x. The batched ratios do not match ETH HotNets '26 Table 2; see Limitations. Sources: `results/analysis/analysis.md`, `results/related-work/eth-batching-comparison.md`.

Single-thread sign and verify, median of 1,000 iterations. Source: `results/benchmarks/bench-ops-single-thread.json`.

| Algorithm | Sign (us) | Verify (us) | Signature bytes |
|---|---|---|---|
| RSA-2048 | 431.6 | 19.3 | 256 |
| ECDSA P-256 | 29.7 | 54.5 | 70 |
| Falcon-512 | 187.9 | 39.9 | 649-664 |
| ML-DSA-44 | 56.4 | 24.3 | 2,420 |
| ML-DSA-65 | 86.6 | 37.1 | 3,309 |

BGPsec (RFC 8205) on 10,000 AS paths sampled from a Route Views 2 RIB (rib.20261203.0000, 18,673,121 eligible paths). Source: `results/bgpsec/bgpsec-rfc8205-results.json`.

| Algorithm | Verify failures | Median update bytes | Share over 4 KiB |
|---|---|---|---|
| ECDSA P-256 | 0 | 466 | 0.0 % |
| Falcon-512 | 0 | 2,802 | 6.55 % |
| ML-DSA-44 | 0 | 9,859 | 99.99 % |
| ML-DSA-65 | 0 | 13,415 | 99.99 % |

## How to reproduce

Use Bash and Docker in a separate checkout with about 30 GB free in the Docker data root. Do not run this in the checkout whose measured results you want to preserve: the workflow writes new result files. The frozen snapshot is not distributed in this repository. A fresh fetch will differ and is not accepted for reproducing this experiment.

Restore the archived snapshot into a new Docker volume at /data/original, with ripe/, apnic/ and apnic-member/ underneath. Point the script at the Route Views 2 input (December 2026, rib.20261203.0000.bz2). It checks the SHA-256 of both the archived corpus and the RIB before use. The path-distribution JSON is already included under results/bgpsec/.

    bash repro/run_all.sh --volume my-rpki-repro --rib /path/to/rib.20261203.0000.bz2

The volume must contain only the original/ dataset at entry; the script rejects the historical pqdata volume. Add --check-inputs to stop after the input checks or --use-local-image to use a previously built pq-liboqs:0.16.0 Docker image.

The driver generates a fresh rpki-client 9.9 RSA reference at the same fixed validation time as the harness (2026-12-04 03:00:00 UTC), before any payload comparison. It requires the observed reference counts and hashes, the set equality of all five configurations, and the expected RIPE negative-test results before export. Correctness is evaluated by payload equivalence, not by byte-identical randomized signatures or matching benchmark timings.

Tests, inside the experiment image from the repository root:

    docker run --rm -v "$PWD":/r -w /r/pipeline pq-liboqs:0.16.0 python3 -m unittest discover -s tests -v


## Repository layout

```
pipeline/         re-signing, manifest/CRL regeneration, key identity, validation harness, negative tests, size analysis
pipeline/tests/   unit tests
pipeline/fixtures/  sample CRL, manifest and ROA used by tests
bgpsec/           BGPsec (RFC 8205) measurement on Route Views paths
census/           algorithm census of the snapshot
validation-ref/   local rsync server setup and rpki-client reference run
tal/              production RIPE NCC TA certificate and TAL used as template
repro/            run_all.sh, export_results.sh, snapshot scripts, dataset SHA-256 manifest, tree digests, SHA256SUMS
results/          result files (analysis, benchmarks, BGPsec, census, components, RRDP, validation, experimental TA certificates, pipeline reports, provenance, related work)
paper/            paper draft
zenodo/           Zenodo metadata draft (not uploaded)
```

## Limitations

- The validation harness is our own code. It reproduces rpki-client 9.9 exactly on the unmodified snapshot, but it is not an independent second implementation. rpki-client 9.9 rejects the ECDSA P-256 trust-anchor certificates under RFC 7935 ("wrong signature algorithm"). Results show internal consistency of this encoding, not interoperability with production validators.
- The trust anchors are experimental, because the RIPE NCC TA certificate is not part of the repository snapshot.
- The corpus is RIPE NCC and APNIC only (176,111 objects).
- Composite (hybrid) signatures and Merkle batching are size models computed from measured components. No composite or batched objects were serialized.
- The batched Merkle ratios differ from ETH HotNets '26 Table 2, and the ETH paper and the revised ETH demo use different batching definitions. The difference is consistent with corpus composition but not proven (`results/related-work/eth-batching-comparison.md`). No comparative claim is made about ETH's batched values.
- Negative tests cover the RIPE part of each tree only.
- Harness wall time is dominated by Python parsing and does not separate the algorithms.
- Not measured: CA key rollover, RRDP deltas and notification, HSM support, long-running relying-party memory.

## Citation

See `CITATION.cff`. Author: Sam Moes, Independent researcher, ORCID 0009-0006-0674-5945.

## License

MIT, see `LICENSE`. The RPKI snapshot data is not included; its use is subject to the terms of RIPE NCC and APNIC.