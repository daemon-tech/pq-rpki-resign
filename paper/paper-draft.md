# Post-Quantum RPKI: Re-signing and Validating a Production-Derived Hierarchy

Sam Moes (Independent researcher, ORCID 0009-0006-0674-5945). Technical report, 4 December 2026.

## Abstract

We re-sign 176,111 objects from a frozen RIPE NCC and APNIC Resource Public Key Infrastructure (RPKI) snapshot under four experimental configurations: ECDSA P-256, Falcon-512, ML-DSA-44, and ML-DSA-65. The reconstruction preserves issuer relationships even when several certificate-authority keys share a publication point. A local experimental validator produces the same sets of 505,889 validated ROA payloads (VRPs) and 3,092 Autonomous System Provider Authorization (ASPA) payloads across the original and the four reconstructed trees. These sets match the output of rpki-client 9.9 on the original RSA-2048 snapshot. Compared with RSA-2048, ML-DSA-65 uses 4.87 times the raw object bytes and 7.48 times the compressed full-snapshot bytes for the RPKI Repository Delta Protocol (RRDP). The study measures full snapshots, not delta traffic, and does not establish interoperability with production validators.

## 1. Background and prior work

- **December 2025 baseline correction.** In the December 2025 experiment (`post-quantum-rpki/results/results.json`), the "ecdsa-baseline" totals 189,642,815 bytes. That is exactly the size of the original December 2025 subset directory (118,068 files). So the published December 2025 "ECDSA baseline" was the unmodified RSA-2048 original objects, not an ECDSA re-sign. This paper therefore includes a real ECDSA P-256 re-sign (RFC 6979 deterministic) as its own tree. (`results\provenance\dec2025-corpus.md`)
- **pqRPKI, arXiv 2603.06968** (Virginia Tech): a 7-day global dataset, Aug 6-13 2025, 64 publication points, 465,646-470,303 objects. It uses a multi-layer Merkle Tree Ladder with the leaf index and authentication path stored in the manifest. (`results\related-work\verification-log.md`)
- **draft-yoshikawa-sidrops-pqc-rpki-03** (1 Nov 2026). Its top gaps are independent cryptographic interoperability and re-signing of a multi-CA corpus modeled on the public RPKI. Appendix A.7 lists CA key rollover, RRDP, validator memory and HSM support.
- **ETH Zurich HotNets '26, "Routing Security in the Post-Quantum Future"** (Pioppini, Lin, Kwon, Perrig). Table 2 gives repository size with and without Merkle batching (batch 64) and an SLH-DSA-128s root, for 547,129 objects.

## 2. Dataset and baseline

Snapshot: RIPE repository 124,875 files, APNIC repository 9,538, APNIC member_repository 41,698. Total 176,111 objects, 287,037,145 bytes, 0 parse errors. (`results\census\census-report.md`)
- .cer 33,013 | .crl 34,123 | .mft 34,123 | .roa 71,760 | .asa 3,092.
- RSA-2048 is the signing baseline in this corpus. Three BGPsec router certificates have ECDSA P-256 subject keys; their issuer signatures are still RSA.

## 3. Method

- **Correct signing order** (`pipeline\tbs_order.py`): build the new to-be-signed bytes (TBSCertificate, TBSCertList, or the DER SET OF signedAttrs), sign them, then insert the signature. For CMS: re-issue the embedded EE certificate, update the message-digest attribute, sign the new signedAttrs. 29 unit tests pass.
- **Keys**: one experimental key per original CA key. The key is identified by the original SKI, and CA certificates are linked to their publication point through SIA caRepository.
  - **Multi-CA fix** (`pipeline\ca_identity.py`, `multica_fix.py`): in the snapshot, 195 directories host more than one CA key (422 keys), and 390 CA certificates publish at points outside the snapshot.
  - The first pipeline version keyed CAs by directory. That produced 505,037 VRPs in the re-signed trees, 852 fewer than the reference.
  - The fix re-signed 1,516 objects per tree from the original bytes (812 CA certificates, 422 CRLs, 266 ROAs, 16 ASPAs) and regenerated 428 manifests (33,711 entries verified, 0 bad). (`results\pipeline-reports\reports-multica\`)
- **Trust anchor**: the RIPE NCC TA is not in the snapshot. We use an experimental TA certificate per algorithm (`make_experimental_ta.py`). The TA-issued CRL and manifest are signed with the experimental TA key (`crl_tafix.py`, `run_tafix.sh`).
- Experimental OIDs used in this run: Falcon-512 1.3.9999.3.6.4; ML-DSA-44 1.3.6.1.4.1.2.267.1.6.5; ML-DSA-65 1.3.6.1.4.1.2.267.1.6.7.
- liboqs 0.16.0, Python 3.12.3, cryptography 51.0.0. ECDSA uses RFC 6979 deterministic signing.

## 4. Semantic equivalence

Reference: rpki-client 9.9 on the unmodified snapshot, fetched over local rsync daemons on an internal Docker network. Result: 71,760 ROAs, 3,092 ASPAs, 505,889 VRPs, 3,092 VAPs, 390 manifests failed parse, 3 BGPsec router certificates. (`results\validation-ref\rpki-client-9.9\original-rsa\`) Both validators used 2026-12-04 03:00:00 UTC. The custom harness skips the three BGPsec router certificates, so equivalence does not cover router-key output.

| Tree | VRPs | ASPAs | VRP set = reference | ASPA map = reference | VRP/ASPA sha256 = reference |
|---|---|---|---|---|---|
| original-rsa (copy) | 505,889 | 3,092 | yes | yes | yes |
| ECDSA P-256 | 505,889 | 3,092 | yes | yes | yes |
| Falcon-512 | 505,889 | 3,092 | yes | yes | yes |
| ML-DSA-44 | 505,889 | 3,092 | yes | yes | yes |
| ML-DSA-65 | 505,889 | 3,092 | yes | yes | yes |

Source: `results\validation\compare-all.json`. The harness reports 390 manifest-missing rejections in each tree. This rejection count is separate from the set-equivalence check on validated payloads.

**Negative tests** (scratch copy of the RIPE part of each re-signed tree; baseline 347,694 VRPs / 2,328 ASPAs):

| Case | Expected rejection | Falcon-512 | ML-DSA-44 | ML-DSA-65 |
|---|---|---|---|---|
| Corrupted CMS signature | cms_signature_invalid | yes (1 VRP lost) | yes (same VRP loss) | yes (same VRP loss) |
| Tampered object, stale manifest | manifest_hash_mismatch | yes (27 lost) | yes (same VRP loss) | yes (same VRP loss) |
| Revoked EE certificate | ee_cert_revoked | yes (1 lost) | yes (same VRP loss) | yes (same VRP loss) |
| Expired EE certificate | ee_cert_expired_or_not_yet_valid | yes (1 lost) | yes (same VRP loss) | yes (same VRP loss) |
| ROA prefix outside EE resources | roa_prefixes_not_in_ee_resources | yes (40 lost) | yes (same VRP loss) | yes (same VRP loss) |
| Child CA resources exceed issuer | cert_resources_not_contained_in_issuer | yes (24 lost) | yes (same VRP loss) | yes (same VRP loss) |
| EE certificate signed by wrong key | ee_cert_signature_invalid | yes (4 lost) | yes (same VRP loss) | yes (same VRP loss) |

After restoring all mutations, the output equals the baseline. (`results\validation\negative-<alg>.json`)

**External validator on the ECDSA tree**: rpki-client 9.9 rejects both TA certificates with "RFC 7935: wrong signature algorithm nid 794 (ecdsa-with-SHA256), want sha256WithRSAEncryption". This is rejection under the current RPKI algorithm profile, not evidence that the object is malformed. (`results\validation-ref\rpki-client-9.9\ecdsa-p256\time.txt`)

## 5. Sizes

Repository object bytes per type (`results\analysis\analysis.md`):

| Configuration | .cer | .crl | .mft | .roa | .asa | Total | vs RSA | vs ECDSA |
|---|---|---|---|---|---|---|---|---|
| RSA-2048 (original) | 49,421,235 | 22,192,875 | 74,077,006 | 135,742,178 | 5,603,851 | 287,037,145 | 1.000x | 1.410x |
| ECDSA P-256 | 36,348,701 | 15,601,878 | 54,080,531 | 93,690,079 | 3,791,912 | 203,513,101 | 0.709x | 1.000x |
| Falcon-512 | 82,799,914 | 35,462,980 | 122,090,902 | 236,715,972 | 9,954,666 | 487,024,434 | 1.697x | 2.393x |
| ML-DSA-44 | 155,261,522 | 96,035,047 | 257,385,762 | 521,236,898 | 22,214,075 | 1,052,133,304 | 3.665x | 5.170x |
| ML-DSA-65 | 205,738,399 | 126,370,394 | 339,895,176 | 694,752,581 | 29,690,531 | 1,396,447,081 | 4.865x | 6.862x |
| RSA-2048 + ML-DSA-44 (composite, model) | 172,625,745 | 104,770,535 | 284,069,948 | 577,353,218 | 24,632,019 | 1,163,451,465 | 4.053x | 5.717x |
| ECDSA P-256 + Falcon-512 (composite, model) | 87,289,687 | 37,885,678 | 129,153,966 | 251,569,553 | 10,594,683 | 516,493,567 | 1.799x | 2.538x |
| Falcon-512 + ML-DSA-44 (composite, model) | 206,499,625 | 118,387,092 | 332,698,058 | 679,618,692 | 29,038,490 | 1,366,241,957 | 4.760x | 6.713x |

The composite rows are models. They concatenate the measured components and ignore up to 2 bytes of ASN.1 length growth per field. No composite objects were serialized.

RRDP snapshot.xml (`results\rrdp\*.json`):

| Tree | snapshot.xml | gzip -6 |
|---|---|---|
| RSA-2048 | 406,479,986 | 176,059,743 |
| ECDSA P-256 | 295,174,758 | 93,202,308 |
| Falcon-512 | 673,185,810 | 390,010,250 |
| ML-DSA-44 | 1,426,692,538 | 966,134,408 |
| ML-DSA-65 | 1,885,768,114 | 1,317,181,435 |

## 6. Merkle batching and the ETH comparison

ETH configuration: SLH-DSA-128s signatures (7,856 B) and a 32 B key at the trust anchor, and batches of 64 for ROA, MFT and ASPA. This is a model over measured components (`results\analysis\analysis.md`).

| Configuration | Plain vs RSA plain | Batch-64 vs RSA plain |
|---|---|---|
| RSA-2048 root, RSA-2048 | 1.000x | 0.770x |
| SLH-DSA-128s root, ECDSA P-256 | 0.709x | 0.675x |
| SLH-DSA-128s root, Falcon-512 | 1.697x | 0.973x |
| SLH-DSA-128s root, ML-DSA-44 | 3.666x | 1.653x |
| SLH-DSA-128s root, ML-DSA-65 | 4.865x | 2.040x |
| SLH-DSA-128s root, RSA + ML-DSA-44 | 4.053x | 1.774x |
| SLH-DSA-128s root, ECDSA + Falcon-512 | 1.800x | 1.005x |
| SLH-DSA-128s root, Falcon-512 + ML-DSA-44 | 4.760x | 1.987x |

Batch-size sweep (8, 16, 32, 64, 128, whole CA): the ratios barely change. For ML-DSA-44, for example, they range from 1.653x to 1.673x.

Comparison with ETH HotNets '26 (`results\related-work\eth-batching-comparison.md`; sources: the ETH HotNets '26 paper and the revised ETH demo (not included in this repository)):

| | ETH Table 2 plain | ETH demo (revised 29 Oct 2026) plain | Ours plain | ETH Table 2 batch-64 | ETH demo (revised) batch-64 | Ours batch-64 (ROA+MFT+ASPA) | Ours, revised ETH definition (ROA+ASPA only) |
|---|---|---|---|---|---|---|---|
| Falcon-512 | 1.62/0.97 = 1.67x | 1.622/0.965 = 1.681x | 1.697x | 0.81/0.97 = 0.84x | 0.958/0.965 = 0.992x | 0.973x | 1.212x |
| ML-DSA-44 | 3.43/0.97 = 3.54x | 3.404/0.965 = 3.526x | 3.666x | 1.02/0.97 = 1.05x | 1.446/0.965 = 1.498x | 1.653x | 2.324x |

The plain (unbatched) ratios agree closely across all three sources. The batch-64 ratios do not, and the definition of batching differs between the two ETH sources:
- The paper's footnote 5 says "batches of 64 objects for ROAs, manifests, and ASPAs".
- The revised demo model says: "ROAs and ASPAs are grouped per CA into trees of at most N objects ... Manifests, CRLs and certificates stay individually signed." The demo also notes that "batching saves less" than its first version, because most CAs publish only a handful of ROAs (median 2).

Applying the revised ETH definition (ROA + ASPA only) to our corpus makes our batched ratios larger (ML-DSA-44 2.324x), not closer to ETH. Our ROA/ASPA publication-point directories are small: 27,777 directories, median 1, mean 2.69 objects; 82.5 % have at most 2. ETH's revised data reports 7.73 objects per Merkle tree on average.

The batched gap is therefore consistent with a difference in corpus composition (RIPE NCC + APNIC, 176,111 objects, versus ETH's global corpus of 547,129 objects in the paper and 540,613 in the demo). This is not proven, because ETH's exact grouping and per-batch key accounting are not published in full. We therefore report our batching results only as our own model and make no comparative claim about ETH's batched values.
## 7. Cryptographic and relying-party cost

Single-thread micro-benchmark, median of 1,000 iterations, CPU affinity core 7 (`results\benchmarks\bench-ops-single-thread.json`):

| Algorithm | Sign µs | Verify µs | Signature bytes |
|---|---|---|---|
| RSA-2048 | 431.6 | 19.3 | 256 |
| ECDSA P-256 | 29.7 | 54.5 | 70 |
| Falcon-512 | 187.9 | 39.9 | 649-664 |
| ML-DSA-44 | 56.4 | 24.3 | 2,420 |
| ML-DSA-65 | 86.6 | 37.1 | 3,309 |

Full-tree validation with the harness, single-threaded Python (`results\validation\<tree>.json`):

| Tree | Wall s | Peak RSS MB |
|---|---|---|
| RSA-2048 | 226.6 | 411.0 |
| ECDSA P-256 | 231.1 | 390.6 |
| Falcon-512 | 225.4 | 506.2 |
| ML-DSA-44 | 224.6 | 645.6 |
| ML-DSA-65 | 228.3 | 739.8 |

The wall time is dominated by Python parsing, so it does not separate the algorithms. Peak memory grows with object size. For comparison, rpki-client 9.9 on the original snapshot took 323.5 s wall and 515 MB peak RSS.

## 8. BGPsec (RFC 8205), candidate for a separate paper

10,000 AS paths sampled from the Route Views 2 RIB rib.20261203.0000 (18,673,121 eligible paths; sample seed 20261203), mean 3.934 signed hops (`results\bgpsec\bgpsec-rfc8205-results.json`):

We reservoir-sample eligible IPv4 and IPv6 MRT TABLE_DUMP_V2 entries, excluding missing or empty AS paths and paths containing an AS_SET. Consecutive repetitions of the same AS are encoded as a single secure-path segment with a prepend count.

| Algorithm | Verify failures | Negative tests rejected | Median update bytes | Share > 4 KiB |
|---|---|---|---|---|
| ECDSA P-256 | 0 | 200/200 | 466 | 0.0 % |
| Falcon-512 | 0 | 200/200 | 2,802 | 6.55 % |
| ML-DSA-44 | 0 | 200/200 | 9,859 | 99.99 % |
| ML-DSA-65 | 0 | 200/200 | 13,415 | 99.99 % |

In the sampled paths, no configuration exceeded 65,535 bytes. The sample maxima were 1,514 bytes for ECDSA P-256, 6,892 for Falcon-512, 24,547 for ML-DSA-44, and 33,437 for ML-DSA-65. The 4 KiB column reports pressure on the default BGP message limit; extended UPDATE messages can use up to 65,535 bytes when supported by the receiving peer (RFC 8654 [8]). This is a message-size experiment, not a deployment-readiness test.

## 9. Limitations

- **Test-only validation.** The validation harness is our own code. It reproduces rpki-client 9.9 for VRP and ASPA payloads on the unmodified snapshot, but it is not an independent second implementation. A passing result shows internal consistency for this encoding. It does not show interoperability with production RPKI validators. rpki-client 9.9 itself rejects the ECDSA P-256 TA certificates under RFC 7935 (Section 4). The PQ OIDs used here are experimental. The standardized ML-DSA encodings for PKIX and CMS (RFC 9881 [9] and RFC 9882 [10]) are distinct from adoption in an RPKI algorithm profile. This leaves open the independent-interoperability gap named by draft-yoshikawa-sidrops-pqc-rpki-03.
- **Trust anchors.** The original RSA reference uses the production RIPE NCC trust-anchor certificate, obtained separately from the repository snapshot. Each reconstructed tree uses a generated trust anchor with an experimental key.
- **Scope.** The corpus is RIPE NCC + APNIC only (176,111 objects, snapshot 2026-12-04). Results for the global RPKI, including the other RIRs, may differ, in particular for batching, which depends on how many objects each CA publishes.
- **Models, not objects.** Composite (hybrid) signatures and Merkle batching are size models computed from measured per-object components. No composite or batched objects were serialized or validated. The batching comparison with ETH HotNets '26 is unresolved for batched values (Section 6).
- **Negative tests** run on a scratch copy of the RIPE part of each tree only (baseline 347,694 VRPs), not on the full corpus.
- **Performance.** Single-thread micro-benchmarks are in Python through liboqs-python. The full-tree harness wall time is dominated by Python parsing and does not separate the algorithms. Only peak memory is informative there.
- **Not measured.** CA key rollover, RRDP deltas and notification, HSM support, and long-running RP memory (open items in draft-yoshikawa-sidrops-pqc-rpki-03, Appendix A.7).
## 10. Reproducibility

The exact 4 December 2026 RPKI inputs are not included. The checksum manifest identifies the frozen corpus and verifies a copy; it does not recover the objects. A fresh rsync capture is a different dataset and cannot serve as an exact reproduction of the reported values. The workflow requires a separate Docker volume restored from the frozen snapshot and the Route Views RIB identified in the repository instructions. It regenerates the RSA reference before comparing any reconstructed payload sets. The reproducibility entry point checks the frozen input and gates the run on reference payload counts, hashes, set equality, and the RIPE negative tests. The experimental keystore is not included. The reproduced payload sets are the comparison target. Fresh experimental keys and variable signatures can change individual object bytes and size totals slightly; wall-clock timings are machine-dependent.

On 4 December 2026, a rerun from a fresh checkout and the verified frozen snapshot reproduced the VRP and ASPA sets for all five configurations against a newly computed RSA reference. The run resumed at manifest regeneration after a logging check in the driver was corrected.

## 11. Conclusion

For this RIPE NCC and APNIC snapshot, reconstructing multi-CA publication points with the original CA key identities preserved the VRP and ASPA outputs in the experimental validator. For all three post-quantum configurations, the compressed RRDP full snapshot grew more relative to RSA than the raw object footprint did. These results quantify two costs for a fixed corpus; they do not establish production interoperability, traffic during normal incremental operation, or global RPKI costs. The hybrid and Merkle results remain models, and the difference from the ETH batching estimates is unresolved. Verification using an independent implementation is the next step for the experimental encodings.

## Additional standards cited

[8] https://www.rfc-editor.org/rfc/rfc8654

[9] https://www.rfc-editor.org/rfc/rfc9881

[10] https://www.rfc-editor.org/rfc/rfc9882
