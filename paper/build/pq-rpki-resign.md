\thispagestyle{plain}

\begin{center}
{\LARGE\bfseries Post-Quantum RPKI: Re-signing and Validating a Production-Derived Hierarchy\par}
\vspace{1.1em}
{\large Sam Moes}\\[0.35em]
Independent researcher\\[0.2em]
\href{https://orcid.org/0009-0006-0674-5945}{ORCID 0009-0006-0674-5945}\\[0.7em]
4 December 2026\\[0.55em]
\textit{Technical report}
\end{center}

\begin{abstract}
We re-sign 176,111 objects from a frozen RIPE NCC and APNIC Resource Public Key Infrastructure (RPKI) snapshot under four experimental configurations: ECDSA P-256, Falcon-512, ML-DSA-44, and ML-DSA-65. The reconstruction preserves issuer relationships even when several certificate-authority keys share a publication point. A local experimental validator produces the same sets of 505,889 validated ROA payloads (VRPs) and 3,092 Autonomous System Provider Authorization (ASPA) payloads across the original and the four reconstructed trees. These sets match the output of rpki-client 9.9 on the original RSA-2048 snapshot. Compared with RSA-2048, ML-DSA-65 uses 4.87 times the raw object bytes and 7.48 times the compressed full-snapshot bytes for the RPKI Repository Delta Protocol (RRDP). The study measures full snapshots, not delta traffic, and does not establish interoperability with production validators.
\end{abstract}


The result tables identify their source files in the reproducibility package under \src{results/}.

# Background and prior work

**December 2025 baseline correction.** In the December 2025 experiment (\src{post-quantum-rpki/results/results.json}), the "ecdsa-baseline" totals 189,642,815 bytes [1]. That is exactly the size of the original December 2025 subset directory (118,068 files). So the published December 2025 "ECDSA baseline" was the unmodified RSA-2048 original objects, not an ECDSA re-sign. This paper therefore includes a real ECDSA P-256 re-sign (RFC 6979 deterministic) as its own tree. Source: \src{results/provenance/dec2025-corpus.md}.

**pqRPKI, arXiv 2603.06968** (Virginia Tech) [2]: a 7-day global dataset, 6--13 August 2025, 64 publication points, 465,646--470,303 objects. It uses a multi-layer Merkle Tree Ladder with the leaf index and authentication path stored in the manifest. Source: \src{results/related-work/verification-log.md}.

**draft-yoshikawa-sidrops-pqc-rpki-03** (1 November 2026) [3]. Its top gaps are independent cryptographic interoperability and re-signing of a multi-CA corpus modeled on the public RPKI. Appendix A.7 lists CA key rollover, RRDP, validator memory and HSM support.

**ETH Zurich HotNets '26, "Routing Security in the Post-Quantum Future"** (Pioppini, Lin, Kwon and Perrig) [4]. Table 2 gives repository size with and without Merkle batching (batch 64) and an SLH-DSA-128s root, for 547,129 objects.

# Dataset and baseline

Snapshot: RIPE repository 124,875 files, APNIC repository 9,538, APNIC member\_repository 41,698. Total 176,111 objects, 287,037,145 bytes, 0 parse errors. Source: \src{results/census/census-report.md}.


\begin{tabblock}
\tabhead{Object counts in the snapshot, by type.}
\label{tab:object-counts}
\begin{center}
\small
\begin{tabular}{@{}lr@{}}
\toprule
Type & Objects \\
\midrule
.cer & 33,013 \\
.crl & 34,123 \\
.mft & 34,123 \\
.roa & 71,760 \\
.asa & 3,092 \\
\midrule
Total & 176,111 \\
\bottomrule
\end{tabular}
\end{center}
\end{tabblock}



RSA-2048 is the signing baseline in this corpus. Three BGPsec router certificates have ECDSA P-256 subject keys; their issuer signatures are still RSA.

# Method

**Correct signing order** (\code{pipeline/tbs_order.py}): build the new to-be-signed bytes (TBSCertificate, TBSCertList, or the DER SET OF signedAttrs), sign them, then insert the signature. For CMS: re-issue the embedded EE certificate, update the message-digest attribute, sign the new signedAttrs. 29 unit tests pass.

**Keys.** One experimental key per original CA key. The key is identified by the original SKI, and CA certificates are linked to their publication point through SIA caRepository.

- **Multi-CA fix** (\code{pipeline/ca_identity.py}, \code{multica_fix.py}): in the snapshot, 195 directories host more than one CA key (422 keys), and 390 CA certificates publish at points outside the snapshot.
- The first pipeline version keyed CAs by directory. That produced 505,037 VRPs in the re-signed trees, 852 fewer than the reference.
- The fix re-signed 1,516 objects per tree from the original bytes (812 CA certificates, 422 CRLs, 266 ROAs, 16 ASPAs) and regenerated 428 manifests (33,711 entries verified, 0 bad). Source: \src{results/pipeline-reports/reports-multica/}.

**Trust anchor.** The RIPE NCC TA is not in the snapshot. We use an experimental TA certificate per algorithm (\code{make_experimental_ta.py}). The TA-issued CRL and manifest are signed with the experimental TA key (\code{crl_tafix.py}, \code{run_tafix.sh}).

Experimental OIDs used in this run: Falcon-512 1.3.9999.3.6.4; ML-DSA-44 1.3.6.1.4.1.2.267.1.6.5; ML-DSA-65 1.3.6.1.4.1.2.267.1.6.7.

Software: liboqs 0.16.0, Python 3.12.3, cryptography 51.0.0. ECDSA uses RFC 6979 deterministic signing [5].

# Semantic equivalence

Reference: rpki-client 9.9 on the unmodified snapshot, fetched over local rsync daemons on an internal Docker network. Result: 71,760 ROAs, 3,092 ASPAs, 505,889 VRPs, 3,092 VAPs, 390 manifests failed parse, 3 BGPsec router certificates. Source: \src{results/validation-ref/rpki-client-9.9/original-rsa/}. Both validators used 2026-12-04 03:00:00 UTC. The custom harness skips the three BGPsec router certificates, so equivalence does not cover router-key output.


\begin{tabblock}
\tabhead{Validated output of the local harness against the rpki-client 9.9 reference. Source: \src{results/validation/compare-all.json}.}
\label{tab:equivalence}
\begin{center}
\small
\begin{tabular}{@{}lrrccc@{}}
\toprule
Tree & VRPs & ASPAs & VRP set $=$ ref. & ASPA map $=$ ref. & VRP/ASPA SHA-256 $=$ ref. \\
\midrule
original-rsa (copy) & 505,889 & 3,092 & yes & yes & yes \\
ECDSA P-256 & 505,889 & 3,092 & yes & yes & yes \\
Falcon-512 & 505,889 & 3,092 & yes & yes & yes \\
ML-DSA-44 & 505,889 & 3,092 & yes & yes & yes \\
ML-DSA-65 & 505,889 & 3,092 & yes & yes & yes \\
\bottomrule
\end{tabular}
\end{center}
\end{tabblock}



The harness reports 390 manifest-missing rejections in each tree. This rejection count is separate from the set-equivalence check on validated payloads.

**Negative tests** (scratch copy of the RIPE part of each re-signed tree; baseline 347,694 VRPs / 2,328 ASPAs):


\begin{tabblock}
\tabhead{Negative tests on the RIPE part of each re-signed tree. The VRP loss is the same for ML-DSA-44 and ML-DSA-65 as for Falcon-512. After restoring all mutations, the output equals the baseline. Source: \src{results/validation/negative-<alg>.json}.}
\label{tab:negative}
\begin{center}
\footnotesize
\setlength{\tabcolsep}{4pt}
\begin{tabular}{@{}R{3.35cm}R{4.55cm}lcc@{}}
\toprule
Case & Expected rejection & Falcon-512 & ML-DSA-44 & ML-DSA-65 \\
\midrule
Corrupted CMS signature & \reason{cms_signature_invalid} & yes (1 VRP lost) & yes & yes \\
Tampered object, stale manifest & \reason{manifest_hash_mismatch} & yes (27 lost) & yes & yes \\
Revoked EE certificate & \reason{ee_cert_revoked} & yes (1 lost) & yes & yes \\
Expired EE certificate & \reason{ee_cert_expired_or_not_yet_valid} & yes (1 lost) & yes & yes \\
ROA prefix outside EE resources & \reason{roa_prefixes_not_in_ee_resources} & yes (40 lost) & yes & yes \\
Child CA resources exceed issuer & \reason{cert_resources_not_contained_in_issuer} & yes (24 lost) & yes & yes \\
EE certificate signed by wrong key & \reason{ee_cert_signature_invalid} & yes (4 lost) & yes & yes \\
\bottomrule
\end{tabular}
\end{center}
\end{tabblock}



**External validator on the ECDSA tree.** rpki-client 9.9 rejects both TA certificates with "RFC 7935: wrong signature algorithm nid 794 (ecdsa-with-SHA256), want sha256WithRSAEncryption" [6]. This is rejection under the current RPKI algorithm profile, not evidence that the object is malformed. Source: \src{results/validation-ref/rpki-client-9.9/ecdsa-p256/time.txt}.

# Sizes

Repository object bytes per type (source: \src{results/analysis/analysis.md}):


\begin{tabblock}
\tabhead{Repository size by object type. Composite rows are models: they concatenate the measured components and ignore up to 2 bytes of ASN.1 length growth per field. No composite objects were serialized.}
\label{tab:sizes}
\begin{center}
\scriptsize
\setlength{\tabcolsep}{3pt}
\begin{tabular}{@{}R{2.85cm}rrrrrrrr@{}}
\toprule
Configuration & .cer & .crl & .mft & .roa & .asa & Total & vs RSA & vs ECDSA \\
\midrule
RSA-2048 (original) & 49,421,235 & 22,192,875 & 74,077,006 & 135,742,178 & 5,603,851 & 287,037,145 & 1.000x & 1.410x \\
ECDSA P-256 & 36,348,701 & 15,601,878 & 54,080,531 & 93,690,079 & 3,791,912 & 203,513,101 & 0.709x & 1.000x \\
Falcon-512 & 82,799,914 & 35,462,980 & 122,090,902 & 236,715,972 & 9,954,666 & 487,024,434 & 1.697x & 2.393x \\
ML-DSA-44 & 155,261,522 & 96,035,047 & 257,385,762 & 521,236,898 & 22,214,075 & 1,052,133,304 & 3.665x & 5.170x \\
ML-DSA-65 & 205,738,399 & 126,370,394 & 339,895,176 & 694,752,581 & 29,690,531 & 1,396,447,081 & 4.865x & 6.862x \\
RSA-2048 + ML-DSA-44 (composite, model) & 172,625,745 & 104,770,535 & 284,069,948 & 577,353,218 & 24,632,019 & 1,163,451,465 & 4.053x & 5.717x \\
ECDSA P-256 + Falcon-512 (composite, model) & 87,289,687 & 37,885,678 & 129,153,966 & 251,569,553 & 10,594,683 & 516,493,567 & 1.799x & 2.538x \\
Falcon-512 + ML-DSA-44 (composite, model) & 206,499,625 & 118,387,092 & 332,698,058 & 679,618,692 & 29,038,490 & 1,366,241,957 & 4.760x & 6.713x \\
\bottomrule
\end{tabular}
\end{center}
\end{tabblock}



RRDP snapshot.xml (source: \src{results/rrdp/*.json}):


\begin{tabblock}
\tabhead{RRDP \texttt{snapshot.xml} size, uncompressed and after \texttt{gzip -6}.}
\label{tab:rrdp}
\begin{center}
\small
\begin{tabular}{@{}lrr@{}}
\toprule
Tree & snapshot.xml & gzip -6 \\
\midrule
RSA-2048 & 406,479,986 & 176,059,743 \\
ECDSA P-256 & 295,174,758 & 93,202,308 \\
Falcon-512 & 673,185,810 & 390,010,250 \\
ML-DSA-44 & 1,426,692,538 & 966,134,408 \\
ML-DSA-65 & 1,885,768,114 & 1,317,181,435 \\
\bottomrule
\end{tabular}
\end{center}
\end{tabblock}



# Merkle batching and the ETH comparison

ETH configuration: SLH-DSA-128s signatures (7,856 B) and a 32 B key at the trust anchor, and batches of 64 for ROA, MFT and ASPA. This is a model over measured components (source: \src{results/analysis/analysis.md}).


\begin{tabblock}
\tabhead{Plain and batch-64 repository size ratios versus RSA-2048 plain, under the ETH configuration (SLH-DSA-128s trust-anchor signatures, except the RSA-2048 root row).}
\label{tab:merkle}
\begin{center}
\small
\begin{tabular}{@{}lrr@{}}
\toprule
Configuration & Plain vs RSA plain & Batch-64 vs RSA plain \\
\midrule
RSA-2048 root, RSA-2048 & 1.000x & 0.770x \\
SLH-DSA-128s root, ECDSA P-256 & 0.709x & 0.675x \\
SLH-DSA-128s root, Falcon-512 & 1.697x & 0.973x \\
SLH-DSA-128s root, ML-DSA-44 & 3.666x & 1.653x \\
SLH-DSA-128s root, ML-DSA-65 & 4.865x & 2.040x \\
SLH-DSA-128s root, RSA + ML-DSA-44 & 4.053x & 1.774x \\
SLH-DSA-128s root, ECDSA + Falcon-512 & 1.800x & 1.005x \\
SLH-DSA-128s root, Falcon-512 + ML-DSA-44 & 4.760x & 1.987x \\
\bottomrule
\end{tabular}
\end{center}
\end{tabblock}



Batch-size sweep (8, 16, 32, 64, 128, whole CA): the ratios barely change. For ML-DSA-44, for example, they range from 1.653x to 1.673x.

Comparison with ETH HotNets '26 (source: \src{results/related-work/eth-batching-comparison.md}; sources: the ETH HotNets '26 paper and the revised ETH demo, not included in this repository):


\begin{tabblock}
\tabhead{Plain and batch-64 size ratios versus RSA, from ETH Table~2, the revised ETH demo (29 October 2026), and this work. ``Ours (ROA+MFT+ASPA)'' follows the paper's footnote~5. ``Ours (ROA+ASPA)'' follows the revised demo definition.}
\label{tab:eth}
\begin{center}
\scriptsize
\setlength{\tabcolsep}{2.6pt}
\begin{tabular}{@{}lcccccc@{}}
\toprule
 & \multicolumn{3}{c}{Plain} & \multicolumn{3}{c}{Batch-64} \\
\cmidrule(lr){2-4}\cmidrule(lr){5-7}
 & ETH Table 2 & ETH demo & Ours & ETH Table 2 & ETH demo & \shortstack{Ours\\(ROA+MFT+ASPA)} \\
\midrule
Falcon-512 & 1.62/0.97 = 1.67x & 1.622/0.965 = 1.681x & 1.697x & 0.81/0.97 = 0.84x & 0.958/0.965 = 0.992x & 0.973x \\
ML-DSA-44 & 3.43/0.97 = 3.54x & 3.404/0.965 = 3.526x & 3.666x & 1.02/0.97 = 1.05x & 1.446/0.965 = 1.498x & 1.653x \\
\bottomrule
\end{tabular}
\end{center}
\tabnote{Under the revised ETH definition (ROA+ASPA only) our batch-64 ratios are 1.212x (Falcon-512) and 2.324x (ML-DSA-44).}
\end{tabblock}



The plain (unbatched) ratios agree closely across all three sources. The batch-64 ratios do not, and the definition of batching differs between the two ETH sources:

- The paper's footnote 5 says "batches of 64 objects for ROAs, manifests, and ASPAs".
- The revised demo model says: "ROAs and ASPAs are grouped per CA into trees of at most N objects \ldots Manifests, CRLs and certificates stay individually signed." The demo also notes that "batching saves less" than its first version, because most CAs publish only a handful of ROAs (median 2).

Applying the revised ETH definition (ROA + ASPA only) to our corpus makes our batched ratios larger (ML-DSA-44 2.324x), not closer to ETH. Our ROA/ASPA publication-point directories are small: 27,777 directories, median 1, mean 2.69 objects; 82.5\% have at most 2. ETH's revised data reports 7.73 objects per Merkle tree on average.

The batched gap is therefore consistent with a difference in corpus composition (RIPE NCC + APNIC, 176,111 objects, versus ETH's global corpus of 547,129 objects in the paper and 540,613 in the demo). This is not proven, because ETH's exact grouping and per-batch key accounting are not published in full. We therefore report our batching results only as our own model and make no comparative claim about ETH's batched values.

# Cryptographic and relying-party cost

Single-thread micro-benchmark, median of 1,000 iterations, CPU affinity core 7 (source: \src{results/benchmarks/bench-ops-single-thread.json}):


\begin{tabblock}
\tabhead{Single-thread sign and verify times (median of 1,000 iterations) and signature sizes.}
\label{tab:bench}
\begin{center}
\small
\begin{tabular}{@{}lrrr@{}}
\toprule
Algorithm & Sign ($\mu$s) & Verify ($\mu$s) & Signature bytes \\
\midrule
RSA-2048 & 431.6 & 19.3 & 256 \\
ECDSA P-256 & 29.7 & 54.5 & 70 \\
Falcon-512 & 187.9 & 39.9 & 649--664 \\
ML-DSA-44 & 56.4 & 24.3 & 2,420 \\
ML-DSA-65 & 86.6 & 37.1 & 3,309 \\
\bottomrule
\end{tabular}
\end{center}
\end{tabblock}



Full-tree validation with the harness, single-threaded Python (source: \src{results/validation/<tree>.json}):


\begin{tabblock}
\tabhead{Full-tree validation cost of the local harness (single-threaded Python).}
\label{tab:rp}
\begin{center}
\small
\begin{tabular}{@{}lrr@{}}
\toprule
Tree & Wall s & Peak RSS (MB) \\
\midrule
RSA-2048 & 226.6 & 411.0 \\
ECDSA P-256 & 231.1 & 390.6 \\
Falcon-512 & 225.4 & 506.2 \\
ML-DSA-44 & 224.6 & 645.6 \\
ML-DSA-65 & 228.3 & 739.8 \\
\bottomrule
\end{tabular}
\end{center}
\end{tabblock}



The wall time is dominated by Python parsing, so it does not separate the algorithms. Peak memory grows with object size. For comparison, rpki-client 9.9 on the original snapshot took 323.5 s wall and 515 MB peak RSS.

# BGPsec (RFC 8205)



10,000 AS paths sampled from the Route Views 2 RIB rib.20261203.0000 (18,673,121 eligible paths; sample seed 20261203), mean 3.934 signed hops (source: \src{results/bgpsec/bgpsec-rfc8205-results.json}) [7]:

We reservoir-sample eligible IPv4 and IPv6 MRT TABLE_DUMP_V2 entries, excluding missing or empty AS paths and paths containing an AS_SET. Consecutive repetitions of the same AS are encoded as a single secure-path segment with a prepend count.


\begin{tabblock}
\tabhead{BGPsec (RFC 8205) update sizes on 10,000 sampled AS paths.}
\label{tab:bgpsec}
\begin{center}
\small
\begin{tabular}{@{}lrrrr@{}}
\toprule
Algorithm & Verify failures & Negative tests rejected & Median update bytes & Share $>$ 4 KiB \\
\midrule
ECDSA P-256 & 0 & 200/200 & 466 & 0.0\% \\
Falcon-512 & 0 & 200/200 & 2,802 & 6.55\% \\
ML-DSA-44 & 0 & 200/200 & 9,859 & 99.99\% \\
ML-DSA-65 & 0 & 200/200 & 13,415 & 99.99\% \\
\bottomrule
\end{tabular}
\end{center}
\end{tabblock}



In the sampled paths, no configuration exceeded 65,535 bytes. The sample maxima were 1,514 bytes for ECDSA P-256, 6,892 for Falcon-512, 24,547 for ML-DSA-44, and 33,437 for ML-DSA-65. The 4 KiB column reports pressure on the default BGP message limit; extended UPDATE messages can use up to 65,535 bytes when supported by the receiving peer (RFC 8654 [8]). This is a message-size experiment, not a deployment-readiness test.

# Limitations

- **Test-only validation.** The validation harness is our own code. It reproduces rpki-client 9.9 for VRP and ASPA payloads on the unmodified snapshot, but it is not an independent second implementation. A passing result shows internal consistency for this encoding. It does not show interoperability with production RPKI validators. rpki-client 9.9 itself rejects the ECDSA P-256 TA certificates under RFC 7935 (Section 4). The PQ OIDs used here are experimental. The standardized ML-DSA encodings for PKIX and CMS (RFC 9881 [9] and RFC 9882 [10]) are distinct from adoption in an RPKI algorithm profile. This leaves open the independent-interoperability gap named by draft-yoshikawa-sidrops-pqc-rpki-03 [3].
- **Trust anchors.** The original RSA reference uses the production RIPE NCC trust-anchor certificate, obtained separately from the repository snapshot. Each reconstructed tree uses a generated trust anchor with an experimental key.
- **Scope.** The corpus is RIPE NCC + APNIC only (176,111 objects, snapshot 2026-12-04). Results for the global RPKI, including the other RIRs, may differ, in particular for batching, which depends on how many objects each CA publishes.
- **Models, not objects.** Composite (hybrid) signatures and Merkle batching are size models computed from measured per-object components. No composite or batched objects were serialized or validated. The batching comparison with ETH HotNets '26 is unresolved for batched values (Section 6).
- **Negative tests** run on a scratch copy of the RIPE part of each tree only (baseline 347,694 VRPs), not on the full corpus.
- **Performance.** Single-thread micro-benchmarks are in Python through liboqs-python. The full-tree harness wall time is dominated by Python parsing and does not separate the algorithms. Only peak memory is informative there.
- **Not measured.** CA key rollover, RRDP deltas and notification, HSM support, and long-running RP memory (open items in draft-yoshikawa-sidrops-pqc-rpki-03, Appendix A.7) [3].

# Reproducibility

The exact 4 December 2026 RPKI inputs are not included. The checksum manifest identifies the frozen corpus and verifies a copy; it does not recover the objects. A fresh rsync capture is a different dataset and cannot serve as an exact reproduction of the reported values. The workflow requires a separate Docker volume restored from the frozen snapshot and the Route Views RIB identified in the repository instructions. It regenerates the RSA reference before comparing any reconstructed payload sets. The reproducibility entry point checks the frozen input and gates the run on reference payload counts, hashes, set equality, and the RIPE negative tests. The experimental keystore is not included. The reproduced payload sets are the comparison target. Fresh experimental keys and variable signatures can change individual object bytes and size totals slightly; wall-clock timings are machine-dependent.

On 4 December 2026, a rerun from a fresh checkout and the verified frozen snapshot reproduced the VRP and ASPA sets for all five configurations against a newly computed RSA reference. The run resumed at manifest regeneration after a logging check in the driver was corrected.

# Conclusion

For this RIPE NCC and APNIC snapshot, reconstructing multi-CA publication points with the original CA key identities preserved the VRP and ASPA outputs in the experimental validator. For all three post-quantum configurations, the compressed RRDP full snapshot grew more relative to RSA than the raw object footprint did. These results quantify two costs for a fixed corpus; they do not establish production interoperability, traffic during normal incremental operation, or global RPKI costs. The hybrid and Merkle results remain models, and the difference from the ETH batching estimates is unresolved. Verification using an independent implementation is the next step for the experimental encodings.

# References {-}

\begingroup
\raggedright
\setlength{\parindent}{0pt}
\setlength{\parskip}{0.45em}
\small

[1] S. Moes, ``Real-World Measurements of NIST Post-Quantum Signatures in RPKI (December 2025),'' 2025. \url{https://github.com/daemon-tech/post-quantum-rpki}

[2] W. Li, Y. Li and T. Chung, ``pqRPKI: A Practical RPKI Architecture for the Post-Quantum Era,'' arXiv:2603.06968, 2026.

[3] T. Yoshikawa and L. Velvindron, ``Post-Quantum Signature Experiments and Migration Considerations for the Resource Public Key Infrastructure (RPKI),'' Internet-Draft draft-yoshikawa-sidrops-pqc-rpki-03, IETF, 1 November 2026, work in progress.

[4] M. Pioppini, Y.-M. Lin, J. Kwon and A. Perrig, ``Routing Security in the Post-Quantum Future,'' in \textit{Proceedings of the ACM Workshop on Hot Topics in Networks (HotNets)}, 2026. \url{https://netsec.ethz.ch/publications/papers/2026_hotnets_routing.pdf}

[5] T. Pornin, ``Deterministic Usage of the Digital Signature Algorithm (DSA) and Elliptic Curve Digital Signature Algorithm (ECDSA),'' RFC 6979, August 2013.

[6] G. Huston and G. Michaelson, ``The Profile for Algorithms and Key Sizes for Use in the Resource Public Key Infrastructure,'' RFC 7935, August 2016.

[7] M. Lepinski, Ed., and K. Sriram, Ed., ``BGPsec Protocol Specification,'' RFC 8205, September 2017.

[8] IETF, Extended Message Support for BGP, RFC 8654. \url{https://www.rfc-editor.org/rfc/rfc8654}

[9] IETF, ML-DSA Algorithm Identifiers for PKIX, RFC 9881. \url{https://www.rfc-editor.org/rfc/rfc9881}

[10] IETF, ML-DSA in the Cryptographic Message Syntax, RFC 9882. \url{https://www.rfc-editor.org/rfc/rfc9882}

\endgroup
