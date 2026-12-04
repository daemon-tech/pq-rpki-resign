# Related-work verification log (primary sources checked 2026-12-04)

## ETH Zurich HotNets '26 - "Routing Security in the Post-Quantum Future"
Source: https://netsec.ethz.ch/publications/papers/2026_hotnets_routing.pdf (Pioppini, Lin, Kwon, Perrig)
Table 2 "Estimated RPKI repository size and per-validator cryptographic verification time with and without Merkle Tree Batching", Repository (GiB) Plain / Batch:
- RSA-2048 root, RSA-2048 non-root: 0.97 / 0.73 (verify 17.5 s / 2.6 s)
- SLH-DSA-128s root, RSA-2048: 0.97 / 0.73
- SLH-DSA-128s root, Falcon-512: 1.62 / 0.81 (15.6 / 2.4 s)
- SLH-DSA-128s root, ML-DSA-44: 3.43 / 1.02 (32.6 / 4.4 s)
- SLH-DSA-128s root, SLH-DSA-128s: 7.84 / 1.53
- SLH-DSA-128s root, RSA-2048 + ML-DSA-44: 3.79 / 1.06
- SLH-DSA-128s root, Falcon-512 + ML-DSA-44: 4.45 / 1.14
Footnote 5: rpki-client 9.8 snapshot 13 July 2026, 547,129 objects; batches of 64 objects for ROAs, manifests, ASPAs.
Ratios vs RSA-2048 plain (0.97): ML-DSA-44 plain 3.54x; ML-DSA-44 batched 1.05x. The "~1.51x with Merkle batching" figure quoted earlier was NOT found in the paper.
BGPsec: "Falcon-512 signatures already push messages with more than five hops (5.3 % of paths) past the default 4 KiB message size limit"; 18.16 million AS paths, Route Views 2 snapshot 13 July 2026.
Demo site https://pq-routing.netsec.ethz.ch/ : "Numbers revised on 29 Oct 2026 after a review of the cost model"; says 541k validated objects.

## pqRPKI - arXiv 2603.06968v1 (07 Mar 2026), Weitong Li, Yuze Li, Taejoong Chung (Virginia Tech)
Source: https://arxiv.org/html/2603.06968
Verified: 7-day dataset, global RPKI captured every 20 min, Aug 6-13 2025; 64 publication points (5 RIRs + 59 delegated CAs); 465,646 to 470,303 objects.
Last day mix: 319,186 ROAs, 49,263 manifests, 49,262 CRLs, 47,739 certificates; average footprint 853.2 MB.
Reported: pqRPKI repository 546.8 MB avg (65.5%/83.1% smaller than Falcon/ML-DSA); full-cycle validation 102.7 s; dual-stack +3.4%.
Architecture: multi-layer Merkle Tree Ladder with leaf index and auth path moved into the Manifest (differs from per-object inclusion proofs).

## draft-yoshikawa-sidrops-pqc-rpki-03 (Tomoki Yoshikawa, Loganaden Velvindron; 18 Nov 2026, SIDROPS call for adoption)
Source: https://www.ietf.org/archive/id/draft-yoshikawa-sidrops-pqc-rpki-03.txt
Informational; experiments RSA, ML-DSA-65, composite; Parallel Publication and Mixed Tree.
Open work (sec. 12 area / A.7):
- Independent RFC 6492 provisioning interoperability with Composite CSRs/PoP, BGPsec router certs, composite ASPA/RSC/TAK.
- Independent cryptographic interoperability and a second RP implementation capable of producing CCR output.
- Re-signing of a multi-CA corpus modeled on the public RPKI and production-network RRDP, rsync, and Erik measurements.
- HSM support, long-running RP resource use, additional candidate suites.
- A.7: CA key rollover, publication cycle, full validation across configurations over multi-CA corpus; RRDP full transfer/snapshot fallback/compression; long-running validator memory; HSM.
Highest-priority gaps: independent cryptographic interoperability and validation over a multi-CA corpus modeled on the public RPKI that can be re-signed under each evaluated configuration.

Wording rule for our paper: "reconstructed experimental hierarchy derived from production RPKI data"; no "first real-data" claim.