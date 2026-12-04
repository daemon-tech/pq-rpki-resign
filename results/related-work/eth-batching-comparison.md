# ETH HotNets '26 batching definition: checked 2026-12-04 ~08:05 (Europe/Berlin)

Sources (downloaded to related-work\ on E: where noted):
- Paper PDF https://netsec.ethz.ch/publications/papers/2026_hotnets_routing.pdf (related-work\eth-hotnets26.pdf)
- Demo "RPKI Cost Explorer" https://pq-routing.netsec.ethz.ch/rpki/ (+ assets/data.js, the revised cost matrix)

## Paper (Table 2 and footnote 5)
- Footnote 5: rpki-client 9.8 snapshot 13 July 2026, 547,129 objects, "using batches of 64 objects for ROAs, manifests, and ASPAs".
- Sec. 5.1.2 (composites): shared content and Merkle proofs counted once; "certificates and CRLs remain unbatched".
- Table 2 Repository (GiB) plain / batch: RSA 0.97/0.73; SLH root + Falcon 1.62/0.81; SLH root + ML-DSA-44 3.43/1.02;
  SLH root + SLH 7.84/1.53; SLH root + RSA+ML-DSA-44 3.79/1.06; SLH root + Falcon+ML-DSA-44 4.45/1.14.

## Demo (revised cost model, "Numbers revised on 29 Oct 2026 after a review of the cost model")
- Text: "Batching saves less. A Merkle tree can only hold objects signed by the same CA, and most CAs publish only a
  handful of ROAs (median: 2) ... SLH-DSA root + ML-DSA-44 with batching needs [revised value], not 1.02 GiB.
  Manifests and CRLs are re-issued every day, so they stay individually signed."
- Model: "With batching, ROAs and ASPAs are grouped per CA into trees of at most N objects; each object carries a
  Merkle path of ceil(log2(tree size)) SHA-256 hashes, and each tree one signature and key. Manifests, CRLs and
  certificates stay individually signed."
- data.js rpki.objects = 540,613. SLH root, GiB (ratio vs RSA plain 0.965):
  RSA 0.965 / 0.767 (1.000 / 0.794); Falcon-512 1.622 / 0.958 (1.681 / 0.992); ML-DSA-44 3.404 / 1.446 (3.526 / 1.498).
  Objects per Merkle tree on average (tree field, N=64): 7.73.

## Our corpus (analysis\merkle-eth-revised-compare.json)
Ratios vs our RSA plain (287,037,145 B):
| config | plain | our model b64 (ROA+MFT+ASPA) | ETH-revised def. b64 (ROA+ASPA only) | + one EE key per tree |
|---|---|---|---|---|
| RSA-2048 | 1.000 | 0.770 | 0.848 | 0.874 |
| Falcon-512 | 1.697 | 0.973 | 1.212 | 1.299 |
| ML-DSA-44 | 3.665 | 1.653 | 2.324 | 2.452 |
| ML-DSA-65 | 4.865 | 2.040 | 2.980 | 3.170 |
Our ROA+ASPA per publication-point directory: 27,777 dirs, median 1, mean 2.69; 82.5 % of dirs have <= 2.

## Conclusion
Neither ETH version is reproduced on our corpus. Applying the revised ETH definition (ROA+ASPA only) to our corpus
makes the gap larger, not smaller. Plain (unbatched) ratios agree well (ours Falcon 1.697 / ML-DSA-44 3.665 vs
revised ETH 1.681 / 3.526). The batched gap is consistent with a corpus difference: ETH's global corpus has larger
per-CA batches (avg 7.73 objects per tree) than RIPE+APNIC here (median 1 object per dir). Not proven: ETH's exact
grouping (per CA vs per directory) and per-batch key accounting are not published in full.
=> Paper: report our own batching results as a model; no comparative claim against ETH Table 2 for batched values.
