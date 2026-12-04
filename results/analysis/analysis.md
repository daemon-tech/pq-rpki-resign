# Repository size per configuration (measured per-object components)

| Configuration | .cer | .crl | .mft | .roa | .asa | Total bytes | vs RSA | vs ECDSA |
|---|---|---|---|---|---|---|---|---|
| RSA-2048 (original) | 49421235 | 22192875 | 74077006 | 135742178 | 5603851 | 287037145 | 1.000x | 1.410x |
| ECDSA P-256 | 36348701 | 15601878 | 54080531 | 93690079 | 3791912 | 203513101 | 0.709x | 1.000x |
| Falcon-512 | 82799914 | 35462980 | 122090902 | 236715972 | 9954666 | 487024434 | 1.697x | 2.393x |
| ML-DSA-44 | 155261522 | 96035047 | 257385762 | 521236898 | 22214075 | 1052133304 | 3.665x | 5.170x |
| ML-DSA-65 | 205738399 | 126370394 | 339895176 | 694752581 | 29690531 | 1396447081 | 4.865x | 6.862x |
| RSA-2048 + ML-DSA-44 (composite) | 172625745 | 104770535 | 284069948 | 577353218 | 24632019 | 1163451465 | 4.053x | 5.717x |
| ECDSA P-256 + Falcon-512 (composite) | 87289687 | 37885678 | 129153966 | 251569553 | 10594683 | 516493567 | 1.799x | 2.538x |
| Falcon-512 + ML-DSA-44 (composite) | 206499625 | 118387092 | 332698058 | 679618692 | 29038490 | 1366241957 | 4.760x | 6.713x |

## Per-object-type ratio vs RSA-2048 original

| Configuration | .cer | .crl | .mft | .roa | .asa |
|---|---|---|---|---|---|
| RSA-2048 (original) | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 |
| ECDSA P-256 | 0.735 | 0.703 | 0.730 | 0.690 | 0.677 |
| Falcon-512 | 1.675 | 1.598 | 1.648 | 1.744 | 1.776 |
| ML-DSA-44 | 3.142 | 4.327 | 3.475 | 3.840 | 3.964 |
| ML-DSA-65 | 4.163 | 5.694 | 4.588 | 5.118 | 5.298 |
| RSA-2048 + ML-DSA-44 (composite) | 3.493 | 4.721 | 3.835 | 4.253 | 4.396 |
| ECDSA P-256 + Falcon-512 (composite) | 1.766 | 1.707 | 1.744 | 1.853 | 1.891 |
| Falcon-512 + ML-DSA-44 (composite) | 4.178 | 5.334 | 4.491 | 5.007 | 5.182 |

## ETH HotNets'26 configuration (SLH-DSA-128s trust-anchor signatures, batch 64 for ROA/MFT/ASPA)

| Configuration | Plain bytes | Plain vs RSA plain | Batch-64 bytes | Batch-64 vs RSA plain | batches | root sig bytes |
|---|---|---|---|---|---|---|
| RSA-2048 root, RSA-2048 (original) | 287037145 | 1.000x | 220953703 | 0.770x | 34004 | 256 |
| SLH-DSA-128s root, ECDSA P-256 | 203567565 | 0.709x | 193839600 | 0.675x | 34004 | 71 |
| SLH-DSA-128s root, Falcon-512 | 487073974 | 1.697x | 279243675 | 0.973x | 34004 | 655 |
| SLH-DSA-128s root, ML-DSA-44 | 1052170076 | 3.666x | 474464668 | 1.653x | 34004 | 2420 |
| SLH-DSA-128s root, ML-DSA-65 | 1396476990 | 4.865x | 585501366 | 2.040x | 34004 | 3309 |
| SLH-DSA-128s root, RSA-2048 + ML-DSA-44 (composite) | 1163486175 | 4.053x | 509267853 | 1.774x | 34004 | 2676 |
| SLH-DSA-128s root, ECDSA P-256 + Falcon-512 (composite) | 516542547 | 1.800x | 288570011 | 1.005x | 34004 | 726 |
| SLH-DSA-128s root, Falcon-512 + ML-DSA-44 (composite) | 1366273245 | 4.760x | 570323266 | 1.987x | 34004 | 3075 |

## Merkle batch-size sweep (no SLH root): total bytes and ratio vs RSA-2048 plain

| Configuration | 8 | 16 | 32 | 64 | 128 | whole-ca |
|---|---|---|---|---|---|---|
| RSA-2048 (original) | 0.764x | 0.766x | 0.768x | 0.770x | 0.771x | 0.774x |
| ECDSA P-256 | 0.668x | 0.670x | 0.673x | 0.675x | 0.677x | 0.680x |
| Falcon-512 | 0.972x | 0.970x | 0.971x | 0.973x | 0.974x | 0.977x |
| ML-DSA-44 | 1.673x | 1.658x | 1.654x | 1.653x | 1.653x | 1.656x |
| ML-DSA-65 | 2.070x | 2.049x | 2.041x | 2.040x | 2.040x | 2.042x |
| RSA-2048 + ML-DSA-44 (composite) | 1.797x | 1.780x | 1.775x | 1.774x | 1.775x | 1.777x |
| ECDSA P-256 + Falcon-512 (composite) | 1.005x | 1.003x | 1.004x | 1.005x | 1.007x | 1.009x |
| Falcon-512 + ML-DSA-44 (composite) | 2.015x | 1.995x | 1.988x | 1.987x | 1.987x | 1.989x |

## Crypto-only verification cost per full validation (single core, median verify time x signature count)

| Configuration | signatures | plain seconds | batch-64 signatures | batch-64 seconds |
|---|---|---|---|---|
| RSA-2048 (original) | 285086 | 5.50 | 101140 | 1.95 |
| ECDSA P-256 | 285086 | 15.54 | 101140 | 5.51 |
| Falcon-512 | 285086 | 11.37 | 101140 | 4.04 |
| ML-DSA-44 | 285086 | 6.93 | 101140 | 2.46 |
| ML-DSA-65 | 285086 | 10.58 | 101140 | 3.75 |
| RSA-2048 + ML-DSA-44 (composite) | 285086 | 12.43 | 101140 | 4.41 |
| ECDSA P-256 + Falcon-512 (composite) | 285086 | 26.91 | 101140 | 9.55 |
| Falcon-512 + ML-DSA-44 (composite) | 285086 | 18.30 | 101140 | 6.49 |
