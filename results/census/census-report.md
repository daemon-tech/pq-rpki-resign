# RPKI Census Report

Snapshot time: rsync completed 2026-12-04 02:18 (Europe/Berlin); RIPE repo + APNIC repository + APNIC member_repository
Newest file mtime (from census-walk.json): 2026-12-04T00:55:08Z

## Objects

| Scope | Name | Objects | Bytes |
| --- | --- | --- | --- |
| All |  | 176111 | 287037145 |
| Extension | .asa | 3092 | 5603851 |
| Extension | .cer | 33013 | 49421235 |
| Extension | .crl | 34123 | 22192875 |
| Extension | .mft | 34123 | 74077006 |
| Extension | .roa | 71760 | 135742178 |
| Source | apnic | 9538 | 16034357 |
| Source | apnic-member | 41698 | 68558831 |
| Source | ripe | 124875 | 202443957 |

## Extension by source

| Extension | Source | Objects | Bytes |
| --- | --- | --- | --- |
| .asa | apnic-member | 764 | 1416666 |
| .asa | ripe | 2328 | 4187185 |
| .cer | apnic | 9524 | 15317923 |
| .cer | ripe | 23489 | 34103312 |
| .crl | apnic | 7 | 36177 |
| .crl | apnic-member | 10923 | 6654507 |
| .crl | ripe | 23193 | 15502191 |
| .mft | apnic | 7 | 680257 |
| .mft | apnic-member | 10923 | 23166835 |
| .mft | ripe | 23193 | 50229914 |
| .roa | apnic-member | 19088 | 37320823 |
| .roa | ripe | 52672 | 98421355 |

## Algorithm histograms

### Certificate signature and SPKI key

| sig_alg_oid | sig_alg | spki_alg_oid | spki_alg | key_bits | curve | count |
| --- | --- | --- | --- | --- | --- | --- |
| 1.2.840.113549.1.1.11 | sha256WithRSAEncryption | 1.2.840.10045.2.1 | id-ecPublicKey | 256 | P-256 | 3 |
| 1.2.840.113549.1.1.11 | sha256WithRSAEncryption | 1.2.840.113549.1.1.1 | rsaEncryption | 2048 | None | 33010 |

### CRL signature algorithm

| sig_alg_oid | sig_alg | count |
| --- | --- | --- |
| 1.2.840.113549.1.1.11 | sha256WithRSAEncryption | 34123 |

### CMS signer signature algorithm

| sig_alg_oid | sig_alg | count |
| --- | --- | --- |
| 1.2.840.113549.1.1.1 | 1.2.840.113549.1.1.1 | 30782 |
| 1.2.840.113549.1.1.11 | sha256WithRSAEncryption | 78193 |

### CMS signer digest algorithm

| digest_alg_oid | count |
| --- | --- |
| 2.16.840.1.101.3.4.2.1 | 108975 |

### CMS eContent kind

| econtent_kind | count |
| --- | --- |
| aspa | 3092 |
| manifest | 34123 |
| roa | 71760 |

### Embedded EE certificate signature and SPKI key

| sig_alg_oid | sig_alg | spki_alg_oid | spki_alg | key_bits | curve | count |
| --- | --- | --- | --- | --- | --- | --- |
| 1.2.840.113549.1.1.11 | sha256WithRSAEncryption | 1.2.840.113549.1.1.1 | rsaEncryption | 2048 | None | 108975 |

## Errors and verdict

Parse errors: 0 (up to five examples are listed in census.json).

Baseline signature/key count: 33010 of 33013 .cer objects (100.0%). ECDSA-with-SHA256 objects: 0.
ECDSA-with-SHA256 present: no.
RSA-2048 is confirmed as the deployed baseline.
Exceptions: 3 .cer object(s) carry an ECDSA P-256 subject public key but are signed with sha256WithRSAEncryption (all BGPsec router certificates).
