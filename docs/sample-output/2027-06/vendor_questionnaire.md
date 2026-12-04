# Vendor PQC questionnaire: Nile Example Bank

Send one section to each vendor. Answers go back into the inventory under `vendors:` (field in brackets); mark `verified: yes` only after checking the evidence (release notes, your own test, the module's validation certificate). The same questions are in `vendor_questionnaire.xlsx`, one sheet per vendor.

Contract clauses we ask for:

1. PQC support (hybrid ML-KEM for key establishment, ML-DSA for signatures) by an agreed date
2. Algorithms and parameters changeable by configuration, without a new product version (crypto-agility)
3. A CycloneDX CBOM delivered with each release
4. Notification of cryptographic vulnerabilities and a fix or workaround within agreed days

## Example Payments Vendor

Systems: swift-gateway · our deadline: 2029-12-31 · current rating: high

| # | Question | Field | Known answer |
|---|---|---|---|
| 1 | Do you have a published post-quantum cryptography (PQC) roadmap for the product(s) we use? | `pqc_roadmap` | yes |
| 2 | When is PQC (hybrid ML-KEM key establishment, ML-DSA or SLH-DSA/LMS signatures) generally available? (YYYY-MM) | `pqc_available` | 2030-06-01 |
| 3 | Which algorithms and parameter sets (e.g. X25519MLKEM768, ML-KEM-768/1024, ML-DSA-65/87, SLH-DSA, LMS/XMSS)? | `notes` |   |
| 4 | Which product version / firmware contains it? Link to the release notes. | `verified (evidence)` |   |
| 5 | Which crypto module (library, HSM, firmware) implements it, and what is its validation status (FIPS 140-3 / CMVP certificate number covering ML-KEM / ML-DSA)? | `verified (evidence)` |   |
| 6 | Can algorithms and parameters be changed by configuration, without a new product version? | `agility_commitment` | no |
| 7 | Will you commit in the contract to the clauses listed below? | `agility_commitment` | no |
| 8 | Do you deliver a CycloneDX CBOM with each release? | `notes` |   |
| 9 | Is hybrid mode supported, and can classical-only algorithms be disabled once all peers support PQC? | `notes` |   |
| 10 | What performance and size impact did you measure (handshake time, certificate / packet size, throughput)? | `notes` |   |
| 11 | Until when is the version we run supported? (YYYY-MM-DD) | `support_until` |   |
| 12 | Who is our contact for cryptography and PQC questions? | `contact` |   |

## Example Networks

Systems: branch-vpn · our deadline: 2031-12-31 · current rating: medium

| # | Question | Field | Known answer |
|---|---|---|---|
| 1 | Do you have a published post-quantum cryptography (PQC) roadmap for the product(s) we use? | `pqc_roadmap` | yes |
| 2 | When is PQC (hybrid ML-KEM key establishment, ML-DSA or SLH-DSA/LMS signatures) generally available? (YYYY-MM) | `pqc_available` | 2028-06-01 |
| 3 | Which algorithms and parameter sets (e.g. X25519MLKEM768, ML-KEM-768/1024, ML-DSA-65/87, SLH-DSA, LMS/XMSS)? | `notes` |   |
| 4 | Which product version / firmware contains it? Link to the release notes. | `verified (evidence)` |   |
| 5 | Which crypto module (library, HSM, firmware) implements it, and what is its validation status (FIPS 140-3 / CMVP certificate number covering ML-KEM / ML-DSA)? | `verified (evidence)` |   |
| 6 | Can algorithms and parameters be changed by configuration, without a new product version? | `agility_commitment` | no |
| 7 | Will you commit in the contract to the clauses listed below? | `agility_commitment` | no |
| 8 | Do you deliver a CycloneDX CBOM with each release? | `notes` |   |
| 9 | Is hybrid mode supported, and can classical-only algorithms be disabled once all peers support PQC? | `notes` |   |
| 10 | What performance and size impact did you measure (handshake time, certificate / packet size, throughput)? | `notes` |   |
| 11 | Until when is the version we run supported? (YYYY-MM-DD) | `support_until` | 2029-06-30 |
| 12 | Who is our contact for cryptography and PQC questions? | `contact` |   |

## Example SaaS

Systems: hr-saas · our deadline: 2031-12-31 · current rating: low

| # | Question | Field | Known answer |
|---|---|---|---|
| 1 | Do you have a published post-quantum cryptography (PQC) roadmap for the product(s) we use? | `pqc_roadmap` | yes |
| 2 | When is PQC (hybrid ML-KEM key establishment, ML-DSA or SLH-DSA/LMS signatures) generally available? (YYYY-MM) | `pqc_available` | 2027-03-01 |
| 3 | Which algorithms and parameter sets (e.g. X25519MLKEM768, ML-KEM-768/1024, ML-DSA-65/87, SLH-DSA, LMS/XMSS)? | `notes` |   |
| 4 | Which product version / firmware contains it? Link to the release notes. | `verified (evidence)` |   |
| 5 | Which crypto module (library, HSM, firmware) implements it, and what is its validation status (FIPS 140-3 / CMVP certificate number covering ML-KEM / ML-DSA)? | `verified (evidence)` |   |
| 6 | Can algorithms and parameters be changed by configuration, without a new product version? | `agility_commitment` | yes |
| 7 | Will you commit in the contract to the clauses listed below? | `agility_commitment` | yes |
| 8 | Do you deliver a CycloneDX CBOM with each release? | `notes` |   |
| 9 | Is hybrid mode supported, and can classical-only algorithms be disabled once all peers support PQC? | `notes` |   |
| 10 | What performance and size impact did you measure (handshake time, certificate / packet size, throughput)? | `notes` |   |
| 11 | Until when is the version we run supported? (YYYY-MM-DD) | `support_until` |   |
| 12 | Who is our contact for cryptography and PQC questions? | `contact` |   |
