# PQC readiness summary: Nile Example Bank

Assessment date: 2027-06-03

| Metric | Value |
|---|---|
| Quantum readiness (components) | **69.4%** |
| Quantum risk removed | 25.5% |
| Systems fully quantum-ready | 10.0% |
| Systems at harvest-now-decrypt-later risk | 2 |
| Total risk score | 574.7 |

## Executive summary

_Deterministic summary._

Nile Example Bank is 69.4% quantum-ready across 36 crypto components in 10 systems, with 25.5% of the quantum risk already removed. 2 system(s) carry data that must stay secret beyond the time left to migrate (Mosca's inequality): traffic recorded today could be decrypted later. Start there. 3 high-risk system(s) need interim isolation or compensating controls now, because they are hard to migrate or their data is already exposed to harvest-now-decrypt-later: Branch site-to-site VPN, Internal issuing CA, ATM firmware signing. Highest-priority systems: Payments messaging gateway (critical, 92.5), Core banking database (critical, 81.0), Online banking portal (high, 67.5). Next milestone: "Interim protection until migration", currently 40.0% done, target 2027-12-03.

## Crypto status

| Status | Components |
|---|---|
| broken | 0 |
| vulnerable | 11 |
| hybrid | 5 |
| resistant | 20 |
| unknown | 0 |

See `roadmap.md` for the phased plan and `dashboard.html` for the visual report.
