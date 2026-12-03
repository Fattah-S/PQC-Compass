# PQC readiness summary: Nile Example Bank

Assessment date: 2026-12-03

| Metric | Value |
|---|---|
| Quantum readiness (components) | **45.0%** |
| Quantum risk removed | 12.0% |
| Systems fully quantum-ready | 0.0% |
| Systems at harvest-now-decrypt-later risk | 4 |
| Total risk score | 669.3 |

## Executive summary

_Deterministic summary._

Nile Example Bank is 45.0% quantum-ready across 40 crypto components in 10 systems, with 12.0% of the quantum risk already removed. 4 system(s) carry data that must stay secret beyond the time left to migrate (Mosca's inequality): traffic recorded today could be decrypted later. Start there. 6 high-risk system(s) need interim isolation or compensating controls now, because they are hard to migrate or their data is already exposed to harvest-now-decrypt-later: Payments messaging gateway, Online banking portal, Branch site-to-site VPN, Core banking database. Highest-priority systems: Payments messaging gateway (critical, 92.5), Online banking portal (critical, 90.0), Branch site-to-site VPN (critical, 88.5). Next milestone: "Foundation: inventory, ownership and governance", currently 97.5% done, target 2027-03-03.

## Crypto status

| Status | Components |
|---|---|
| broken | 5 |
| vulnerable | 16 |
| hybrid | 2 |
| resistant | 16 |
| unknown | 1 |

See `roadmap.md` for the phased plan, `remediation.md` for where to change each system, and `dashboard.html` for the visual report.
