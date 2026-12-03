# PQC readiness summary: Nile Example Bank

Assessment date: 2027-06-03

| Metric | Value |
|---|---|
| Quantum readiness (components) | **69.6%** |
| Quantum risk removed | 33.7% |
| Systems fully quantum-ready | 25.0% |
| Systems at harvest-now-decrypt-later risk | 3 |
| Systems without forward secrecy | 1 |
| Hardware to replace / update / ask vendor | 2 / 0 / 1 |
| Replacement budget (recorded costs) | 425,000 |
| Total risk score | 604.7 |

## Executive summary

_Deterministic summary._

Nile Example Bank is 69.6% quantum-ready across 46 crypto components in 12 systems, with 33.7% of the quantum risk already removed. 3 system(s) carry data that must stay secret beyond the time left to migrate (Mosca's inequality): traffic recorded today could be decrypted later. Start there. 1 system(s) have no forward secrecy (Payments messaging gateway): a single stolen private key would decrypt all recorded traffic, so remove static RSA key exchange first. 4 high-risk system(s) need interim isolation or compensating controls now, because they are hard to migrate or their data is already exposed to harvest-now-decrypt-later: Online banking portal, Branch site-to-site VPN, Internal issuing CA, ATM firmware signing. Highest-priority systems: Payments messaging gateway (critical, 100.0), Online banking portal (critical, 90.0), Core banking database (critical, 81.0). Next milestone: "Interim protection until migration", currently 33.3% done, target 2027-12-03.

## Forward secrecy vs harvest-now-decrypt-later

- **No forward secrecy** (static RSA key exchange): anyone who records the traffic and later gets the server's private
  key can decrypt it, today or years later. That is also the only case where passive decryption with the server key works.
- **Forward secrecy** (ECDHE/DHE): each session uses a throw-away key, so a stolen server key does not open old traffic
  and passive decryption stops working. But ECDHE is elliptic-curve: a quantum computer can solve each recorded key
  exchange, so traffic recorded today is still exposed.
- **Hybrid ML-KEM** (X25519MLKEM768): keeps forward secrecy and resists quantum attack. This is the target state.

## Crypto status

| Status | Components |
|---|---|
| broken | 0 |
| vulnerable | 14 |
| hybrid | 8 |
| resistant | 24 |
| unknown | 0 |

See `roadmap.md` for the phased plan, `remediation.md` for where to change each system, and `dashboard.html` for the visual report.
