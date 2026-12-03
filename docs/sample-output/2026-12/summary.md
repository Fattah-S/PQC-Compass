# PQC readiness summary: Nile Example Bank

Assessment date: 2026-12-03

| Metric | Value |
|---|---|
| Quantum readiness (components) | **45.0%** |
| Quantum risk removed | 11.8% |
| Systems fully quantum-ready | 0.0% |
| Systems at harvest-now-decrypt-later risk | 4 |
| Systems without forward secrecy | 2 |
| Total risk score | 686.8 |

## Executive summary

_Deterministic summary._

Nile Example Bank is 45.0% quantum-ready across 40 crypto components in 10 systems, with 11.8% of the quantum risk already removed. 4 system(s) carry data that must stay secret beyond the time left to migrate (Mosca's inequality): traffic recorded today could be decrypted later. Start there. 2 system(s) have no forward secrecy (Online banking portal, Payments messaging gateway): a single stolen private key would decrypt all recorded traffic, so remove static RSA key exchange first. 6 high-risk system(s) need interim isolation or compensating controls now, because they are hard to migrate or their data is already exposed to harvest-now-decrypt-later: Online banking portal, Payments messaging gateway, Branch site-to-site VPN, Core banking database. Highest-priority systems: Online banking portal (critical, 100.0), Payments messaging gateway (critical, 100.0), Branch site-to-site VPN (critical, 88.5). Next milestone: "Foundation: inventory, ownership and governance", currently 97.5% done, target 2027-03-03.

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
| broken | 5 |
| vulnerable | 16 |
| hybrid | 2 |
| resistant | 16 |
| unknown | 1 |

See `roadmap.md` for the phased plan, `remediation.md` for where to change each system, and `dashboard.html` for the visual report.
