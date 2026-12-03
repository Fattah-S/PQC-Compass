# PQC readiness summary: Nile Example Bank

Assessment date: 2027-06-03

| Metric | Value |
|---|---|
| Quantum readiness (components) | **69.6%** |
| Crypto-agility (end goal) | **67.6/100**, level 4 Migrating |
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

## Crypto-agility

Level 4 of 5, **Migrating**: Hybrid PQC is deployed on priority systems and crypto is changed by configuration.

Next level: To become Agile: remove hard-coded crypto from critical systems (swift-gateway, atm-firmware); raise the score from 67.6 to 80+.

Top blockers:

- Protocol cannot negotiate PQC (e.g. TLS 1.2, IKEv1, EAP-TLS 1.2) (3 system(s))
- Changing crypto needs code changes or new hardware (3 system(s))
- Crypto is hard-coded (firmware/code/protocol) (2 system(s))
- Hardware cannot do PQC (replacement needed) (2 system(s))

> All public-key post-quantum crypto in use relies on one hard problem (lattices: ML-KEM / ML-DSA). If a lattice attack appears, everything has to move at once. Keep a tested backup from another family: HQC or Classic McEliece for key establishment, SLH-DSA or LMS/XMSS for signatures, and make sure systems can switch by configuration.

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
