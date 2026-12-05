# PQC readiness summary: Nile Example Bank

Assessment date: 2027-06-03

| Metric | Value |
|---|---|
| Quantum readiness (components) | **69.6%** |
| Crypto-agility (end goal) | **65.5/100**, level 4 Migrating |
| Quantum risk removed | 30.1% |
| Systems fully quantum-ready | 25.0% |
| Systems at harvest-now-decrypt-later risk | 3 |
| Systems without forward secrecy | 1 |
| Findings exploitable today (current) | 1 |
| Quantum transition findings P1 / P2 / P3 | 8 / 4 / 2 |
| Hardware to replace / update / ask vendor | 2 / 0 / 1 |
| Replacement budget (recorded costs) | 425,000 |
| Total risk score | 686.3 |

## Executive summary

Nile Example Bank is 69.6% quantum-ready by component count across 46 crypto components in 12 systems; weighted by business impact it is 54.7%, 12.5% of critical systems have quantum-safe asymmetric crypto, and 30.1% of the quantum risk is removed. 5 critical system(s) are blocked (Payments messaging gateway, Core banking database, Branch site-to-site VPN, Internal issuing CA): their vulnerable crypto cannot simply be switched, so they set the real pace of the programme. 3 system(s) carry data that must stay secret beyond the time left to migrate (Mosca's inequality): traffic recorded today could be decrypted later. Start there. 1 system(s) have no forward secrecy (Payments messaging gateway): a single stolen private key would decrypt all recorded traffic, so remove static RSA key exchange first. 4 high-risk system(s) need interim isolation or compensating controls now, because they are hard to migrate or their data is already exposed to harvest-now-decrypt-later: Online banking portal, Branch site-to-site VPN, Internal issuing CA, ATM firmware signing. Highest-priority systems: Payments messaging gateway (critical, 99.9), Core banking database (critical, 99.6), Online banking portal (high, 94.2). Next milestone: "Interim protection until migration", currently 33.3% done, target 2027-12-03.

## Crypto-agility

Level 4 of 5, **Migrating**: Hybrid PQC is deployed on priority systems and crypto is changed by configuration.

Next level: To become Agile: remove hard-coded crypto from critical systems (swift-gateway, atm-firmware); raise the score from 65.5 to 80+.

Top blockers:

- Protocol cannot negotiate PQC (e.g. TLS 1.2, IKEv1, EAP-TLS 1.2) (3 system(s))
- Changing crypto needs code changes or new hardware (3 system(s))
- Crypto is hard-coded (firmware/code/protocol) (2 system(s))
- Vendor PQC roadmap not verified (2 system(s))
- Hardware cannot do PQC (replacement needed) (2 system(s))

> All public-key post-quantum crypto in use relies on one hard problem (lattices: ML-KEM / ML-DSA). If a lattice attack appears, everything has to move at once. Keep a tested backup from another family: HQC or Classic McEliece for key establishment, SLH-DSA or LMS/XMSS for signatures, and make sure systems can switch by configuration.

## Prepare for the break

If an algorithm broke today (see `emergency_playbook.md`):

| Scenario | Systems hit | Time to recover | Critical fixed in 72 h |
|---|---|---|---|
| Quantum computer arrives: RSA, ECC and DH broken | 9 | 360 days | 14.3% |
| RSA broken today | 6 | 270 days | 0.0% |
| Elliptic curves broken (ECDH, ECDSA, EdDSA) | 4 | 360 days | 33.3% |
| ML-KEM / lattice schemes broken | 1 | 10 days | 100.0% |
| SHA-256 weakened | 4 | 360 days | 0.0% |

High-risk vendors: Example Payments Vendor (see roadmap.md, third-party section).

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

See `roadmap.md` for the phased plan, `remediation.md` for where to change each system, `test_plan.md` for what to
prove before switching, `vendor_questionnaire.md` / `.xlsx` for suppliers, `crypto_policy.md` for a draft policy, and
`dashboard.html` for the visual report.
