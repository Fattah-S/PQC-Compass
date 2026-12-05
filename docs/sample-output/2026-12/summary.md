# PQC readiness summary: Nile Example Bank

Assessment date: 2026-12-03

| Metric | Value |
|---|---|
| Quantum readiness (components) | **44.7%** |
| Crypto-agility (end goal) | **49.6/100**, level 3 Evaluated |
| Quantum risk removed | 14.0% |
| Systems fully quantum-ready | 0.0% |
| Systems at harvest-now-decrypt-later risk | 5 |
| Systems without forward secrecy | 2 |
| Findings exploitable today (current) | 7 |
| Quantum transition findings P1 / P2 / P3 | 11 / 5 / 4 |
| Hardware to replace / update / ask vendor | 2 / 1 / 1 |
| Replacement budget (recorded costs) | 425,000 |
| Total risk score | 843.3 |

## Executive summary

Nile Example Bank is 44.7% quantum-ready by component count across 47 crypto components in 12 systems; weighted by business impact it is 22.4%, 0.0% of critical systems have quantum-safe asymmetric crypto, and 14.0% of the quantum risk is removed. 7 critical system(s) are blocked (Payments messaging gateway, Core banking database, Online banking portal, Branch site-to-site VPN): their vulnerable crypto cannot simply be switched, so they set the real pace of the programme. 5 system(s) carry data that must stay secret beyond the time left to migrate (Mosca's inequality): traffic recorded today could be decrypted later. Start there. 2 system(s) have no forward secrecy (Payments messaging gateway, Online banking portal): a single stolen private key would decrypt all recorded traffic, so remove static RSA key exchange first. 7 high-risk system(s) need interim isolation or compensating controls now, because they are hard to migrate or their data is already exposed to harvest-now-decrypt-later: Payments messaging gateway, Core banking database, Online banking portal, Branch site-to-site VPN. Highest-priority systems: Payments messaging gateway (critical, 99.9), Core banking database (critical, 99.6), Online banking portal (high, 94.4). Next milestone: "Foundation: inventory, ownership and governance", currently 97.9% done, target 2027-03-03.

## Crypto-agility

Level 3 of 5, **Evaluated**: Risk is scored and prioritised; remediation is planned per system.

Next level: Deploy hybrid ML-KEM on at least one priority system and reach a score of 60+.

Top blockers:

- Protocol cannot negotiate PQC (e.g. TLS 1.2, IKEv1, EAP-TLS 1.2) (5 system(s))
- Changing crypto needs code changes or new hardware (3 system(s))
- Crypto is hard-coded (firmware/code/protocol) (2 system(s))
- Vendor has no confirmed PQC roadmap (2 system(s))
- Uses algorithms already broken today (2 system(s))
- Hardware cannot do PQC (replacement needed) (2 system(s))

> All public-key post-quantum crypto in use relies on one hard problem (lattices: ML-KEM / ML-DSA). If a lattice attack appears, everything has to move at once. Keep a tested backup from another family: HQC or Classic McEliece for key establishment, SLH-DSA or LMS/XMSS for signatures, and make sure systems can switch by configuration.

## Prepare for the break

If an algorithm broke today (see `emergency_playbook.md`):

| Scenario | Systems hit | Time to recover | Critical fixed in 72 h |
|---|---|---|---|
| Quantum computer arrives: RSA, ECC and DH broken | 11 | 400 days | 12.5% |
| RSA broken today | 6 | 360 days | 0.0% |
| Elliptic curves broken (ECDH, ECDSA, EdDSA) | 6 | 360 days | 25.0% |
| ML-KEM / lattice schemes broken | 0 | 0 days | 100.0% |
| SHA-256 weakened | 4 | 360 days | 0.0% |

High-risk vendors: Example Payments Vendor, Example Networks (see roadmap.md, third-party section).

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
| vulnerable | 20 |
| hybrid | 2 |
| resistant | 19 |
| unknown | 1 |

See `roadmap.md` for the phased plan, `remediation.md` for where to change each system, `test_plan.md` for what to
prove before switching, `vendor_questionnaire.md` / `.xlsx` for suppliers, `crypto_policy.md` for a draft policy, and
`dashboard.html` for the visual report.
