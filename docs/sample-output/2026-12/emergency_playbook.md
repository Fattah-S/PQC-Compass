# Emergency crypto replacement playbook: Nile Example Bank

**Scenario:** Quantum computer arrives: RSA, ECC and DH broken. A cryptographically relevant quantum computer is announced. Every RSA, elliptic-curve and Diffie-Hellman key exchange and signature must be treated as broken.

Affected systems: **11** (plus 0 degraded, 1 unaffected). Estimated time to recover: **400 days**. Critical systems fixed within 72 hours: **12.5%**.

## Roles

- **Incident lead (CISO or deputy):** declares the crypto incident, owns decisions and communication.
- **Crypto/PKI lead:** confirms which algorithms are affected, prepares replacement keys/certificates.
- **System owners:** execute the swaps below, in wave order. Owners: Network Ops (400 days of work), Channels Engineering (360 days of work), Payments (210 days of work), Core Systems (60 days of work), Security Engineering (60 days of work), HR IT (40 days of work), Digital Channels (12 days of work), Infrastructure (4 days of work).
- **SOC:** watches for exploitation and for breakage after each change.
- **Vendor management:** escalates to vendors of hard-coded systems; tracks fixed-release dates.
- **Business continuity / communications:** customer, regulator and partner notices.

## Timeline

**Hour 0-4: declare and scope.** Activate this playbook. Query the CBOM for the affected algorithms (re-run PQC-Compass with the current inventory). Freeze unrelated changes. Confirm owners are reachable.

**Hour 4-24: contain.** Internet-facing and long-lived-data systems first. Where a replacement is already configured (hybrid ML-KEM, alternative certificate chain), switch to it. Isolate systems that cannot change (segment, allow-list, tunnel through a protected path). Rotate any long-term secrets protected only by the affected algorithm.

**Hour 24-72: replace (wave 1).** Systems with configurable crypto: deploy the replacement on a canary, verify handshakes and monitoring, then roll out. Re-issue certificates from the replacement hierarchy.

**Day 3-90: waves 2-3.** Code changes, firmware updates and vendor releases. Keep isolation in place until each system is fixed. Track progress by re-uploading the inventory.

**After:** lessons learned, update the inventory and agility fields with the real change times, update the BCP.

## Systems in order

| # | System | Owner | Criticality | Wave | Est. days | Hit | Action | Rollback |
|---|---|---|---|---|---|---|---|---|
| 1 | Mobile app API gateway (`mobile-api`) | Digital Channels | high | 72 hours | 2 | key_exchange: X25519; signature: ECDSA-P-256 | Switch on haproxy: key_exchange: hybrid X25519MLKEM768 (TLS 1.3) or ML-KEM-768/1024; signature: ML-DSA-65 certificates (SLH-DSA or LMS/XMSS for roots and firmware). Use the hybrid stage of remediation.md if not done yet. | Keep the previous config and certificate; deploy to a canary first, roll back if handshake failures rise; re-issue certificates from the new CA hierarchy. |
| 2 | Remote admin VPN (WireGuard) (`remote-access-wg`) | Infrastructure | medium | 72 hours | 2 | protocol: WireGuard; key_exchange: X25519 | Switch: key_exchange: hybrid X25519MLKEM768 (TLS 1.3) or ML-KEM-768/1024; protocol: TLS 1.3 / IKEv2 / OpenSSH 9.9+ so the replacement algorithms can be negotiated. Use the hybrid stage of remediation.md if not done yet. | Keep the previous config and certificate; deploy to a canary first, roll back if handshake failures rise; re-issue certificates from the new CA hierarchy. |
| 3 | Server administration (SSH) (`admin-ssh`) | Infrastructure | medium | 72 hours | 2 | signature: Ed25519 | Switch on openssh: signature: ML-DSA-65 certificates (SLH-DSA or LMS/XMSS for roots and firmware). Use the hybrid stage of remediation.md if not done yet. | Keep the previous config and certificate; deploy to a canary first, roll back if handshake failures rise; re-issue certificates from the new CA hierarchy. |
| 4 | Online banking portal (`online-banking`) | Digital Channels | high | 30 days | 10 | signature: RSA-2048; protocol: TLS 1.2; key_exchange: ECDH-P-256; key_exchange: X25519; key_exchange: RSA-2048 | Switch on nginx: key_exchange: hybrid X25519MLKEM768 (TLS 1.3) or ML-KEM-768/1024; protocol: TLS 1.3 / IKEv2 / OpenSSH 9.9+ so the replacement algorithms can be negotiated; signature: ML-DSA-65 certificates (SLH-DSA or LMS/XMSS for roots and firmware). Use the hybrid stage of remediation.md if not done yet. | Keep the previous config and certificate; deploy to a canary first, roll back if handshake failures rise; re-issue certificates from the new CA hierarchy. |
| 5 | Data-center MACsec links (`dc-macsec`) | Network Ops | high | 90 days | 40 | protocol: EAP-TLS 1.2; key_exchange: ECDH-P-256 | Switch on macsec: key_exchange: hybrid X25519MLKEM768 (TLS 1.3) or ML-KEM-768/1024; protocol: TLS 1.3 / IKEv2 / OpenSSH 9.9+ so the replacement algorithms can be negotiated. Use the hybrid stage of remediation.md if not done yet. | Keep the previous config and certificate; deploy to a canary first, roll back if handshake failures rise; re-issue certificates from the new CA hierarchy. |
| 6 | HR SaaS (email login) (`hr-saas`) | HR IT | low | 90 days | 40 | signature: RSA-2048 | Switch on appliance: signature: ML-DSA-65 certificates (SLH-DSA or LMS/XMSS for roots and firmware). Use the hybrid stage of remediation.md if not done yet. | Keep the previous config and certificate; deploy to a canary first, roll back if handshake failures rise; re-issue certificates from the new CA hierarchy. |
| 7 | Core banking database (`core-banking-db`) | Core Systems | high | 90 days | 60 | key_exchange: RSA-2048 | Switch: key_exchange: hybrid X25519MLKEM768 (TLS 1.3) or ML-KEM-768/1024. Use the hybrid stage of remediation.md if not done yet. | Keep the previous config and certificate; deploy to a canary first, roll back if handshake failures rise; re-issue certificates from the new CA hierarchy. |
| 8 | Internal issuing CA (`internal-pki`) | Security Engineering | high | 90 days | 60 | signature: RSA-4096 | Switch: signature: ML-DSA-65 certificates (SLH-DSA or LMS/XMSS for roots and firmware). Use the hybrid stage of remediation.md if not done yet. | Keep the previous config and certificate; deploy to a canary first, roll back if handshake failures rise; re-issue certificates from the new CA hierarchy. |
| 9 | Payments messaging gateway (`swift-gateway`) | Payments | high | beyond 90 days | 210 | protocol: TLS 1.2; key_exchange: RSA-2048; signature: RSA-2048 | Cannot be changed quickly: isolate now (Isolate the system: put it in its own network segment and allow-list who and what can reach it.), escalate to Example Payments Vendor for a fixed release, then key_exchange: hybrid X25519MLKEM768 (TLS 1.3) or ML-KEM-768/1024; protocol: TLS 1.3 / IKEv2 / OpenSSH 9.9+ so the replacement algorithms can be negotiated; signature: ML-DSA-65 certificates (SLH-DSA or LMS/XMSS for roots and firmware). | Not applicable until a fixed release exists; keep isolation until replaced. |
| 10 | Branch site-to-site VPN (`branch-vpn`) | Network Ops | high | beyond 90 days | 360 | signature: RSA-2048 | Cannot be changed quickly: isolate now (Isolate the system: put it in its own network segment and allow-list who and what can reach it.), escalate to Example Networks for a fixed release, then signature: ML-DSA-65 certificates (SLH-DSA or LMS/XMSS for roots and firmware). | Not applicable until a fixed release exists; keep isolation until replaced. |
| 11 | ATM firmware signing (`atm-firmware`) | Channels Engineering | high | beyond 90 days | 360 | signature: ECDSA-P-256 | Cannot be changed quickly: isolate now (Isolate the system: put it in its own network segment and allow-list who and what can reach it.), escalate to the owner for a fixed release, then signature: ML-DSA-65 certificates (SLH-DSA or LMS/XMSS for roots and firmware). | Not applicable until a fixed release exists; keep isolation until replaced. |

## Will fail the 72-hour target

These systems cannot be changed by configuration; their fix depends on code, hardware or a vendor:

- **Payments messaging gateway**: 210 days (crypto_agility=hardcoded: 180 days; vendor Example Payments Vendor PQC roadmap 'unknown': +30 days)
- **Branch site-to-site VPN**: 360 days (crypto_agility=low: 60 days; hardware PQC support 'no': +180 days; vendor Example Networks PQC roadmap 'no': +120 days)
- **ATM firmware signing**: 360 days (crypto_agility=hardcoded: 180 days; hardware PQC support 'no': +180 days)

## Planning assumptions

- Days per system by crypto_agility: high 2, medium 10, low 60, hardcoded 180.
- Hardware without PQC support adds no +180, update +30, unknown +30 days.
- Vendor without a PQC roadmap adds no +120, unknown +30 days.
- Unverified PQC claims (hardware 'yes', vendor roadmap 'yes') are planned like 'unknown' (+30 days).
- Each owner team fixes its systems one after another; teams work in parallel. Time to recover = the busiest team's total.
- Replace these planning numbers with change times measured in your own exercises.

## Tabletop exercise

Run this scenario with the owners above at least once a year and record, for each system, the time the swap really took. Update `crypto_agility`, `hardware_pqc_support` and vendor data from the results; the next assessment then measures a real, not assumed, time to recover. Include the outcome in the BCP.
