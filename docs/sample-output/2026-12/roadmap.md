# PQC migration roadmap: Nile Example Bank

Assessment date: 2026-12-03 · Readiness: **44.7%** of components, **0.0%** of critical systems, **22.4%** risk-weighted · Risk removed: **10.2%**

Targets follow the **Reference timeline (no jurisdiction selected)** profile (Not a legal requirement: built from NIST IR 8547 (quantum-vulnerable algorithms deprecated 2030, disallowed 2035). Select your jurisdiction or enter your regulator's dates.) with risk appetite medium. Threat horizon for Mosca's inequality: quantum computer assumed in 2035 (moderate scenario). These are separate inputs: the threat estimate does not move regulatory dates and vice versa.

- Sector 'financial' is usually treated as critical or high-risk: expect your sector regulator to ask for the earlier milestones; check its own PQC guidance.

**Critical blockers**

| System | Needed by | Why |
|---|---|---|
| Payments messaging gateway (`swift-gateway`) | 2029-12-31 | crypto agility hardcoded; vendor PQC roadmap unknown; migration estimate passes the 2029-12-31 deadline |
| Online banking portal (`online-banking`) | 2029-12-31 | crypto already broken today |
| Branch site-to-site VPN (`branch-vpn`) | 2029-12-31 | crypto already broken today; crypto agility low; hardware PQC support no; vendor PQC roadmap no; migration estimate passes the 2029-12-31 deadline |
| Core banking database (`core-banking-db`) | 2029-12-31 | crypto agility low; migration estimate passes the 2029-12-31 deadline |
| Data-center MACsec links (`dc-macsec`) | 2029-12-31 | hardware PQC support claimed, not verified |
| Internal issuing CA (`internal-pki`) | 2031-12-31 | crypto agility low |
| ATM firmware signing (`atm-firmware`) | 2031-12-31 | crypto agility hardcoded; hardware PQC support no; migration estimate passes the 2031-12-31 deadline |

| Phase | Target | Progress | Open items |
|---|---|---|---|
| 0. Foundation: inventory, ownership and governance | 2027-03-03 | 97.9% (46/47) | 1 |
| 1. Quick wins: remove crypto that is broken today | 2027-06-03 | 89.4% (42/47) | 10 |
| 2. Interim protection until migration | 2027-06-03 | 0.0% (0/7) | 7 |
| 3. Key establishment: stop harvest-now-decrypt-later | 2029-12-31 | 27.3% (6/22) | 13 |
| 4. Data at rest, applications and crypto-agility | 2030-12-31 | 88.2% (15/17) | 5 |
| 5. Signatures and PKI | 2031-12-31 | 0.0% (0/8) | 8 |

## Phase 0: Foundation: inventory, ownership and governance

**Goal:** Know every place cryptography is used, who owns it, and resolve anything the rules could not classify.

**Target:** 2027-03-03 · **Progress:** 97.9% · **Exit criteria:** Every asset has an owner and no component is UNKNOWN.

**Requirements**

- [ ] Name an executive sponsor and a PQC migration lead (OMB M-26-15 asks for governance beyond the CIO/CISO).
- [ ] Assign an owner to every asset in the inventory.
- [ ] Review every UNKNOWN item and correct the inventory or add a classifier rule.
- [ ] Publish a crypto policy: approved algorithms (FIPS 203/204/205, AES-256, SHA-2/3) and banned ones.
- [ ] Ask vendors for PQC roadmaps and CBOMs; use the CISA PQC product-categories list in procurement.
- [ ] Schedule re-assessment (e.g. quarterly) and keep the CycloneDX CBOM under version control.

**Work items (highest risk first)**

| # | Asset | Owner | Priority | Current | Action |
|---|---|---|---|---|---|
| 1 | Offsite backup archive (`backup-archive`) | Infrastructure | medium (37.6) | key_exchange: Proprietary-KMS-wrap | Review manually and add a rule (or correct the inventory entry). |

## Phase 1: Quick wins: remove crypto that is broken today

**Goal:** Eliminate classically broken algorithms and protocols (TLS 1.0/1.1, SHA-1, 3DES, RC4, RSA-1024, ...).

**Target:** 2027-06-03 · **Progress:** 89.4% · **Exit criteria:** No component is classified BROKEN.

**Requirements**

- [ ] Disable SSL/TLS < 1.2 and IKEv1 on every endpoint.
- [ ] Replace SHA-1/MD5 signatures and hashes with SHA-256 or stronger.
- [ ] Replace 3DES/RC4/DES/ECB with AES-256-GCM or ChaCha20-Poly1305.
- [ ] Re-issue any RSA key below 2048 bits.
- [ ] Web PKI hardening on public HTTPS sites: HSTS (max-age >= 1 year, includeSubDomains), CAA records naming only your CAs, certificates logged to Certificate Transparency with CT monitoring. Remove HPKP (obsolete).
- [ ] Stop protocol downgrade: disable TLS 1.0/1.1 and honour TLS_FALLBACK_SCSV until they are gone.

**Work items (highest risk first)**

| # | Asset | Owner | Priority | Current | Action |
|---|---|---|---|---|---|
| 1 | Online banking portal (`online-banking`) | Digital Channels | critical (91.5) | protocol: TLS 1.1 | Disable; move to TLS 1.3. |
| 2 | Online banking portal (`online-banking`) | Digital Channels | critical (91.5) | tls-config: ECDHE-RSA-AES128-SHA: CBC mode with HMAC-SHA1. | Remove it from the cipher-suite list. |
| 3 | Online banking portal (`online-banking`) | Digital Channels | critical (91.5) | tls-config: AES128-SHA: no forward secrecy. | Remove it from the cipher-suite list. |
| 4 | Online banking portal (`online-banking`) | Digital Channels | critical (91.5) | tls-config: AES128-SHA: CBC mode with HMAC-SHA1. | Remove it from the cipher-suite list. |
| 5 | Online banking portal (`online-banking`) | Digital Channels | critical (91.5) | tls-config: No HSTS header: a first visit over http:// can be downgraded or stripped to plain HTTP. | Send Strict-Transport-Security: max-age=31536000; includeSubDomains (add preload once every subdomain is HTTPS). |
| 6 | Online banking portal (`online-banking`) | Digital Channels | critical (91.5) | tls-config: No CAA DNS record: any public CA may issue certificates for this domain. | Publish CAA records naming only your CAs, e.g. `0 issue "your-ca.example"` and `0 iodef "mailto:security@your-domain"`. |
| 7 | Branch site-to-site VPN (`branch-vpn`) | Network Ops | critical (88.5) | protocol: IKEv1 | Move to IKEv2 with ML-KEM (RFC 9370 multiple key exchanges). |
| 8 | Branch site-to-site VPN (`branch-vpn`) | Network Ops | critical (88.5) | key_exchange: DH-1024 | Move key establishment to hybrid X25519MLKEM768 (TLS 1.3) or ML-KEM-768 (FIPS 203). Available in OpenSSL 3.5+, BoringSSL, and current browsers. |
| 9 | Branch site-to-site VPN (`branch-vpn`) | Network Ops | critical (88.5) | cipher: 3DES | Replace with AES-256-GCM or ChaCha20-Poly1305. |
| 10 | Branch site-to-site VPN (`branch-vpn`) | Network Ops | critical (88.5) | hash: SHA-1 | Replace with SHA-256/384 or SHA-3. |

## Phase 2: Interim protection until migration

**Goal:** Reduce exposure now for high-risk systems that are hard to migrate (code changes, vendor release or new hardware) or already at harvest-now-decrypt-later risk: isolate them, tunnel their traffic, and track a dated exception.

**Target:** 2027-06-03 · **Progress:** 0.0% · **Exit criteria:** Every system that needs interim protection lists its applied compensating_controls in the inventory.

**Requirements**

- [ ] Segment and allow-list every system in this phase; remove direct internet/partner exposure where possible.
- [ ] Route traffic over untrusted networks through PQC-capable gateways or tunnels (TLS 1.3 hybrid / IKEv2 + ML-KEM).
- [ ] Ask each vendor for a dated PQC release; if none, budget hardware/software replacement.
- [ ] Record a risk exception (owner, review date, replacement plan) and list the applied controls in the inventory under compensating_controls so progress is measured.

**Work items (highest risk first)**

| # | Asset | Owner | Priority | Current | Action |
|---|---|---|---|---|---|
| 1 | Payments messaging gateway (`swift-gateway`) | Payments | critical (93.6) | interim: crypto_agility=hardcoded, HNDL at risk | • Isolate the system: put it in its own network segment and allow-list who and what can reach it.<br>• Remove direct internet/partner exposure: front it with a PQC-capable gateway or reverse proxy (TLS 1.3 + X25519MLKEM768) so traffic crossing untrusted networks is protected.<br>• Carry its traffic over untrusted links inside a PQC-capable tunnel (e.g. IKEv2 with an ML-KEM additional key exchange, RFC 9370) until the system itself is upgraded.<br>• Minimise long-lived secrets: send and keep less sensitive data, shorten retention, and re-encrypt archives with AES-256 under quantum-safe key wrapping.<br>• Log and monitor access; record a risk exception with owner, review date and the replacement plan (vendor PQC release or hardware replacement). |
| 2 | Online banking portal (`online-banking`) | Digital Channels | critical (91.5) | interim: crypto_agility=medium, HNDL at risk | • Isolate the system: put it in its own network segment and allow-list who and what can reach it.<br>• Remove direct internet/partner exposure: front it with a PQC-capable gateway or reverse proxy (TLS 1.3 + X25519MLKEM768) so traffic crossing untrusted networks is protected.<br>• Minimise long-lived secrets: send and keep less sensitive data, shorten retention, and re-encrypt archives with AES-256 under quantum-safe key wrapping.<br>• Log and monitor access; record a risk exception with owner, review date and the replacement plan (vendor PQC release or hardware replacement). |
| 3 | Branch site-to-site VPN (`branch-vpn`) | Network Ops | critical (88.5) | interim: crypto_agility=low, HNDL at risk | • Isolate the system: put it in its own network segment and allow-list who and what can reach it.<br>• Remove direct internet/partner exposure: front it with a PQC-capable gateway or reverse proxy (TLS 1.3 + X25519MLKEM768) so traffic crossing untrusted networks is protected.<br>• IKEv2/IPsec: mix a post-quantum preshared key (PPK, RFC 8784) into the key exchange if both peers support it. Use a random 256-bit PPK per peer pair, rotate it, and record it as key_exchange `<group>+PPK`.<br>• Carry its traffic over untrusted links inside a PQC-capable tunnel (e.g. IKEv2 with an ML-KEM additional key exchange, RFC 9370) until the system itself is upgraded.<br>• Minimise long-lived secrets: send and keep less sensitive data, shorten retention, and re-encrypt archives with AES-256 under quantum-safe key wrapping.<br>• Log and monitor access; record a risk exception with owner, review date and the replacement plan (vendor PQC release or hardware replacement). |
| 4 | Core banking database (`core-banking-db`) | Core Systems | critical (81.0) | interim: crypto_agility=low, HNDL at risk | • Isolate the system: put it in its own network segment and allow-list who and what can reach it.<br>• Carry its traffic over untrusted links inside a PQC-capable tunnel (e.g. IKEv2 with an ML-KEM additional key exchange, RFC 9370) until the system itself is upgraded.<br>• Minimise long-lived secrets: send and keep less sensitive data, shorten retention, and re-encrypt archives with AES-256 under quantum-safe key wrapping.<br>• Log and monitor access; record a risk exception with owner, review date and the replacement plan (vendor PQC release or hardware replacement). |
| 5 | Data-center MACsec links (`dc-macsec`) | Network Ops | critical (75.0) | interim: crypto_agility=medium, HNDL at risk | • Isolate the system: put it in its own network segment and allow-list who and what can reach it.<br>• Minimise long-lived secrets: send and keep less sensitive data, shorten retention, and re-encrypt archives with AES-256 under quantum-safe key wrapping.<br>• Log and monitor access; record a risk exception with owner, review date and the replacement plan (vendor PQC release or hardware replacement). |
| 6 | Internal issuing CA (`internal-pki`) | Security Engineering | high (60.8) | interim: crypto_agility=low | • Isolate the system: put it in its own network segment and allow-list who and what can reach it.<br>• Protect signing keys in an HSM, restrict who can sign, and monitor for unexpected certificates or signed artefacts.<br>• Log and monitor access; record a risk exception with owner, review date and the replacement plan (vendor PQC release or hardware replacement). |
| 7 | ATM firmware signing (`atm-firmware`) | Channels Engineering | high (59.1) | interim: crypto_agility=hardcoded | • Isolate the system: put it in its own network segment and allow-list who and what can reach it.<br>• Protect signing keys in an HSM, restrict who can sign, and monitor for unexpected certificates or signed artefacts.<br>• Log and monitor access; record a risk exception with owner, review date and the replacement plan (vendor PQC release or hardware replacement). |

## Phase 3: Key establishment: stop harvest-now-decrypt-later

**Goal:** Move every key exchange to hybrid or pure ML-KEM, starting with internet-facing systems that carry long-lived data.

**Target:** 2029-12-31 · **Progress:** 27.3% · **Exit criteria:** Every key-exchange / protocol component is hybrid or quantum-resistant.

**Requirements**

- [ ] Upgrade endpoints to TLS 1.3 (US federal agencies: required by 2 Jan 2030).
- [ ] Enable and prefer the hybrid group X25519MLKEM768 (OpenSSL 3.5+, BoringSSL, modern browsers, major CDNs).
- [ ] VPN: IKEv2 with an additional ML-KEM key exchange (RFC 9370) or a PQC-capable vendor release.
- [ ] SSH: enable mlkem768x25519-sha256 (OpenSSH 9.9+).
- [ ] Test middleboxes and load balancers for the larger ClientHello before rollout.
- [ ] Client compatibility first: log negotiated protocol/group, list legacy clients that cannot do TLS 1.3 + ML-KEM, then roll out in stages: observe -> visibility -> hybrid (PQC first, classical fallback) -> enforce (see remediation.md).
- [ ] Security visibility review: record TLS inspection per system (none / inline / passive). Inline inspection (NGFW, proxies, WAF) must negotiate ML-KEM on both sides or it strips PQC; feed IDS/NDR from its decrypt mirror port. Passive decryption with server keys already fails under forward secrecy and will not work with PQC. Where nothing is inspected, the firewall's IPS/AV features miss that traffic: inspect where policy allows, or log at TLS termination points and endpoints.
- [ ] After hybrid is stable, remove classical fallback groups where clients allow: once a quantum computer can forge RSA/ECDSA certificate signatures, an accepted classical group enables an active downgrade.

**Work items (highest risk first)**

| # | Asset | Owner | Priority | Current | Action |
|---|---|---|---|---|---|
| 1 | Payments messaging gateway (`swift-gateway`) | Payments | critical (93.6) | protocol: TLS 1.2 | Upgrade to TLS 1.3 so hybrid ML-KEM groups can be enabled (required for US agencies by 2 Jan 2030). Platform steps (observe -> visibility -> hybrid -> enforce): remediation.md. |
| 2 | Payments messaging gateway (`swift-gateway`) | Payments | critical (93.6) | key_exchange: RSA-2048 | Move key establishment to hybrid X25519MLKEM768 (TLS 1.3) or ML-KEM-768 (FIPS 203). Available in OpenSSL 3.5+, BoringSSL, and current browsers. Platform steps (observe -> visibility -> hybrid -> enforce): remediation.md. |
| 3 | Online banking portal (`online-banking`) | Digital Channels | critical (91.5) | protocol: TLS 1.2 | Upgrade to TLS 1.3 so hybrid ML-KEM groups can be enabled (required for US agencies by 2 Jan 2030). Platform steps (observe -> visibility -> hybrid -> enforce): remediation.md. |
| 4 | Online banking portal (`online-banking`) | Digital Channels | critical (91.5) | key_exchange: ECDH-P-256 | Move key establishment to hybrid X25519MLKEM768 (TLS 1.3) or ML-KEM-768 (FIPS 203). Available in OpenSSL 3.5+, BoringSSL, and current browsers. Platform steps (observe -> visibility -> hybrid -> enforce): remediation.md. |
| 5 | Online banking portal (`online-banking`) | Digital Channels | critical (91.5) | key_exchange: X25519 | Move key establishment to hybrid X25519MLKEM768 (TLS 1.3) or ML-KEM-768 (FIPS 203). Available in OpenSSL 3.5+, BoringSSL, and current browsers. Platform steps (observe -> visibility -> hybrid -> enforce): remediation.md. |
| 6 | Online banking portal (`online-banking`) | Digital Channels | critical (91.5) | key_exchange: RSA-2048 | Move key establishment to hybrid X25519MLKEM768 (TLS 1.3) or ML-KEM-768 (FIPS 203). Available in OpenSSL 3.5+, BoringSSL, and current browsers. Platform steps (observe -> visibility -> hybrid -> enforce): remediation.md. |
| 7 | Online banking portal (`online-banking`) | Digital Channels | critical (91.5) | tls-inspection: ML-KEM support of the inline TLS inspection device is unknown. | Ask the vendor and test a hybrid handshake through it in staging. Platform steps (observe -> visibility -> hybrid -> enforce): remediation.md. |
| 8 | Core banking database (`core-banking-db`) | Core Systems | critical (81.0) | key_exchange: RSA-2048 | Move key establishment to hybrid X25519MLKEM768 (TLS 1.3) or ML-KEM-768 (FIPS 203). Available in OpenSSL 3.5+, BoringSSL, and current browsers. Platform steps (observe -> visibility -> hybrid -> enforce): remediation.md. |
| 9 | Mobile app API gateway (`mobile-api`) | Digital Channels | critical (79.6) | key_exchange: X25519 | Move key establishment to hybrid X25519MLKEM768 (TLS 1.3) or ML-KEM-768 (FIPS 203). Available in OpenSSL 3.5+, BoringSSL, and current browsers. Platform steps (observe -> visibility -> hybrid -> enforce): remediation.md. |
| 10 | Data-center MACsec links (`dc-macsec`) | Network Ops | critical (75.0) | protocol: EAP-TLS 1.2 | Move RADIUS and supplicants to EAP-TLS 1.3 (RFC 9190) with X25519MLKEM768. Platform steps (observe -> visibility -> hybrid -> enforce): remediation.md. |
| 11 | Data-center MACsec links (`dc-macsec`) | Network Ops | critical (75.0) | key_exchange: ECDH-P-256 | Move key establishment to hybrid X25519MLKEM768 (TLS 1.3) or ML-KEM-768 (FIPS 203). Available in OpenSSL 3.5+, BoringSSL, and current browsers. Platform steps (observe -> visibility -> hybrid -> enforce): remediation.md. |
| 12 | Remote admin VPN (WireGuard) (`remote-access-wg`) | Infrastructure | high (55.8) | protocol: WireGuard | Add a PQC-derived pre-shared key (e.g. Rosenpass) or move to a PQC-capable VPN. Platform steps (observe -> visibility -> hybrid -> enforce): remediation.md. |
| 13 | Remote admin VPN (WireGuard) (`remote-access-wg`) | Infrastructure | high (55.8) | key_exchange: X25519 | Move key establishment to hybrid X25519MLKEM768 (TLS 1.3) or ML-KEM-768 (FIPS 203). Available in OpenSSL 3.5+, BoringSSL, and current browsers. Platform steps (observe -> visibility -> hybrid -> enforce): remediation.md. |

## Phase 4: Data at rest, applications and crypto-agility

**Goal:** Make stored data and application crypto quantum-resistant and easy to change.

**Target:** 2030-12-31 · **Progress:** 88.2% · **Exit criteria:** All cipher/hash components are quantum-resistant and no high-risk asset has hard-coded crypto.

**Requirements**

- [ ] Use AES-256 for data that must stay confidential for 10+ years.
- [ ] Wrap data-encryption keys with ML-KEM or keep them in a PQC-capable KMS/HSM.
- [ ] Refactor hard-coded crypto behind a configurable library or provider (crypto-agility).
- [ ] Add CBOM generation to the build pipeline so new code cannot add vulnerable crypto unnoticed.

**Work items (highest risk first)**

| # | Asset | Owner | Priority | Current | Action |
|---|---|---|---|---|---|
| 1 | Payments messaging gateway (`swift-gateway`) | Payments | critical (93.6) | agility: crypto_agility=hardcoded | Refactor so algorithms are configurable (or plan replacement with the vendor). |
| 2 | Branch site-to-site VPN (`branch-vpn`) | Network Ops | critical (88.5) | agility: crypto_agility=low | Refactor so algorithms are configurable (or plan replacement with the vendor). |
| 3 | Core banking database (`core-banking-db`) | Core Systems | critical (81.0) | agility: crypto_agility=low | Refactor so algorithms are configurable (or plan replacement with the vendor). |
| 4 | Internal issuing CA (`internal-pki`) | Security Engineering | high (60.8) | agility: crypto_agility=low | Refactor so algorithms are configurable (or plan replacement with the vendor). |
| 5 | ATM firmware signing (`atm-firmware`) | Channels Engineering | high (59.1) | agility: crypto_agility=hardcoded | Refactor so algorithms are configurable (or plan replacement with the vendor). |

## Phase 5: Signatures and PKI

**Goal:** Migrate certificates, CAs and code/firmware signing to post-quantum signatures.

**Target:** 2031-12-31 · **Progress:** 0.0% · **Exit criteria:** Every signature component is quantum-resistant.

**Requirements**

- [ ] Stand up a test PKI issuing ML-DSA (FIPS 204) certificates; check client support.
- [ ] Use LMS/XMSS (SP 800-208) or SLH-DSA (FIPS 205) for firmware and code signing roots.
- [ ] Shorten certificate lifetimes and automate renewal (ACME) so the switch is a config change.
- [ ] Plan root/intermediate CA rollover before the completion milestone of your regulatory profile (NIST IR 8547: RSA/ECC disallowed after 2035).

**Work items (highest risk first)**

| # | Asset | Owner | Priority | Current | Action |
|---|---|---|---|---|---|
| 1 | Payments messaging gateway (`swift-gateway`) | Payments | critical (93.6) | signature: RSA-2048 | Plan migration to ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) / LMS-XMSS (SP 800-208) for long-lived roots and firmware signing. |
| 2 | Online banking portal (`online-banking`) | Digital Channels | critical (91.5) | signature: RSA-2048 | Plan migration to ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) / LMS-XMSS (SP 800-208) for long-lived roots and firmware signing. |
| 3 | Branch site-to-site VPN (`branch-vpn`) | Network Ops | critical (88.5) | signature: RSA-2048 | Plan migration to ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) / LMS-XMSS (SP 800-208) for long-lived roots and firmware signing. |
| 4 | Mobile app API gateway (`mobile-api`) | Digital Channels | critical (79.6) | signature: ECDSA-P-256 | Plan migration to ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) / LMS-XMSS (SP 800-208) for long-lived roots and firmware signing. |
| 5 | Internal issuing CA (`internal-pki`) | Security Engineering | high (60.8) | signature: RSA-4096 | Plan migration to ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) / LMS-XMSS (SP 800-208) for long-lived roots and firmware signing. |
| 6 | ATM firmware signing (`atm-firmware`) | Channels Engineering | high (59.1) | signature: ECDSA-P-256 | Plan migration to ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) / LMS-XMSS (SP 800-208) for long-lived roots and firmware signing. |
| 7 | HR SaaS (email login) (`hr-saas`) | HR IT | high (53.0) | signature: RSA-2048 | Plan migration to ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) / LMS-XMSS (SP 800-208) for long-lived roots and firmware signing. |
| 8 | Server administration (SSH) (`admin-ssh`) | Infrastructure | low (27.2) | signature: Ed25519 | Plan migration to ML-DSA-65 (FIPS 204), or SLH-DSA (FIPS 205) / LMS-XMSS (SP 800-208) for long-lived roots and firmware signing. |

## Hardware PQC-support gaps and replacement plan

| Status | System | Owner | PQC support | End of support | Needed by | Due | Action | Cost |
|---|---|---|---|---|---|---|---|---|
| at-risk | Branch site-to-site VPN (`branch-vpn`) | Network Ops | no | 2031-06-30 | 2029-12-31 | 2029-12-31 | Replace early (before the PQC deadline) or record a risk exception with interim protection; budget it now. | 45,000 |
| ask-vendor | HR SaaS (email login) (`hr-saas`) | HR IT | unknown | — | 2031-12-31 | 2027-03-03 | Ask the vendor for a written PQC support statement (ML-KEM / ML-DSA, version, date). | — |
| on-track | ATM firmware signing (`atm-firmware`) | Channels Engineering | no | 2029-03-31 | 2031-12-31 | 2029-03-31 | Replace at the normal end-of-support refresh; write FIPS 203/204 (ML-KEM/ML-DSA) support into the purchase specification. | 380,000 |
| on-track | Data-center MACsec links (`dc-macsec`) | Network Ops | update | 2032-12-31 | 2029-12-31 | 2029-12-31 | Schedule the vendor's PQC-capable firmware/software update, enable it, and verify the negotiated algorithms after the change. | — |

**Replacement budget by year:** 2029: 425,000

## Third-party / vendor crypto risk

Systems whose crypto only the vendor can change. Ask for PQC roadmaps and put crypto-agility in contracts.

| Vendor | Rating | Systems | Needed by | Issues |
|---|---|---|---|---|
| Example Payments Vendor | high | swift-gateway | 2029-12-31 | PQC roadmap unknown. No contractual commitment to crypto-agility. |
| Example Networks | high | branch-vpn | 2029-12-31 | Vendor has no PQC roadmap. Support ends 2029-06-30, before the PQC deadline. No contractual commitment to crypto-agility. |
| Example SaaS | medium | hr-saas | 2031-12-31 | PQC roadmap claimed but not verified. No contractual commitment to crypto-agility. |

Actions:

- **Example Payments Vendor**: Ask the vendor for its PQC roadmap and dates.
- **Example Payments Vendor**: Add contract clauses at the contract renewal on 2027-09-30: PQC support (hybrid ML-KEM for key establishment, ML-DSA for signatures) by an agreed date; Algorithms and parameters changeable by configuration, without a new product version (crypto-agility); A CycloneDX CBOM delivered with each release; Notification of cryptographic vulnerabilities and a fix or workaround within agreed days.
- **Example Networks**: Escalate with the vendor; if no plan by the next renewal, start selecting a replacement.
- **Example Networks**: Plan migration off this product before support ends.
- **Example Networks**: Add contract clauses at the contract renewal on 2027-03-31: PQC support (hybrid ML-KEM for key establishment, ML-DSA for signatures) by an agreed date; Algorithms and parameters changeable by configuration, without a new product version (crypto-agility); A CycloneDX CBOM delivered with each release; Notification of cryptographic vulnerabilities and a fix or workaround within agreed days.
- **Example SaaS**: Ask for evidence: release notes naming ML-KEM / ML-DSA, a lab test of the release, and the crypto module's validation (e.g. FIPS 140-3 / CMVP certificate) before counting on it.
- **Example SaaS**: Add contract clauses at the next renewal: PQC support (hybrid ML-KEM for key establishment, ML-DSA for signatures) by an agreed date; Algorithms and parameters changeable by configuration, without a new product version (crypto-agility); A CycloneDX CBOM delivered with each release; Notification of cryptographic vulnerabilities and a fix or workaround within agreed days.

