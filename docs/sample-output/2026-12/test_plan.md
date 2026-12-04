# PQC test plan: Nile Example Bank

Prove each change before switching. Record results in the inventory (`pqc_tests`) or on the Excel Systems sheet; a system is ready to switch when every applicable test has passed (or is n/a with a reason).

**0 of 12** systems with asymmetric crypto are ready to switch.

| System | Owner | Passed | Next test |
|---|---|---|---|
| Payments messaging gateway (`swift-gateway`) | Payments | 0/6 | Interoperability |
| Core banking database (`core-banking-db`) | Core Systems | 0/5 | Interoperability |
| Online banking portal (`online-banking`) | Digital Channels | 0/6 | Interoperability |
| Branch site-to-site VPN (`branch-vpn`) | Network Ops | 0/6 | Interoperability |
| Data-center MACsec links (`dc-macsec`) | Network Ops | 0/5 | Interoperability |
| Internal issuing CA (`internal-pki`) | Security Engineering | 0/5 | Interoperability |
| Mobile app API gateway (`mobile-api`) | Digital Channels | 0/6 | Interoperability |
| ATM firmware signing (`atm-firmware`) | Channels Engineering | 0/5 | Interoperability |
| Remote admin VPN (WireGuard) (`remote-access-wg`) | Infrastructure | 0/5 | Interoperability |
| Offsite backup archive (`backup-archive`) | Infrastructure | 0/5 | Interoperability |
| HR SaaS (email login) (`hr-saas`) | HR IT | 0/6 | Interoperability |
| Server administration (SSH) (`admin-ssh`) | Infrastructure | 0/6 | Interoperability |

## What each test proves

- **Interoperability** (`interop`): Every client, peer and middlebox (load balancer, firewall, TLS inspection, monitoring) still connects with the hybrid/PQC setting enabled, and legacy clients fall back as intended.
- **Performance and size** (`performance`): Handshake latency, CPU, memory and message size stay within limits: ML-KEM keys and ML-DSA signatures are much larger (fragmentation, MTU, certificate size limits, HSM throughput).
- **Rollback** (`rollback`): The previous configuration can be restored in minutes with a tested, documented procedure.
- **Crypto module validation** (`module`): The crypto module (library, HSM, firmware) is the validated version and its validation covers ML-KEM / ML-DSA (e.g. FIPS 140-3 CMVP certificate), or the gap is recorded as an exception.
- **Negotiated algorithm verified** (`negotiation`): Measured on the wire, not taken from the configuration: the session actually uses the PQC or hybrid group (e.g. X25519MLKEM768) and no weaker fallback is offered to clients that support it.
- **Signature chain and verifiers** (`signatures`): Every verifier (browsers, clients, devices, boot loaders, partners) accepts the new signatures and certificate chain, including revocation and timestamping.

## Payments messaging gateway (`swift-gateway`)

| Test | Status | How |
|---|---|---|
| Interoperability | not-started | Run the client and partner list against a staging copy with the PQC setting on; include TLS inspection and monitoring. |
| Performance and size | not-started | Compare handshake time, CPU and packet sizes before/after under peak load; watch for fragmentation. |
| Rollback | not-started | Rehearse the rollback in staging and time it; record the steps in the change ticket. |
| Crypto module validation | not-started | Record the library / HSM / firmware version and its validation certificate; ask the vendor if it is not published (see vendor_questionnaire.md). |
| Negotiated algorithm verified | not-started | `openssl s_client -connect host:443 -groups X25519MLKEM768` (OpenSSL 3.5+) shows the negotiated group; re-run the PQC-Compass TLS scan (`scan-tls`) and keep its output as evidence. |
| Signature chain and verifiers | not-started | Present an ML-DSA (or composite) certificate from a test CA to each client type and record which accept it. |

## Core banking database (`core-banking-db`)

| Test | Status | How |
|---|---|---|
| Interoperability | not-started | Run the client and partner list against a staging copy with the PQC setting on; include TLS inspection and monitoring. |
| Performance and size | not-started | Compare handshake time, CPU and packet sizes before/after under peak load; watch for fragmentation. |
| Rollback | not-started | Rehearse the rollback in staging and time it; record the steps in the change ticket. |
| Crypto module validation | not-started | Record the library / HSM / firmware version and its validation certificate; ask the vendor if it is not published (see vendor_questionnaire.md). |
| Negotiated algorithm verified | not-started | `openssl s_client -connect host:443 -groups X25519MLKEM768` (OpenSSL 3.5+) shows the negotiated group; re-run the PQC-Compass TLS scan (`scan-tls`) and keep its output as evidence. |

## Online banking portal (`online-banking`)

| Test | Status | How |
|---|---|---|
| Interoperability | not-started | Run the client and partner list against a staging copy with the PQC setting on; include TLS inspection and monitoring. |
| Performance and size | not-started | Compare handshake time, CPU and packet sizes before/after under peak load; watch for fragmentation. |
| Rollback | not-started | Rehearse the rollback in staging and time it; record the steps in the change ticket. |
| Crypto module validation | not-started | Record the library / HSM / firmware version and its validation certificate; ask the vendor if it is not published (see vendor_questionnaire.md). |
| Negotiated algorithm verified | not-started | `openssl s_client -connect host:443 -groups X25519MLKEM768` (OpenSSL 3.5+) shows the negotiated group; re-run the PQC-Compass TLS scan (`scan-tls`) and keep its output as evidence. |
| Signature chain and verifiers | not-started | Present an ML-DSA (or composite) certificate from a test CA to each client type and record which accept it. |

## Branch site-to-site VPN (`branch-vpn`)

| Test | Status | How |
|---|---|---|
| Interoperability | not-started | Run the client and partner list against a staging copy with the PQC setting on; include TLS inspection and monitoring. |
| Performance and size | not-started | Compare handshake time, CPU and packet sizes before/after under peak load; watch for fragmentation. |
| Rollback | not-started | Rehearse the rollback in staging and time it; record the steps in the change ticket. |
| Crypto module validation | not-started | Record the library / HSM / firmware version and its validation certificate; ask the vendor if it is not published (see vendor_questionnaire.md). |
| Negotiated algorithm verified | not-started | Check the IKE SA: proposal shows the ML-KEM additional key exchange (RFC 9370) or the PPK in use. |
| Signature chain and verifiers | not-started | Present an ML-DSA (or composite) certificate from a test CA to each client type and record which accept it. |

## Data-center MACsec links (`dc-macsec`)

| Test | Status | How |
|---|---|---|
| Interoperability | not-started | Run the client and partner list against a staging copy with the PQC setting on; include TLS inspection and monitoring. |
| Performance and size | not-started | Compare handshake time, CPU and packet sizes before/after under peak load; watch for fragmentation. |
| Rollback | not-started | Rehearse the rollback in staging and time it; record the steps in the change ticket. |
| Crypto module validation | not-started | Record the library / HSM / firmware version and its validation certificate; ask the vendor if it is not published (see vendor_questionnaire.md). |
| Negotiated algorithm verified | not-started | Check the MKA session: CAK derived from a quantum-safe source (EAP-TLS 1.3 hybrid or a PPK). |

## Internal issuing CA (`internal-pki`)

| Test | Status | How |
|---|---|---|
| Interoperability | not-started | Run the client and partner list against a staging copy with the PQC setting on; include TLS inspection and monitoring. |
| Performance and size | not-started | Compare handshake time, CPU and packet sizes before/after under peak load; watch for fragmentation. Measure HSM signing/decapsulation rate. |
| Rollback | not-started | Rehearse the rollback in staging and time it; record the steps in the change ticket. |
| Crypto module validation | not-started | Record the library / HSM / firmware version and its validation certificate; ask the vendor if it is not published (see vendor_questionnaire.md). |
| Signature chain and verifiers | not-started | Issue ML-DSA (or composite) test certificates from a test CA; validate the chain, OCSP/CRL and timestamping with each relying party. |

## Mobile app API gateway (`mobile-api`)

| Test | Status | How |
|---|---|---|
| Interoperability | not-started | Run the client and partner list against a staging copy with the PQC setting on; include TLS inspection and monitoring. |
| Performance and size | not-started | Compare handshake time, CPU and packet sizes before/after under peak load; watch for fragmentation. |
| Rollback | not-started | Rehearse the rollback in staging and time it; record the steps in the change ticket. |
| Crypto module validation | not-started | Record the library / HSM / firmware version and its validation certificate; ask the vendor if it is not published (see vendor_questionnaire.md). |
| Negotiated algorithm verified | not-started | `openssl s_client -connect host:443 -groups X25519MLKEM768` (OpenSSL 3.5+) shows the negotiated group; re-run the PQC-Compass TLS scan (`scan-tls`) and keep its output as evidence. |
| Signature chain and verifiers | not-started | Present an ML-DSA (or composite) certificate from a test CA to each client type and record which accept it. |

## ATM firmware signing (`atm-firmware`)

| Test | Status | How |
|---|---|---|
| Interoperability | not-started | Run the client and partner list against a staging copy with the PQC setting on; include TLS inspection and monitoring. |
| Performance and size | not-started | Compare handshake time, CPU and packet sizes before/after under peak load; watch for fragmentation. Measure HSM signing/decapsulation rate. |
| Rollback | not-started | Rehearse the rollback in staging and time it; record the steps in the change ticket. |
| Crypto module validation | not-started | Record the library / HSM / firmware version and its validation certificate; ask the vendor if it is not published (see vendor_questionnaire.md). |
| Signature chain and verifiers | not-started | Sign a test build with the new key and verify it on every device model and boot loader still in use. |

## Remote admin VPN (WireGuard) (`remote-access-wg`)

| Test | Status | How |
|---|---|---|
| Interoperability | not-started | Run the client and partner list against a staging copy with the PQC setting on; include TLS inspection and monitoring. |
| Performance and size | not-started | Compare handshake time, CPU and packet sizes before/after under peak load; watch for fragmentation. |
| Rollback | not-started | Rehearse the rollback in staging and time it; record the steps in the change ticket. |
| Crypto module validation | not-started | Record the library / HSM / firmware version and its validation certificate; ask the vendor if it is not published (see vendor_questionnaire.md). |
| Negotiated algorithm verified | not-started | Check the IKE SA: proposal shows the ML-KEM additional key exchange (RFC 9370) or the PPK in use. |

## Offsite backup archive (`backup-archive`)

| Test | Status | How |
|---|---|---|
| Interoperability | not-started | Run the client and partner list against a staging copy with the PQC setting on; include TLS inspection and monitoring. |
| Performance and size | not-started | Compare handshake time, CPU and packet sizes before/after under peak load; watch for fragmentation. |
| Rollback | not-started | Rehearse the rollback in staging and time it; record the steps in the change ticket. |
| Crypto module validation | not-started | Record the library / HSM / firmware version and its validation certificate; ask the vendor if it is not published (see vendor_questionnaire.md). |
| Negotiated algorithm verified | not-started | `openssl s_client -connect host:443 -groups X25519MLKEM768` (OpenSSL 3.5+) shows the negotiated group; re-run the PQC-Compass TLS scan (`scan-tls`) and keep its output as evidence. |

## HR SaaS (email login) (`hr-saas`)

| Test | Status | How |
|---|---|---|
| Interoperability | not-started | Run the client and partner list against a staging copy with the PQC setting on; include TLS inspection and monitoring. |
| Performance and size | not-started | Compare handshake time, CPU and packet sizes before/after under peak load; watch for fragmentation. |
| Rollback | not-started | Rehearse the rollback in staging and time it; record the steps in the change ticket. |
| Crypto module validation | not-started | Record the library / HSM / firmware version and its validation certificate; ask the vendor if it is not published (see vendor_questionnaire.md). |
| Negotiated algorithm verified | not-started | Check the IKE SA: proposal shows the ML-KEM additional key exchange (RFC 9370) or the PPK in use. |
| Signature chain and verifiers | not-started | Present an ML-DSA (or composite) certificate from a test CA to each client type and record which accept it. |

## Server administration (SSH) (`admin-ssh`)

| Test | Status | How |
|---|---|---|
| Interoperability | not-started | Run the client and partner list against a staging copy with the PQC setting on; include TLS inspection and monitoring. |
| Performance and size | not-started | Compare handshake time, CPU and packet sizes before/after under peak load; watch for fragmentation. |
| Rollback | not-started | Rehearse the rollback in staging and time it; record the steps in the change ticket. |
| Crypto module validation | not-started | Record the library / HSM / firmware version and its validation certificate; ask the vendor if it is not published (see vendor_questionnaire.md). |
| Negotiated algorithm verified | not-started | `ssh -vv host` and check `kex: algorithm: mlkem768x25519-sha256` (or sntrup761x25519-sha512). |
| Signature chain and verifiers | not-started | Present an ML-DSA (or composite) certificate from a test CA to each client type and record which accept it. |
