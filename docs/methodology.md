# Methodology

PQC-Compass turns a cryptographic inventory into three things an organisation can act on: a standard
**CBOM**, a **prioritised risk register**, and a **phased roadmap** with measurable progress. This page
explains every rule and number so results can be audited and tuned.

Standards baseline: checked on 3 December 2026.

## 1. Design principles

1. **Deterministic rules.** Classification, scoring, roadmap, simulation and agility are deterministic Python
   (`pqc_compass/core`). The same inventory always gives the same result, and every number traces to a rule.
2. **Build on standards, don't invent formats.** Output is CycloneDX 1.7 CBOM (validated against the official
   JSON schema in the test suite). Algorithm status follows NIST.
3. **Offline-first and private.** No network is needed to assess, and no data leaves the server. Live scanning
   is opt-in.
4. **Unknown is a result, not a guess.** Anything the rules don't recognise is flagged `UNKNOWN` for review.

## 2. Classification (`core/classifier.py`)

Each algorithm is classified in the *role* it plays (protocol, key_exchange, signature, cipher, hash, mac).

| Status | Meaning | Examples |
|---|---|---|
| `broken` | Insecure today, quantum or not | MD5, SHA-1, RC4, 3DES, AES-ECB, RSA < 2048, DH < 2048, TLS 1.0/1.1, IKEv1, SIKE/SIDH, Rainbow |
| `vulnerable` | Secure today, broken by Shor's algorithm on a CRQC | RSA, ECDSA, EdDSA, ECDH/X25519, FFDH, TLS 1.2 (cannot negotiate hybrid groups) |
| `hybrid` | Classical + PQC combined; safe if either holds | X25519MLKEM768, mlkem768x25519-sha256, sntrup761x25519-sha512 |
| `resistant` | Quantum-resistant | ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS, FN-DSA, HQC, Classic McEliece, FrodoKEM, AES-128/192/256, ChaCha20, SHA-2, SHA-3, TLS 1.3, IKEv2 |
| `unknown` | Not recognised | proprietary or misspelled entries |

Basis:

- **NIST IR 8547 (final, 27 October 2026).** All quantum-vulnerable public-key algorithms (RSA, ECDSA, EdDSA,
  DH, ECDH, MQV), *regardless of key size*, are **deprecated after 2030 and disallowed after 2035**. The
  November 2024 draft let 128-bit-strength parameters (e.g. RSA-3072, P-256) run until 2035; the final removed that.
  AES, SHA-2 and SHA-3 stay approved. Ascon (SP 800-232) was added.
- **FIPS 203 / 204 / 205** (ML-KEM, ML-DSA, SLH-DSA, August 2024). ML-KEM-768 is the NIST default
  parameter set; CNSA 2.0 requires ML-KEM-1024. HQC was selected as a backup KEM (March 2025); FN-DSA
  (Falcon) is being standardised.
- **SP 800-208** for LMS/XMSS (firmware and code signing).
- **SP 800-131A** for classically broken algorithms and key lengths.
- **TLS:** US agencies must support TLS 1.3 by 2 January 2030 (OMB M-26-15 / SP 800-52). The standard
  quantum-safe mechanism is hybrid X25519 + ML-KEM-768 in TLS 1.3.

AES-128 is `resistant`: Grover's algorithm gives at most a square-root speed-up that NIST does not consider a
reason to migrate. The tool still recommends AES-256 for data with 10+ years of confidentiality.

**PQC families.** Post-quantum algorithms rest on different hard problems, and early candidates have failed:
SIKE/SIDH (isogenies) and Rainbow (multivariate) were broken in 2022 by *classical* attacks, so they are `broken`.
The tool recognises lattice schemes (ML-KEM, ML-DSA, FN-DSA, NTRU Prime as used in OpenSSH's sntrup761x25519 hybrid,
FrodoKEM), code-based schemes (HQC, Classic McEliece; McEliece and FrodoKEM are not NIST FIPS, ISO standardisation
is in progress) and hash-based signatures (SLH-DSA, LMS/XMSS). If every public-key PQC algorithm in use is
lattice-based, the crypto-agility section adds a note: keep a tested backup from another family and make sure systems
can switch by configuration (section 9).

CycloneDX `nistQuantumSecurityLevel` is set from the parameter set (ML-KEM-512/768/1024 = 1/3/5,
ML-DSA-44/65/87 = 2/3/5, AES-128/192/256 = 1/3/5). Quantum-vulnerable algorithms get 0.

## 3. Risk score (`core/risk_engine.py`): NIST SP 800-30 and FIPS 199

The score follows the risk model of **NIST SP 800-30 Rev.1** (*Guide for Conducting Risk Assessments*): risk is a
combination of the **likelihood** of a threat event and its **impact**, each on SP 800-30's five-level scale
(Very Low, Low, Moderate, High, Very High). Impact is categorised per security objective as in **FIPS 199**.

**Threat events.** Each system faces up to two, one per FIPS 199 objective:

| Event | Algorithms that create it | Why |
|---|---|---|
| Loss of confidentiality | key exchange, cipher, protocol that are broken, quantum-vulnerable or unclassified | Recorded traffic and data can be decrypted later (harvest now, decrypt later), so this exists today |
| Loss of integrity / authenticity | signature, hash, MAC that are broken, quantum-vulnerable or unclassified | Forged signatures or certificates once a CRQC exists (or now, if already broken) |

Quantum-safe algorithms (resistant or hybrid) create no event, so a system with none scores 0.

**Step by step, per event:**

| Step | SP 800-30 element | How PQC-Compass sets it |
|---|---|---|
| 1. Likelihood of initiation | Table G-2 (adversarial) | Exposure: internet Very High, partner High, internal Moderate, isolated Low |
| 2. Likelihood of adverse impact | Table G-4, with the vulnerability severity and predisposing conditions of Appendix F | Broken today: Very High. Quantum-vulnerable confidentiality: Mosca's ratio `t = (x + y) / z` on the semi-quantitative scale (t ≥ 0.96 Very High, ≥ 0.80 High, ≥ 0.21 Moderate, ≥ 0.05 Low, else Very Low), one level higher without forward secrecy. Quantum-vulnerable integrity: one level lower than the same ratio. Unclassified: Moderate |
| 3. Overall likelihood | Table G-5 (initiation × adverse impact) | Used as published |
| 4. Impact | FIPS 199 (low, moderate, high) per objective, with SP 800-30's Very High (Table H-3) | From criticality (low → Low, medium → Moderate, high → High), or set per system with `impact_confidentiality` / `impact_integrity`. PKI and code signing get Very High integrity impact: a forged root or signing key harms every system that trusts it |
| 5. Level of risk | Table I-2 (likelihood × impact) | Used as published |
| 6. System level | FIPS 199 high-water mark | The higher of the two events |

x = years the data must stay secret, y = migration time from crypto-agility (high 1, medium 2, low 4, hard-coded 6
years), z = years until a CRQC is assumed to exist (threat scenario, section 3c).

Tables used (rows and columns from Very Low to Very High):

```
Table G-5  overall likelihood            Table I-2  level of risk
initiation \ adverse  VL  L  M  H  VH    likelihood \ impact  VL  L  M  H  VH
Very High             L   M  H  VH VH    Very High           VL  L  M  H  VH
High                  L   M  M  H  VH    High                VL  L  M  H  VH
Moderate              L   L  M  M  H     Moderate            VL  L  M  M  H
Low                   VL  L  L  M  M     Low                 VL  L  L  L  M
Very Low              VL  VL VL L  L     Very Low            VL  VL VL L  L
```

**Score (0-100).** SP 800-30 gives each level a semi-quantitative range: Very Low 0-4, Low 5-20, Moderate 21-79,
High 80-95, Very High 96-100. The score always lies in the range of the system's level, so the number and the
NIST level never disagree:

```
score = low + (high − low) × (context + value(adverse impact) / 10) / 2
value  = SP 800-30 semi-quantitative value of the likelihood of adverse impact (VL 0, L 2, M 5, H 8, VH 10)
context = base + 0.15·P·(1 − base),  base = 0.40·L + 0.25·E + 0.20·A + 0.15·C   (weights sum to 1)
```

with L = `min(1, t)`, E exposure (internet 1.0, partner 0.7, internal 0.4, isolated 0.15), A agility difficulty
(high 0.2, medium 0.5, low 0.8, hard-coded 1.0), C criticality (high 1.0, medium 0.6, low 0.3) and P = 1 when a
session system (TLS, VPN, SSH, email, app) uses static RSA key transport or static (EC)DH (section 3b).

Priority follows the level: **critical** = Very High (score ≥ 96), **high** = High (≥ 80), **medium** = Moderate
(≥ 21), **low** = Low or Very Low (> 0), **none** = no quantum-exposed algorithm.

### What NIST defines and what is our calibration

NIST publishes the scales, the tables and the semi-quantitative ranges, but not numeric weights or a PQC-specific
mapping. SP 800-30 says organisations "typically define (or select and tailor from the appendices) the assessment
scales" (Task 1-5) and that "each organization or community will define a risk model appropriate to its view of
risk". This is that tailoring:

| Taken from NIST as published | Our documented calibration (change it in `RiskConfig` or the constants) |
|---|---|
| Five-level scales and their semi-quantitative ranges and values (SP 800-30 Appendices G, H, I) | Exposure → likelihood of initiation |
| Table G-5, overall likelihood | Mosca's ratio thresholds, the forward-secrecy step up and the integrity step down for the likelihood of adverse impact |
| Table I-2, level of risk | Unclassified algorithm = Moderate adverse impact |
| FIPS 199 impact per objective and the high-water mark | Criticality → FIPS 199 impact default; Very High integrity impact for PKI and code signing |
| Mosca's inequality is not NIST, but NIST IR 8547 and the NCCoE SP 1800-38 practice guide prioritise by data lifetime and exposure in the same way | The context weights that order systems *inside* one level |

The context weights only move a system within its level's range; they cannot change the level or the priority.
Both tables are checked against NIST's own reproduction in the NCCoE practice guide NIST SP 1800-1E (Tables 5-5
and 5-6, citing SP 800-30); Table I-2 also matches the DCSA Risk Assessment Report template (Table 6). `tests/test_scoring_model.py`
checks the tables are monotonic, that every score lies in its level's range, that no score drops when a factor
gets worse, and the ordering on ten realistic systems.

**What changes compared with a weighted sum.** A broken TLS 1.0 / 3DES link on a moderate-impact partner system is
*Moderate* (Very High likelihood × Moderate impact), not critical: NIST deliberately caps risk by impact. A system
reaches *critical* only with Very High impact, for example a trust anchor that is easy to reach or a system you
categorise as `very-high` because a breach would harm many customers or organisations at once. In the example bank
the payments gateway and the core banking database are categorised that way.

**Harvest-now-decrypt-later flag (`mosca_at_risk`)**: true when a confidentiality component (protocol, key
exchange, cipher) is broken or vulnerable *and* x + y > z. Traffic recorded today could be read before the
system is migrated.

The context weights are fields of `RiskConfig` and can be changed in code; the four base weights must sum to 1 or
the configuration is rejected. Document any change with the results.

### 3c. Threat horizon and regulatory deadlines are separate (`core/regulatory.py`)

Two dates are often mixed up. **When a CRQC may exist** is a threat estimate and goes into Mosca's inequality.
**When a regulator expects the migration to be done** depends on jurisdiction and sector and goes into roadmap
targets, hardware and vendor "needed by" dates and the deadline-at-risk flag. Neither moves the other.

| Threat scenario (`crqc_scenario`) | CRQC year | Basis |
|---|---|---|
| early | 2030 | Tail-risk planning; the horizon behind the most aggressive public deadlines (Australia, CNSA 2.0 networking) |
| moderate (default) | 2035 | GRI Quantum Threat Timeline Report 2025: a CRQC is "quite possible (28-49%)" within 10 years |
| late | 2040 | Same report: "likely (51-70%)" within 15 years. Accepts the risk of the earlier scenarios |

`crqc_year` sets any other year. The risk appetite picks the default scenario: low → early, medium and high →
moderate (a high appetite is not a reason to assume the threat comes later than experts expect).

| Regulatory profile (`jurisdiction`) | Key establishment | Signatures | Complete | Status |
|---|---|---|---|---|
| reference (default) | 2029-12-31 | 2031-12-31 | 2035-12-31 | Not a legal requirement; built from NIST IR 8547 |
| us-federal | 2029-12-31 | 2031-12-31 | 2035-12-31 | NIST IR 8547, OMB; TLS 1.3 by 2 Jan 2030 |
| us-nss | 2030-12-31 | 2030-12-31 | 2033-12-31 | NSA CNSA 2.0 (networking and firmware signing 2030; web, cloud, OS 2033; all NSS 2035) |
| eu | 2030-12-31 | 2035-12-31 (PKI and code signing 2030-12-31) | 2035-12-31 | Coordinated Implementation Roadmap (June 2025): start by end 2026, high-risk use cases by end 2030 |
| uk | 2031-12-31 | 2035-12-31 | 2035-12-31 | NCSC: discovery and plan by 2028, priority migrations by 2031, all by 2035 |
| canada | 2031-12-31 | 2035-12-31 | 2035-12-31 | Government of Canada roadmap: high priority by 2031, rest by 2035 |
| australia | 2030-12-31 | 2030-12-31 | 2030-12-31 | ASD ISM: stop traditional asymmetric cryptography by end 2030 |
| uae | reference dates | | | National Encryption Policy (Nov 2025) requires approved transition plans for government entities; no completion dates published |

A low risk appetite sets internal targets one year ahead of the regulatory dates. `organization.deadlines`
(`plan`, `key_establishment`, `data`, `signatures`, `trust_anchors`, `complete`) overrides any milestone with your
regulator's date (`trust_anchors` is the signature date for PKI and code signing, the general signature date unless set);
the sector is recorded and flags when a sector regulator usually expects the earlier milestones. Each system gets
`needed_by` (key-establishment date if confidentiality crypto is open, else the signature date, or the trust-anchor
date for PKI and code signing, else completion); vendor and hardware plans use the same dates
and `deadline_at_risk` when assessment date + migration estimate passes it. The profiles are a starting point:
confirm the dates with your regulator.

### 3b. Forward secrecy vs harvest-now-decrypt-later

Recorded TLS traffic can be decrypted later in two ways, and they need different fixes:

| Key exchange | Stolen server private key | Quantum computer | Passive decryption with the server key |
|---|---|---|---|
| Static RSA key transport (no PFS) | decrypts **all** recorded sessions | decrypts all recorded sessions | works (this is how Wireshark / IDS key-based decryption works) |
| ECDHE / DHE (forward secrecy) | old sessions stay safe | each recorded key exchange can be solved | does not work |
| Hybrid X25519MLKEM768 | old sessions stay safe | old sessions stay safe | does not work |

So forward secrecy protects against key theft, but **not** against a quantum computer, because ECDHE is elliptic-curve
cryptography. Systems without forward secrecy get the extra factor P and a dedicated finding ("No forward secrecy");
the fix is to remove non-ephemeral suites now and then move to hybrid ML-KEM.

The same fact matters for security operations: passive decryption by an IDS or network monitor already fails for most
traffic (most sites use forward secrecy) and cannot work with ML-KEM. Only an authorised inline inspection device that
itself supports ML-KEM, or logging at the TLS termination point / endpoint, keeps visibility. The remediation playbook
therefore has a *visibility* stage before hybrid rollout (section 7).

### Interim protection (compensating controls)

Some systems cannot be migrated soon: the algorithm is hard-coded in firmware, the vendor has no PQC release,
or the hardware must be replaced. The NSA's December 2026 advisory (see references) tells NSS owners to inventory
cryptographic dependencies, assess risk, then triage and "implement mitigations now", and to plan for fielded
equipment "including hardware replacement when necessary". PQC-Compass turns that into an explicit interim step.

A system gets `interim_controls` when its score is **≥ 30** and either its crypto-agility is **low / hard-coded**
or it is already **at harvest-now-decrypt-later risk**. The recommended controls depend on the system:

- always: isolate it in its own segment with an allow-list; log and monitor; record a dated risk exception with the
  replacement plan (vendor PQC release or hardware replacement);
- internet/partner-exposed with weak key exchange: front it with a PQC-capable gateway or reverse proxy
  (TLS 1.3 + X25519MLKEM768);
- VPN, database, storage, application, IoT: carry its traffic inside a PQC-capable tunnel (IKEv2 + ML-KEM, RFC 9370);
- data that must stay secret 10+ years: minimise and re-encrypt what is stored;
- signing systems and PKI: keep keys in an HSM, restrict signing, monitor for unexpected certificates/artefacts.

When controls are in place, list them under `compensating_controls` in the inventory. That moves the
*Interim protection* phase forward but **does not lower the risk score**: the crypto is still quantum-vulnerable,
so the system stays in the register until it is really migrated.

## 4. Readiness metrics (what "results" means)

| Metric | Definition |
|---|---|
| **Quantum readiness %** (components) | Share of all crypto components that are `resistant` or `hybrid`. Easy to understand, but symmetric crypto inflates it: 80 AES-256 and 20 RSA components read as 80%. |
| **Critical systems ready %** | Share of critical systems (criticality high, or type `pki` / `code_signing`) whose asymmetric crypto (key exchange, signature, protocol) is all ready. |
| **Risk-weighted readiness %** | Components weighted by system criticality × exposure × role (asymmetric 1.0, symmetric/hash/MAC 0.25). The 80/20 example reads 50%. |
| **Critical blockers** | Critical systems with quantum-vulnerable asymmetric crypto and at least one reason it cannot simply be switched: broken crypto, low or hard-coded agility, hardware without (verified) PQC support, a vendor without a verified roadmap, a migration estimate past the deadline, or unclassified algorithms. Listed by name with the reasons. |
| **Quantum risk removed %** | `1 − Σ score / Σ worst-case score`, where worst case is the same system with every algorithm broken (likelihood of adverse impact Very High) for the objectives it has crypto for. Reaches 100% only when no quantum-vulnerable crypto is left. |
| **Systems fully ready %** | Systems whose every component is ready. |
| **Phase progress %** | Per roadmap phase, ready components in that phase's scope (see below). |

Run with `--history history.json` on each re-assessment (change `assessment_date` in the inventory). The
dashboard then shows the trend and the change since the last run.

## 5. Roadmap (`core/roadmap_gen.py`)

Phases follow the order in NIST IR 8547 and OMB M-26-15 (discover, then key establishment, then signatures).
Work items inside a phase are sorted by system risk score.

| # | Phase | Scope measured | Target |
|---|---|---|---|
| 0 | Foundation: inventory, ownership, governance | all components known (not `unknown`) | assessment + 3 months |
| 1 | Quick wins: remove crypto broken today | no `broken` component | assessment + 6 months |
| 2 | Interim protection until migration | at-risk, hard-to-migrate systems that list applied `compensating_controls` | assessment + 6 months |
| 3 | Key establishment (HNDL) | protocol + key-exchange components ready | profile `key_establishment` (reference: 31 Dec 2029) |
| 4 | Data at rest, applications, crypto-agility | cipher/hash/mac components ready; refactor hard-coded/low-agility systems with score ≥ 30 | profile `data` (reference: 31 Dec 2030) |
| 5 | Signatures and PKI | signature components ready | profile `signatures` (reference: 31 Dec 2031) |

Dates come from the regulatory profile (section 3c), not from one country's rules.

## 6. TLS configuration and cipher suites (`core/tls_profile.py`)

A server is only as strong as the weakest thing it is willing to negotiate. Strength depends on the protocol
version, the cipher suites (the list of encryption and hashing algorithms a system supports, used to negotiate
encryption) and, for quantum safety, the key-exchange *groups*. In TLS 1.3 the post-quantum part is a group:
X25519MLKEM768 is negotiated exactly like X25519, so moving to PQC is a TLS configuration change done in the same
places as cipher-suite hardening (Apache/Nginx config files, OpenSSL config, Windows Group Policy / registry).

An asset can carry a `tls:` block (from `scan-tls`, testssl.sh or the server config) listing what it **accepts**:
`versions`, `cipher_suites` (OpenSSL or IANA names) and `groups` (server preference order when known). Every entry
becomes a classifier component (TLS 1.0 -> broken protocol, X25519 -> quantum-vulnerable key exchange, 3DES ->
broken cipher, RSA key transport -> vulnerable), so it feeds the same score, readiness and roadmap.

Cipher-suite hygiene issues are reported separately:

| Issue | Severity | Roadmap phase |
|---|---|---|
| SSLv2/v3, TLS 1.0/1.1 offered | high | Quick wins (via the broken protocol component) |
| TLS 1.3 not offered (hybrid ML-KEM impossible) | high | Key establishment |
| Export, NULL, anonymous, RC4, DES/3DES, MD5 suites | high | Quick wins (via the broken cipher component) |
| No forward secrecy (static RSA/ECDH key exchange), CBC with HMAC-SHA1 | medium | Quick wins (work item) |
| No hybrid ML-KEM group offered | high | Key establishment |
| Hybrid offered but a classical group preferred | medium | Key establishment |
| Only ML-KEM groups offered (enforced) | info | check legacy clients |
| Hybrid offered but classical groups still accepted (`classical-fallback`) | info | Key establishment, enforce stage |
| TLS 1.0/1.1 accepted next to TLS 1.3 (`version-downgrade`) | medium | Quick wins |

**Downgrade.** TLS 1.3 signs the whole handshake, so an active attacker cannot make two hybrid-capable peers fall
back to a classical group today. That protection rests on the certificate signature (RSA/ECDSA): once a quantum
computer can forge it, any classical group the server still accepts becomes a downgrade path. Hence the roadmap:
offer hybrid with a fallback first (compatibility), then remove classical groups and move the certificate to ML-DSA
when the observe logs show no legacy clients. Old protocol versions accepted next to TLS 1.3 are flagged separately
(disable them; honour TLS_FALLBACK_SCSV, RFC 7507, until then).

**Web PKI hardening** (public HTTPS sites; `scan-tls` fills these fields, or set them under `tls:`):

| Field | Finding when | Fix |
|---|---|---|
| `hsts` | header missing, or max-age under 6 months; info if no includeSubDomains | `Strict-Transport-Security: max-age=31536000; includeSubDomains` |
| `caa` | no CAA record for the name or its parents | CAA records naming only your CAs, plus `iodef` |
| `ct_scts` | certificate has no embedded Certificate Transparency SCTs | publicly trusted CA that logs to CT; monitor CT logs |
| `hpkp` | the Public-Key-Pins header is sent | remove it: HPKP is obsolete and pins can lock users out during a certificate or PQC algorithm change |

These are prevention and detection controls around the certificate and protocol (stripping to HTTP, rogue
issuance); they go to the quick-wins phase. HPKP is deliberately *not* recommended.

**TLS inspection** (`tls_inspection: {mode, pqc_support, decrypt_mirror}` per system). Encrypted traffic that nothing
inspects is invisible to the IPS/antivirus/application-control features of the firewall, so the tool records it:

| Situation | Severity | Why |
|---|---|---|
| inline device that cannot negotiate ML-KEM (`pqc_support: no` / `update`) | high / medium | it strips PQC (downgrades to classical) or breaks hybrid handshakes |
| inline, PQC support unknown | medium | test a hybrid handshake through it before the hybrid stage |
| passive decryption with the server key | medium | already fails with ECDHE and cannot work with ML-KEM |
| inline without decrypt mirroring | info | feed IDS/NDR from the device's decrypt mirror port, never with server keys |
| no inspection | info | decide with legal/privacy: PQC-capable inline inspection, or logs at termination points and endpoints |

Inspection findings are work items in the key-establishment phase and appear in the visibility stage of each playbook.
`scan-tls` enumerates versions (one handshake each), TLS 1.0-1.2 suites (one handshake per suite the local
OpenSSL knows) and groups (`openssl s_client -groups`, one per group). Legacy suites missing from the local
OpenSSL (3DES, RC4, export on OpenSSL 3.x) and PQC groups on an `openssl` CLI older than 3.5 are reported as
not tested rather than guessed; use testssl.sh for a complete legacy sweep. Only scan systems you are authorised to test.

## 7. Remediation playbook and client compatibility (`core/remediation.py`)

Strong settings break old clients: both sides must share a protocol, suite and group. So every system with
quantum-vulnerable key exchange gets a playbook in `remediation.md` with **where to change it** for its
`platform` and four stages:

1. **Observe**: log negotiated protocol / suite / group (e.g. nginx `$ssl_protocol $ssl_cipher $ssl_curve`), list
   legacy clients (`legacy_clients:` in the inventory), give each an owner and an upgrade or exception.
2. **Visibility**: review every security tool that sees this traffic. Inline TLS inspection (NGFW, TLS proxy, WAF,
   re-encrypting load balancer) must support ML-KEM on both sides, or it will strip PQC or drop the larger handshake.
   Passive decryption with server keys already fails under forward secrecy and will not work with PQC: replace it with
   logs at the TLS termination point (protocol, cipher, group, SNI) or endpoint telemetry. The SOC signs off.
3. **Hybrid**: offer X25519MLKEM768 first with a classical fallback (X25519, P-256) and remove weak suites. Old
   clients keep working; new clients get quantum-safe key exchange.
4. **Enforce** (optional): TLS 1.3 + ML-KEM groups only, once legacy traffic is ~0 for a full business cycle.

| Platform | Where | Hybrid setting | Requirement |
|---|---|---|---|
| nginx | `nginx.conf` / `sites-enabled/<site>` | `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` | built with OpenSSL 3.5+ |
| Apache httpd | `ssl.conf` / `<site>-ssl.conf` | `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1` | mod_ssl with OpenSSL 3.5+ |
| HAProxy | `haproxy.cfg` bind line | `curves X25519MLKEM768:X25519:P-256` | built with OpenSSL 3.5+ |
| OpenSSL (system) | `openssl.cnf` `[system_default_sect]` | `Groups = X25519MLKEM768:X25519:prime256v1` | OpenSSL 3.5+ (already the default list) |
| Windows / IIS (Schannel) | GPO *Network > SSL Configuration Settings > ECC Curve Order* (and *SSL Cipher Suite Order*); registry `HKLM\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002` | `Enable-TlsEccCurve -Name "X25519_MLKEM768" -Position 0` | Server 2025 / Win 11 24H2+ with July 2026 updates; off by default; TLS 1.3 only |
| Java | JVM options | `-Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp256r1` | JDK 27+ (JEP 527, on by default) |
| OpenSSH | `sshd_config` | `KexAlgorithms mlkem768x25519-sha256,...` | OpenSSH 9.9+ (default in 10.0) |
| strongSwan | `swanctl.conf` | `proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768` | strongSwan 6.0+ |

Pitfalls the playbook calls out: a classical-only group list silently disables the hybrid on OpenSSL 3.5+; one
unknown group name stops nginx from starting (always `nginx -t`); the larger ClientHello can trip middleboxes and
TLS-inspection proxies. Windows steps rely on secondary reporting of Microsoft's July 2026 release: confirm on
Microsoft Learn before production.

## 8. Hardware gaps, MACsec and preshared keys

### Verifying PQC claims

A vendor's "yes, it supports PQC" is a claim until someone checks the firmware/software version, the PQC
configuration actually enabled and the crypto module (for example its FIPS 140-3 validation). So
`hardware_pqc_support: yes|update` and a vendor `pqc_roadmap: yes` count in full only with
`pqc_support_verified: yes` / vendor `verified: yes`. Until then: the agility PQC-capability factor is capped at
0.5 (the same as no information), the break simulation plans the system like `unknown` (+30 days), the hardware
plan lists it as "verify", the vendor is rated at least medium with an evidence request, and on a critical system
it is a blocker. Components measured by `scan-tls` are evidence in themselves.

### Hardware PQC-support gaps (`core/hardware.py`)

Some systems cannot be fixed by configuration: the firmware, hardware root of trust or crypto engine does not support
ML-KEM / ML-DSA. Inventory fields `hardware_pqc_support` (`yes` | `update` | `no` | `unknown`), `end_of_support` and
`replacement_cost` produce a **hardware replacement plan** (appended to `roadmap.md`, plus `hardware_plan.json`):

| Situation | Status | Due |
|---|---|---|
| Needs a vendor update | on-track | PQC deadline |
| Cannot do PQC, end of support before the PQC deadline | on-track | end of support (put FIPS 203/204 in the purchase spec) |
| Cannot do PQC, end of support after the deadline (or none) | at-risk | PQC deadline: replace early or record an exception |
| Cannot do PQC, already out of support | out-of-support | +6 months, isolate meanwhile |
| Not known (network devices, IoT, MACsec, appliances) | ask-vendor | +3 months |

The PQC deadline is 31 Dec 2029 when confidentiality crypto (key exchange, protocol, cipher) is open, and 31 Dec 2031
when only signatures are. Costs are summed per due year. A device recorded as `no` also triggers interim protection.

### MACsec and EAP-TLS

MACsec (IEEE 802.1AE) encrypts links with symmetric GCM-AES, so the data path is quantum-resistant; the question is
how the connectivity association key (CAK) is obtained. A random 256-bit static CAK is already quantum-resistant; a
CAK derived through 802.1X EAP-TLS is only as safe as that TLS handshake. EAP-TLS 1.2 is classified quantum-vulnerable;
EAP-TLS 1.3 (RFC 9190) can negotiate hybrid ML-KEM. Asset type `macsec` gets a playbook: GCM-AES-XPN-256, EAP-TLS 1.3
with X25519MLKEM768 on the RADIUS server and supplicants, static CAK as an interim option for critical links.

### Post-quantum preshared keys

Mixing a high-entropy preshared key into a classical key exchange keeps recorded traffic confidential even if the
classical part is broken, provided the PSK was never exposed. It is the standard interim measure for VPNs that cannot do
ML-KEM yet:

- **IKEv2/IPsec**: RFC 8784 post-quantum preshared keys (PPK), recorded as e.g. `key_exchange: ECDH-P384+PPK`;
- **WireGuard**: the `PresharedKey` per peer (`wg genpsk`), ideally rotated by a PQ key exchange such as Rosenpass,
  recorded as `key_exchange: X25519+PSK`.

Such entries are classified **hybrid**. VPN systems with weak key exchange get the matching PSK/PPK step in their
interim controls and playbook; a WireGuard system with a PSK is treated as quantum-ready. PSKs do not scale like public-key
exchange and must be random, unique per peer pair and rotated, so they are a bridge to ML-KEM, not the end state.

## 9. Crypto-agility: the end goal (`core/agility.py`)

PQC readiness says where you are; crypto-agility says how easily you can move again when an algorithm weakens,
including a PQC one. It is recomputed on every assessment cycle (Discover, CBOM, Evaluate, Prioritize, Remediate,
re-assess), so the trend shows whether the organisation is becoming agile and not only "migrated once".

**Per system (0-100):**

| Factor | Weight | Source in the inventory |
|---|---|---|
| Configurability | 35% | `crypto_agility`: high 1.0, medium 0.6, low 0.3, hardcoded 0 |
| PQC capability | 25% | hybrid/PQC already in use = 1.0, else `hardware_pqc_support` (yes 1, update 0.6, unknown 0.3, no 0), else 0.5 |
| Negotiation | 15% | share of protocols that can negotiate new algorithms (TLS 1.3, IKEv2, SSH, EAP-TLS 1.3, MACsec) |
| Hygiene | 15% | 0 if any algorithm is already broken, 0.5 with high-severity TLS configuration issues |
| Visibility | 10% | owner (0.4), platform known (0.3), measured by the scanner (0.3); halved if algorithms are unclassified |

**Organisation score** = 70% criticality-weighted average of system scores + 30% process (re-assessment cadence
30%, automated discovery of TLS-type systems 20%, unknown algorithms resolved 20%, recoverability 30%).
Recoverability comes from the break simulation (section 10): criticality-weighted, a system fixable within 3 days
counts 1.0, 30 days 0.75, 90 days 0.4, 180 days 0.1, longer 0. A vendor with a confirmed PQC roadmap lifts a system's
PQC-capability factor (0.7), one without lowers it (0.2), when no hardware information is recorded.

**Maturity levels.** The score sets a candidate level (<20, <40, <60, <80, 80+) and gates stop averages from
hiding gaps: level 2 needs owners for 80% of systems and 90% of algorithms classified; level 4 needs hybrid ML-KEM
actually deployed; level 5 needs 2+ assessment runs and no hard-coded crypto on critical systems.

| Level | Name | Meaning |
|---|---|---|
| 1 | Initial | Crypto use is not fully known; changes are ad hoc |
| 2 | Discovered | A CBOM exists with owners; vulnerable crypto is known |
| 3 | Evaluated | Risk is scored and prioritised; remediation is planned per system |
| 4 | Migrating | Hybrid PQC is deployed on priority systems and crypto is changed by configuration |
| 5 | Agile | Algorithms can be swapped by configuration across critical systems, verified by continuous re-assessment |

The report lists what is missing for the next level and the most common blockers. It also counts the PQC
algorithms in use by hard problem (lattice, code, hash, symmetric PSK) and warns when all public-key PQC is
lattice-based, or when a broken PQC candidate (SIKE, Rainbow) is still in use: one PQC migration is not the end,
being able to switch again is. The weights are a
transparent starting point, not a standard; adjust them to your policy.

## 10. Break simulation, emergency playbook and vendor risk (`core/breaksim.py`, `core/vendors.py`)

Crypto-agility is ultimately a time. For a scenario (quantum computer: RSA+ECC+DH; RSA; ECC; lattice/ML-KEM;
SHA-256) every component is checked: affected algorithms are *broken*; a hybrid whose other half still holds is
*degraded* (no emergency change). For each broken system:

| Input | Days |
|---|---|
| `crypto_agility` high / medium / low / hardcoded | 2 / 10 / 60 / 180 |
| `hardware_pqc_support` no / update / unknown | +180 / +30 / +30 |
| vendor PQC roadmap no / unknown (or vendor not assessed) | +120 / +30 |

Waves: within 72 hours, 30 days, 90 days, beyond. Owner teams work in parallel and fix their own systems one after
another, so time to recover is the busiest team's total. Systems that are hard-coded or on hardware without PQC are
listed as "would fail the 72-hour target". These are planning numbers: replace them with change times measured in
exercises. The replacement advice depends on the scenario (e.g. lattice break: HQC / Classic McEliece hybrids or a
post-quantum PSK for key establishment, SLH-DSA / LMS for signatures; keep the classical half of hybrids).

The **emergency playbook** turns one scenario into an incident plan: roles (incident lead, crypto/PKI lead, owners,
SOC, vendor management, business continuity), timeline (hour 0-4 declare and scope, 4-24 contain, 24-72 replace
wave 1, day 3-90 waves 2-3, lessons learned), systems in order with action and rollback, and a tabletop section.

**Vendor risk.** For each vendor, the systems that depend on it set a deadline (the earliest `needed_by` among them with open key
establishment or signatures; in the reference profile key establishment 2029-12-31,
signatures 2031-12-31). Rating *high*: no PQC roadmap, PQC date after the deadline, or roadmap not confirmed on a
system at High risk or above (score 80+). *Medium*: roadmap unknown or not assessed, no delivery date, support ending before the deadline,
no crypto-agility commitment. Actions include the contract clauses to add at renewal.

## 10b. Test plan, vendor questionnaire and crypto policy (`core/testplan.py`, `reporting/documents.py`)

**Test plan.** A system is in scope when it has asymmetric crypto (key exchange, signature, protocol). Every
in-scope system gets four tests: interoperability (clients, peers, middleboxes, legacy fallback), performance and
size (ML-KEM and ML-DSA are much larger: fragmentation, MTU, certificate limits, HSM throughput), rollback (tested,
timed) and crypto module validation (the module's validation covers ML-KEM / ML-DSA, e.g. FIPS 140-3 CMVP). Systems
with a protocol or key exchange also get *negotiated algorithm verified* (measured on the wire, not read from the
configuration); systems with signatures get *signature chain and verifiers*. Results (`not-started`, `passed`,
`failed`, `n/a`) are recorded per system; *ready to switch* = every applicable test passed or n/a. The steps text is
specific to the system type (TLS, SSH, IKE, MACsec, PKI, code signing). The Excel Test plan sheet applies the same
rules and CI compares it with the engine.

**Vendor questionnaire.** Twelve questions behind the vendor fields the rating uses: roadmap, delivery date,
algorithms and parameter sets, version and release notes, crypto module and validation, configurable algorithms,
contract clauses, CBOM per release, hybrid and classical-only switch-off, measured performance, support end, contact.
Known answers are prefilled; `verified: yes` should be set only after checking the evidence.

**Crypto policy.** A draft that writes down what the assessment applies: approved algorithms, disallowed (broken)
and to-be-retired (quantum-vulnerable, NIST IR 8547) algorithms with the ones found in the inventory, the selected
profile's deadlines, crypto-agility and third-party requirements, testing before switching, key management and the
exception process (owner, compensating controls, review within 12 months). It needs review by the organisation's
risk, legal, architecture and procurement owners before adoption.

## 11. Web app, CBOM import and BI exports

**CBOM import (`core/cbom_import.py`).** Any CycloneDX 1.6/1.7 JSON with `cryptographic-asset` components is
accepted. Roles come from `assetType`, `primitive`, `cryptoFunctions`, protocol type/version and certificate
algorithm references; systems are the components whose `dependencies` point at crypto assets, and unreferenced
crypto assets are grouped together. Business context (exposure, data lifetime, agility, criticality, owner) is read
from `pqc-compass:*` properties; when missing, defaults are used and the system is flagged for review. A CBOM
exported by PQC-Compass re-imports with identical scores (tested).

**Web app (`web/`).** Each upload is stored with its inventory text, summary and agility in SQLite; report files go
under `<data>/runs/<org>/<run>/`. History is one entry per assessment date, latest upload wins. Security defaults:
binds to localhost, optional basic login, 5 MB upload limit, whitelisted download names, cross-origin POSTs refused,
strict Content-Security-Policy.

**BI exports (`reporting/bi.py`).** Twelve tidy tables (systems, components, findings, tls_issues, phases,
work_items, hardware, vendors, simulation_summary, simulation, agility, history) are written as CSV and as an Excel
workbook, and served by the web API for the latest run or every assessment. The schema is in `docs/bi/schema.md`.

**Live Excel assessment (`reporting/workbook.py`).** The same method as spreadsheet formulas, for teams that work in
Excel. The Algorithms sheet is generated from the classifier (role|name key, with a name-only fallback; names not
in it count as unknown), including the WireGuard-with-PSK rule. Results recompute sections 3-10 per system and for
the organisation: risk score, priority, readiness, HNDL, next roadmap step, agility factors, score and level,
roadmap progress, and the quantum-computer and RSA break scenarios (days, busiest team, recoverability). Inputs the
engine derives from scans are entered directly: "Measured by scanner", the number of high-severity TLS issues and
whether interim controls are applied; the assessment cycle replaces the run history for the cadence factor. The
vendor rating in the workbook is a simplified version of section 10. Spreadsheets round half-up where Python rounds
binary floats half-to-even, so a score can differ by 0.1. `tests/test_workbook.py` recalculates the workbook with
LibreOffice and compares every per-system and organisation figure with the engine on both example runs.

## 11b. Outside-in scanning and the current / transition split

**`scan-domain`** discovers a domain's public hosts (Certificate Transparency via crt.sh, MX records, the domain,
`www` and a few common service names; only names that resolve, at most `--max-hosts`) and probes them:

| Service | How | Post-quantum when |
|---|---|---|
| HTTPS (443) | `scan-tls`: versions, suites, groups, web PKI | X25519MLKEM768 (or another ML-KEM hybrid group) accepted |
| Mail (25, mail hosts) | Same TLS probes after SMTP `STARTTLS` (RFC 3207) | Same |
| SSH (22, the domain and ssh/sftp/git/bastion names) | Reads the server's `SSH_MSG_KEXINIT` algorithm lists (RFC 4253 7.1); no login | `mlkem768x25519-sha256` offered (`sntrup761x25519-sha512` is hybrid but not NIST) |
| IKEv2 (UDP 500, vpn/gw/firewall names) | One `IKE_SA_INIT` with an ML-KEM-768 "Additional Key Exchange 1" proposal and a classical one (RFC 9370; IANA KE IDs 35-37); follows one `INVALID_KE_PAYLOAD` | The responder picks the ML-KEM proposal |

A gateway that does not answer is reported as *not verifiable from outside*, never as classical. All probes are
ordinary client connections. The output inventory names what an outside scan cannot see.

**Current vs transition.** Every finding is tagged: **current** = exploitable today (classically broken algorithm,
or no forward secrecy); **transition** = quantum-vulnerable, to migrate before the deadline, with urgency **P1**
(confidentiality crypto on a system at harvest-now-decrypt-later risk, or a signature on a trust anchor), **P2**
(on a system at High or Very High risk) or **P3**; **review** = algorithm not classified yet. Shown in the risk
register, BI findings table, summary, dashboard and the Excel Crypto sheet (checked against the engine in CI).

## 12. Limitations

- Results are only as good as the inventory. Manual entries should be verified with scanners where possible.
- `scan-tls` cannot test suites the local OpenSSL no longer ships, nor PQC groups with an `openssl` CLI older than 3.5;
  these are listed as untested. Use testssl.sh for a complete sweep.
- `scan-domain` sees only public services; many IKEv2 gateways answer only known peers; a CDN in front of a site
  shows the CDN's TLS, not the origin's.
- The score is a prioritisation aid, not a probability of compromise.

## References

- NIST IR 8547 (final, Oct 2026), *Transition to Post-Quantum Cryptography Standards*: https://csrc.nist.gov/pubs/ir/8547/final
- FIPS 203 / 204 / 205: https://csrc.nist.gov/projects/post-quantum-cryptography
- NIST SP 800-208, SP 800-131A Rev.2, SP 800-232 (Ascon)
- NIST SP 1800-38, *Migration to Post-Quantum Cryptography* (NCCoE practice guide)
- OMB M-26-15, *Execution of the Migration to Post-Quantum Cryptography* (24 June 2026)
- NSA, *NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems*, press release, 2 Dec 2026, announcing the Cybersecurity Advisory *Immediate Actions to Push Toward Post-Quantum* (dated 1 Dec 2026): https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/ (advisory PDF: https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF). Quoted lines come from the press release; the PDF itself was not reviewed for this version.
- CISA, *Product Categories for Technologies That Use Post-Quantum Cryptography Standards* (23 Jan 2026)
- CycloneDX 1.7 specification and the OWASP *Authoritative Guide to CBOM*: https://cyclonedx.org/capabilities/cbom/
- NGINX blog, *Post-Quantum Cryptography (PQC) support in NGINX* (Dec 2025): https://blog.nginx.org/blog/pqc-nginx
- OpenJDK JEP 527, *Post-Quantum Hybrid Key Exchange for TLS 1.3*: https://openjdk.org/jeps/527
- Microsoft Tech Community, *Windows, TLS 1.3 and Post Quantum Crypto FAQ* (2026)
- RFC 8996 (deprecating TLS 1.0/1.1), RFC 9370 (multiple key exchanges in IKEv2)
- RFC 8784, *Mixing Preshared Keys in IKEv2 for Post-quantum Security*; RFC 9190, *EAP-TLS 1.3*; IEEE 802.1AE (MACsec)
- L. Miller, *Post-Quantum Cryptography (PQC) For Dummies, Cisco Special Edition* (Wiley, 2026): crypto-agility steps, hardware supportability, PQ preshared keys, MACsec
- M. Mosca, *Cybersecurity in an era with quantum computers: will we be ready?* (2018)
