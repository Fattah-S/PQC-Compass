# Methodology

PQC-Compass turns a cryptographic inventory into three things an organisation can act on: a standard
**CBOM**, a **prioritised risk register**, and a **phased roadmap** with measurable progress. This page
explains every rule and number so results can be audited and tuned.

Standards baseline: checked on 3 December 2026.

## 1. Design principles

1. **Rules decide, LLMs explain.** Classification and scoring are deterministic Python (`pqc_compass/core`).
   The optional LLM advisor only receives the finished results and writes a summary. It cannot change a
   status or a score.
2. **Build on standards, don't invent formats.** Output is CycloneDX 1.7 CBOM (validated against the official
   JSON schema in the test suite). Algorithm status follows NIST.
3. **Offline-first and private.** No network is needed to assess. The only LLM provider shipped is a local one
   (Ollama). Live scanning is opt-in.
4. **Unknown is a result, not a guess.** Anything the rules don't recognise is flagged `UNKNOWN` for review.

## 2. Classification (`core/classifier.py`)

Each algorithm is classified in the *role* it plays (protocol, key_exchange, signature, cipher, hash, mac).

| Status | Meaning | Examples |
|---|---|---|
| `broken` | Insecure today, quantum or not | MD5, SHA-1, RC4, 3DES, AES-ECB, RSA < 2048, DH < 2048, TLS 1.0/1.1, IKEv1 |
| `vulnerable` | Secure today, broken by Shor's algorithm on a CRQC | RSA, ECDSA, EdDSA, ECDH/X25519, FFDH, TLS 1.2 (cannot negotiate hybrid groups) |
| `hybrid` | Classical + PQC combined; safe if either holds | X25519MLKEM768, mlkem768x25519-sha256 |
| `resistant` | Quantum-resistant | ML-KEM, ML-DSA, SLH-DSA, LMS/XMSS, AES-128/192/256, ChaCha20, SHA-2, SHA-3, TLS 1.3, IKEv2 |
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

CycloneDX `nistQuantumSecurityLevel` is set from the parameter set (ML-KEM-512/768/1024 = 1/3/5,
ML-DSA-44/65/87 = 2/3/5, AES-128/192/256 = 1/3/5). Quantum-vulnerable algorithms get 0.

## 3. Risk score (`core/risk_engine.py`)

```
score = 100 × V × (0.40·L + 0.25·E + 0.20·A + 0.15·C)
```

| Factor | Values | Why |
|---|---|---|
| **V** vulnerability (gate) | broken 1.0 · vulnerable key exchange / protocol / cipher 1.0 · vulnerable signature 0.75 · unknown 0.6 · hybrid/resistant 0 | Quantum-safe crypto has no quantum risk however exposed it is. Confidentiality failures are already exploitable by *harvest-now-decrypt-later*; signatures only fail once a CRQC exists. V is the worst component of the system. |
| **L** data-lifetime pressure | `min(1, (x + y) / z)` | Mosca's inequality. x = years the data must stay secret, y = migration time from crypto-agility (high 1, medium 2, low 4, hard-coded 6 years), z = years until the planning horizon (`--crqc-year`, default 2035 = NIST disallow date). |
| **E** exposure | internet 1.0 · partner 0.7 · internal 0.4 · isolated 0.15 | Exposed traffic is easier to record. |
| **A** agility difficulty | high 0.2 · medium 0.5 · low 0.8 · hard-coded 1.0 | Hard-to-change systems must start first. |
| **C** criticality | high 1.0 · medium 0.6 · low 0.3 | Business impact. |

Priority bands: **critical** ≥ 70, **high** ≥ 50, **medium** ≥ 30, **low** > 0, **none** = 0.

**Harvest-now-decrypt-later flag (`mosca_at_risk`)**: true when a confidentiality component (protocol, key
exchange, cipher) is broken or vulnerable *and* x + y > z. Traffic recorded today could be read before the
system is migrated.

All weights are fields of `RiskConfig` and can be changed in code. Document any change with the results.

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
| **Quantum readiness %** | Share of all crypto components that are `resistant` or `hybrid`. |
| **Quantum risk removed %** | `1 − Σ score / Σ worst-case score`, where worst case is each system with V = 1. Reaches 100% only when no quantum-vulnerable crypto is left. |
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
| 3 | Key establishment (HNDL) | protocol + key-exchange components ready | 31 Dec 2029 (before 2030 deprecation and TLS 1.3 deadline) |
| 4 | Data at rest, applications, crypto-agility | cipher/hash/mac components ready; refactor hard-coded/low-agility systems with score ≥ 30 | 31 Dec 2030 |
| 5 | Signatures and PKI | signature components ready | 31 Dec 2031 (M-26-15 signature phase); everything by 2035 |

The dates mirror US federal deadlines because they are the most concrete public timeline. Other organisations
can treat them as a reference and adjust.

## 6. Limitations

- Results are only as good as the inventory. Manual entries should be verified with scanners where possible.
- `scan-tls` uses Python's `ssl` module, which does not expose the negotiated key-exchange group; it records an
  inferred group. Confirm with testssl.sh.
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
- M. Mosca, *Cybersecurity in an era with quantum computers: will we be ready?* (2018)
