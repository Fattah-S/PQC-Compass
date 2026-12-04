"""CycloneDX 1.7 Cryptography Bill of Materials (CBOM) export.

Each inventoried system becomes an ``application`` component; each distinct
algorithm/protocol becomes a ``cryptographic-asset`` component; the link
between them is expressed in ``dependencies``. PQC-Compass specific results
(quantum status, risk score) are carried as namespaced ``properties`` so the
document stays valid against the official schema.
"""

from __future__ import annotations

import datetime as dt
import re
import uuid

from .. import __version__
from ..core.classifier import Classification, Role
from ..core.risk_engine import Assessment

SPEC_VERSION = "1.7"
NS = "pqc-compass"

_PROTOCOL_TYPES = {"TLS": "tls", "SSL": "tls", "SSH": "ssh", "IKE": "ike", "WIREGUARD": "other"}
_FUNCTIONS = {
    Role.KEY_EXCHANGE: ["keygen", "encapsulate", "decapsulate"],
    Role.SIGNATURE: ["sign", "verify"],
    Role.CIPHER: ["encrypt", "decrypt"],
    Role.HASH: ["digest"],
    Role.MAC: ["tag"],
}


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def _crypto_ref(c: Classification) -> str:
    if c.role == Role.PROTOCOL:
        return f"crypto/protocol/{_slug(c.name)}"
    return f"crypto/algorithm/{c.role.value}/{_slug(c.name)}"


def _crypto_component(c: Classification) -> dict:
    props = [
        {"name": f"{NS}:quantum-status", "value": c.status.value},
        {"name": f"{NS}:family", "value": c.family},
        {"name": f"{NS}:reason", "value": c.reason},
        {"name": f"{NS}:recommendation", "value": c.recommendation},
    ]
    if c.curve:
        props.append({"name": f"{NS}:curve", "value": c.curve})
    for ref in c.references:
        props.append({"name": f"{NS}:reference", "value": ref})

    if c.role == Role.PROTOCOL:
        crypto: dict = {"assetType": "protocol", "protocolProperties": {
            "type": _PROTOCOL_TYPES.get(c.family.upper(), "other")}}
        version = c.parameter or ({"IKEv1": "1", "IKEv2": "2"}.get(c.name))
        if version:
            crypto["protocolProperties"]["version"] = version
    else:
        algo: dict = {
            "primitive": c.primitive if c.primitive != "other" else "unknown",
            "cryptoFunctions": _FUNCTIONS.get(c.role, ["other"]),
            "nistQuantumSecurityLevel": c.nist_quantum_level,
        }
        if c.parameter:
            algo["parameterSetIdentifier"] = c.parameter
        crypto = {"assetType": "algorithm", "algorithmProperties": algo}
    return {
        "type": "cryptographic-asset",
        "bom-ref": _crypto_ref(c),
        "name": c.name,
        "cryptoProperties": crypto,
        "properties": props,
    }


def build_cbom(assessment: Assessment, serial: str | None = None) -> dict:
    inv = assessment.inventory
    crypto: dict[str, dict] = {}
    systems: list[dict] = []
    deps: list[dict] = []
    for r in assessment.risks:
        a = r.asset
        refs: list[str] = []
        for c in a.components:
            ref = _crypto_ref(c)
            crypto.setdefault(ref, _crypto_component(c))
            if ref not in refs:
                refs.append(ref)
        sys_ref = f"system/{_slug(a.id)}"
        props = [
            {"name": f"{NS}:asset-type", "value": a.type},
            {"name": f"{NS}:exposure", "value": a.exposure},
            {"name": f"{NS}:data-lifetime-years", "value": str(a.data_lifetime_years)},
            {"name": f"{NS}:crypto-agility", "value": a.crypto_agility},
            {"name": f"{NS}:criticality", "value": a.criticality},
            {"name": f"{NS}:risk-score", "value": str(r.score)},
            {"name": f"{NS}:priority", "value": r.priority},
            {"name": f"{NS}:risk-level", "value": r.risk_level},
            {"name": f"{NS}:readiness-pct", "value": str(round(r.readiness * 100, 1))},
            {"name": f"{NS}:mosca-at-risk", "value": str(r.mosca_at_risk).lower()},
        ]
        if a.owner:
            props.append({"name": f"{NS}:owner", "value": str(a.owner)})
        for key, val in (("platform", a.platform), ("hardware-pqc-support", a.hardware_pqc_support),
                         ("impact-confidentiality", a.impact_confidentiality), ("impact-integrity", a.impact_integrity),
                         ("end-of-support", a.end_of_support.isoformat() if a.end_of_support else None)):
            if val:
                props.append({"name": f"{NS}:{key}", "value": str(val)})
        comp = {"type": "application", "bom-ref": sys_ref, "name": a.name, "properties": props}
        if a.vendor:
            comp["supplier"] = {"name": str(a.vendor)}
        systems.append(comp)
        deps.append({"ref": sys_ref, "dependsOn": refs})

    summary = assessment.summary()
    return {
        "$schema": f"http://cyclonedx.org/schema/bom-{SPEC_VERSION}.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": SPEC_VERSION,
        "serialNumber": serial or f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "tools": {"components": [{"type": "application", "name": "pqc-compass", "version": __version__}]},
            "component": {"type": "application", "bom-ref": "organization", "name": inv.organization},
            "properties": [
                {"name": f"{NS}:assessment-date", "value": inv.assessment_date.isoformat()},
                {"name": f"{NS}:readiness-pct", "value": str(summary["readiness_pct"])},
                {"name": f"{NS}:risk-reduction-pct", "value": str(summary["risk_reduction_pct"])},
            ],
        },
        "components": systems + sorted(crypto.values(), key=lambda c: c["bom-ref"]),
        "dependencies": deps,
    }
