"""Import a CycloneDX CBOM (1.6 / 1.7 JSON) as a PQC-Compass inventory.

Works with CBOMs from any tool, not only PQC-Compass:

* every ``cryptographic-asset`` component becomes an algorithm in a role
  (protocol, key_exchange, signature, cipher, hash, mac) derived from
  ``cryptoProperties`` (assetType, primitive, protocol type/version, cipher suites,
  certificate algorithm references);
* systems are the non-crypto components that ``dependsOn`` (or ``provides``) crypto
  assets; crypto assets nobody references are grouped under one system named after
  ``metadata.component``;
* business context (exposure, data lifetime, agility, criticality, owner) is read
  from ``pqc-compass:*`` properties when present, otherwise defaults are used and
  flagged so the user can refine them.
"""

from __future__ import annotations

import datetime as dt
import json
import re
from pathlib import Path
from typing import Any

from .inventory import Inventory, parse_inventory

_PRIMITIVE_ROLE = {
    "kem": "key_exchange", "key-agree": "key_exchange", "pke": "key_exchange", "combiner": "key_exchange",
    "signature": "signature",
    "ae": "cipher", "block-cipher": "cipher", "stream-cipher": "cipher",
    "hash": "hash", "xof": "hash",
    "mac": "mac",
}
_FUNC_ROLE = {"sign": "signature", "verify": "signature", "encapsulate": "key_exchange", "decapsulate": "key_exchange",
              "encrypt": "cipher", "decrypt": "cipher", "digest": "hash", "tag": "mac"}
DEFAULTS = {"exposure": "internal", "data_lifetime_years": 5, "crypto_agility": "medium", "criticality": "medium"}


class CbomError(ValueError):
    pass


def is_cbom(data: Any) -> bool:
    return isinstance(data, dict) and data.get("bomFormat") == "CycloneDX"


def _props(comp: dict) -> dict[str, str]:
    return {p.get("name", ""): str(p.get("value", "")) for p in comp.get("properties") or [] if isinstance(p, dict)}


def _crypto_entries(comp: dict, by_ref: dict[str, dict]) -> list[tuple[str, str]]:
    """Return (role, algorithm name) pairs for one cryptographic-asset component."""
    cp = comp.get("cryptoProperties") or {}
    name = str(comp.get("name") or "").strip()
    kind = cp.get("assetType")
    out: list[tuple[str, str]] = []
    if kind == "protocol":
        pp = cp.get("protocolProperties") or {}
        ptype = str(pp.get("type") or name or "unknown").upper()
        version = str(pp.get("version") or "")
        label = {"TLS": "TLS", "DTLS": "TLS", "SSH": "SSH", "IKE": "IKEv", "IPSEC": "IKEv"}.get(ptype, name or ptype)
        if label == "IKEv":
            label = f"IKEv{version[:1] or '2'}"
        elif label == "TLS" and version:
            label = f"TLS {version}"
        out.append(("protocol", label))
        for suite in pp.get("cipherSuites") or []:
            for alg_ref in suite.get("algorithms") or []:
                ref = by_ref.get(alg_ref)
                if ref:
                    out += _crypto_entries(ref, by_ref)
            if suite.get("name"):
                out.append(("tls_suite", str(suite["name"])))
        return out
    if kind == "certificate":
        cert = cp.get("certificateProperties") or {}
        for key in ("signatureAlgorithmRef", "subjectPublicKeyRef", "subjectPublicKeyAlgorithmRef"):
            ref = by_ref.get(str(cert.get(key) or ""))
            if ref:
                out.append(("signature", str(ref.get("name") or "")))
        fmt = cert.get("signatureAlgorithm") or cert.get("certificateFormat")
        if not out and fmt:
            out.append(("signature", str(fmt)))
        return out
    if kind in ("related-crypto-material", "private-key", "public-key", "secret-key"):
        rp = cp.get("relatedCryptoMaterialProperties") or {}
        alg = by_ref.get(str(rp.get("algorithmRef") or ""))
        if alg:
            return _crypto_entries(alg, by_ref)
        return []
    ap = cp.get("algorithmProperties") or {}
    role = _PRIMITIVE_ROLE.get(str(ap.get("primitive") or ""))
    if not role:
        role = next((_FUNC_ROLE[f] for f in ap.get("cryptoFunctions") or [] if f in _FUNC_ROLE), None)
    if not role:
        role = "cipher" if re.search(r"AES|CHACHA|3DES|DES|RC4", name, re.IGNORECASE) else \
            "hash" if re.search(r"SHA|MD5", name, re.IGNORECASE) else "key_exchange"
    param = str(ap.get("parameterSetIdentifier") or "")
    alg = name
    if param and param not in name:
        alg = f"{name}-{param}"
    if alg:
        out.append((role, alg))
    return out


def cbom_to_inventory_dict(bom: dict, organization: str | None = None) -> dict:
    if not is_cbom(bom):
        raise CbomError("Not a CycloneDX document (bomFormat must be 'CycloneDX').")
    comps = [c for c in bom.get("components") or [] if isinstance(c, dict)]
    by_ref = {c.get("bom-ref"): c for c in comps if c.get("bom-ref")}
    crypto_refs = {r for r, c in by_ref.items() if c.get("type") == "cryptographic-asset"}
    meta = bom.get("metadata") or {}
    meta_props = _props(meta)
    org = organization or (meta.get("component") or {}).get("name") or "Imported CBOM"
    date_raw = meta_props.get("pqc-compass:assessment-date") or str(meta.get("timestamp") or "")[:10]
    try:
        date = dt.date.fromisoformat(date_raw).isoformat()
    except ValueError:
        date = dt.date.today().isoformat()

    deps: dict[str, list[str]] = {}
    for d in bom.get("dependencies") or []:
        refs = list(d.get("dependsOn") or []) + list(d.get("provides") or [])
        deps.setdefault(str(d.get("ref")), []).extend(r for r in refs if r in crypto_refs)

    def build(name: str, ref: str | None, crypto_refs_for: list[str], props: dict[str, str]) -> dict | None:
        crypto: dict[str, list[str]] = {}
        suites: list[str] = []
        for cref in crypto_refs_for:
            for role, alg in _crypto_entries(by_ref[cref], by_ref):
                if role == "tls_suite":
                    suites.append(alg)
                elif alg and alg not in crypto.setdefault(role, []):
                    crypto[role].append(alg)
        crypto = {k: v for k, v in crypto.items() if v}
        if not crypto and not suites:
            return None
        g = props.get
        asset = {
            "id": re.sub(r"[^a-z0-9-]+", "-", (ref or name).lower().replace("system/", "")).strip("-")[:60] or "system",
            "name": name,
            "type": g("pqc-compass:asset-type", "application"),
            "owner": g("pqc-compass:owner"),
            "exposure": g("pqc-compass:exposure", DEFAULTS["exposure"]),
            "data_lifetime_years": float(g("pqc-compass:data-lifetime-years", DEFAULTS["data_lifetime_years"])),
            "crypto_agility": g("pqc-compass:crypto-agility", DEFAULTS["crypto_agility"]),
            "criticality": g("pqc-compass:criticality", DEFAULTS["criticality"]),
            "crypto": crypto,
        }
        for key, field_name in (("platform", "platform"), ("hardware-pqc-support", "hardware_pqc_support"),
                                ("impact-confidentiality", "impact_confidentiality"), ("impact-integrity", "impact_integrity"),
                                ("end-of-support", "end_of_support")):
            if g(f"pqc-compass:{key}"):
                asset[field_name] = g(f"pqc-compass:{key}")
        if suites:
            asset["tls"] = {"cipher_suites": suites, "versions": [a for a in crypto.get("protocol", []) if "TLS" in a]}
        if "pqc-compass:exposure" not in props:
            asset["notes"] = "Imported from CBOM with default business context: review exposure, data lifetime, agility, criticality."
        return asset

    assets: list[dict] = []
    used: set[str] = set()
    for ref, refs in deps.items():
        comp = by_ref.get(ref)
        if not refs or (comp and comp.get("type") == "cryptographic-asset"):
            continue
        name = str((comp or {}).get("name") or ref)
        a = build(name, ref, refs, _props(comp or {}))
        if a:
            assets.append(a)
            used.update(refs)
    orphans = sorted(crypto_refs - used)
    if orphans:
        a = build(f"{org} (unassigned crypto assets)", "unassigned", orphans, {})
        if a:
            assets.append(a)
    seen: dict[str, int] = {}
    for a in assets:  # make ids unique
        n = seen.get(a["id"], 0)
        seen[a["id"]] = n + 1
        if n:
            a["id"] = f"{a['id']}-{n + 1}"
    if not assets:
        raise CbomError("The CBOM contains no cryptographic-asset components.")
    return {"organization": {"name": org, "assessment_date": date}, "assets": assets}


def load_cbom(path: str | Path, organization: str | None = None) -> Inventory:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return parse_inventory(cbom_to_inventory_dict(data, organization), source=str(path))


def parse_any(text: str, name: str = "upload", organization: str | None = None) -> Inventory:
    """Parse inventory YAML or a CycloneDX CBOM (JSON) from text."""
    import yaml

    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise CbomError(f"Invalid JSON: {exc}") from exc
        if is_cbom(data):
            return parse_inventory(cbom_to_inventory_dict(data, organization), source=name)
        return parse_inventory(data, source=name)
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise CbomError(f"Invalid YAML: {exc}") from exc
    if is_cbom(data):
        return parse_inventory(cbom_to_inventory_dict(data, organization), source=name)
    return parse_inventory(data, source=name)


def load_any(path: str | Path, organization: str | None = None) -> Inventory:
    p = Path(path)
    return parse_any(p.read_text(encoding="utf-8"), name=str(p), organization=organization)
