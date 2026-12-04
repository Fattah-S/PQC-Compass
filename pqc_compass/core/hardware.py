"""Hardware PQC-support gaps and replacement plan.

Some crypto cannot be fixed with a config change: the device's firmware, hardware
root of trust or crypto accelerator does not support ML-KEM / ML-DSA. For those, the
plan is a dated update or replacement, ideally aligned with the device's normal
end-of-support refresh so the PQC requirement goes into the purchase specification.

Inventory fields (all optional):

* ``hardware_pqc_support``: ``yes`` | ``update`` (needs a vendor firmware/software release)
  | ``no`` (needs replacement) | ``unknown``
* ``pqc_support_verified``: ``yes`` once the claim was checked (version, configuration, crypto module);
  until then a "yes" is planned as something to verify, not as done
* ``end_of_support``: vendor end-of-support date (YYYY-MM-DD)
* ``replacement_cost``: number, any currency, used for the budget per year
"""

from __future__ import annotations

import datetime as dt
from dataclasses import dataclass

from .classifier import CONFIDENTIALITY_ROLES, Role
from .risk_engine import Assessment, AssetRisk

# Fallbacks only; the real dates come from the regulatory profile (core/regulatory.py).
KEX_DEADLINE = dt.date(2029, 12, 31)
SIG_DEADLINE = dt.date(2031, 12, 31)
#: Types where an unrecorded hardware status is reported as "ask the vendor".
HARDWARE_TYPES = {"network_device", "iot", "macsec"}


@dataclass
class HardwareItem:
    asset_id: str
    asset_name: str
    owner: str | None
    support: str
    end_of_support: str | None
    needed_by: str
    due: str
    action: str
    status: str            # on-track | at-risk | out-of-support | ask-vendor
    reason: str
    cost: float | None
    score: float

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def _needed_by(r: AssetRisk, assessment: Assessment) -> dt.date | None:
    open_comps = [c for c in r.asset.components if not c.status.is_ready]
    reg = assessment.regulation
    if any(c.role in CONFIDENTIALITY_ROLES for c in open_comps):
        return reg.key_establishment if reg else KEX_DEADLINE
    if any(c.role == Role.SIGNATURE for c in open_comps):
        return reg.signatures if reg else SIG_DEADLINE
    return None


def _months(d: dt.date, months: int) -> dt.date:
    y, m = divmod(d.month - 1 + months, 12)
    return dt.date(d.year + y, m + 1, min(d.day, 28))


def build_hardware_plan(assessment: Assessment) -> list[HardwareItem]:
    today = assessment.inventory.assessment_date
    items: list[HardwareItem] = []
    for r in assessment.risks:
        a = r.asset
        support = a.hardware_pqc_support
        needed = _needed_by(r, assessment)
        if needed is None or (support == "yes" and a.pqc_support_verified):
            continue
        if support is None:
            if a.type not in HARDWARE_TYPES and a.platform != "appliance":
                continue
            support = "unknown"
        eos = a.end_of_support
        common = {"asset_id": a.id, "asset_name": a.name, "owner": a.owner, "support": support,
                      "end_of_support": eos.isoformat() if eos else None, "needed_by": needed.isoformat(),
                      "cost": a.replacement_cost, "score": r.score}
        if support == "unknown":
            items.append(HardwareItem(**common, due=_months(today, 3).isoformat(), status="ask-vendor",
                                      action="Ask the vendor for a written PQC support statement (ML-KEM / ML-DSA, version, date).",
                                      reason="PQC capability of this hardware is not known."))
            continue
        if support == "yes":  # claimed but not verified
            items.append(HardwareItem(**common, due=_months(today, 3).isoformat(), status="verify",
                                      action=("Verify the claim before relying on it: firmware/software version, the PQC "
                                              "configuration actually enabled, and the crypto module's validation "
                                              "(e.g. FIPS 140-3); then set pqc_support_verified: yes."),
                                      reason="The device is said to support PQC, but nobody has checked it."))
            continue
        if support == "update":
            items.append(HardwareItem(**common, due=needed.isoformat(), status="on-track",
                                      action=("Schedule the vendor's PQC-capable firmware/software update, enable it, and "
                                              "verify the negotiated algorithms after the change."),
                                      reason="Hardware can support PQC after a vendor release."))
            continue
        # support == "no": replacement needed
        if eos and eos <= today:
            status, due = "out-of-support", _months(today, 6)
            action = "Already out of support: replace with PQC-capable hardware now; isolate it until then."
            reason = f"End of support {eos.isoformat()} has passed and the device cannot do PQC."
        elif eos and eos <= needed:
            status, due = "on-track", eos
            action = ("Replace at the normal end-of-support refresh; write FIPS 203/204 (ML-KEM/ML-DSA) support "
                      "into the purchase specification.")
            reason = f"End of support {eos.isoformat()} comes before the PQC deadline {needed.isoformat()}."
        else:
            status, due = "at-risk", needed
            action = ("Replace early (before the PQC deadline) or record a risk exception with interim protection; "
                      "budget it now.")
            reason = (f"End of support {eos.isoformat()} is after the PQC deadline {needed.isoformat()}."
                      if eos else f"No end-of-support date; the device cannot do PQC before {needed.isoformat()}.")
        items.append(HardwareItem(**common, due=due.isoformat(), status=status, action=action, reason=reason))
    order = {"out-of-support": 0, "at-risk": 1, "ask-vendor": 2, "verify": 3, "on-track": 4}
    return sorted(items, key=lambda i: (order[i.status], i.due, -i.score))


def budget_by_year(items: list[HardwareItem]) -> dict[str, float]:
    out: dict[str, float] = {}
    for i in items:
        if i.cost and i.support == "no":
            out[i.due[:4]] = out.get(i.due[:4], 0.0) + i.cost
    return dict(sorted(out.items()))


def hardware_markdown(items: list[HardwareItem]) -> list[str]:
    lines = ["", "## Hardware PQC-support gaps and replacement plan", ""]
    if not items:
        return lines + ["_No hardware gaps recorded. Add `hardware_pqc_support` / `end_of_support` to devices in the inventory._"]
    lines += ["| Status | System | Owner | PQC support | End of support | Needed by | Due | Action | Cost |",
              "|---|---|---|---|---|---|---|---|---|"]
    for i in items:
        lines.append(f"| {i.status} | {i.asset_name} (`{i.asset_id}`) | {i.owner or '—'} | {i.support} | "
                     f"{i.end_of_support or '—'} | {i.needed_by} | {i.due} | {i.action} | {f'{i.cost:,.0f}' if i.cost is not None else '—'} |")
    budget = budget_by_year(items)
    if budget:
        lines += ["", "**Replacement budget by year:** " + ", ".join(f"{y}: {v:,.0f}" for y, v in budget.items())]
    return lines
