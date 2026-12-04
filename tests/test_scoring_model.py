"""Risk model checks: weights, no early saturation, realistic scenarios, readiness measures, threat vs regulation."""

import datetime as dt
import itertools

import pytest

from pqc_compass.core.inventory import parse_inventory
from pqc_compass.core.regulatory import CRQC_SCENARIOS, PROFILES, resolve
from pqc_compass.core.risk_engine import AGILITY_FACTOR, CRITICALITY_FACTOR, EXPOSURE_FACTOR, RiskConfig, assess
from pqc_compass.core.roadmap_gen import build_roadmap

TLS12_RSA = {"protocol": "TLS 1.2", "key_exchange": "RSA-2048 key transport", "signature": "RSA-2048",
             "cipher": "AES-256-GCM", "hash": "SHA-256"}
TLS12_ECDHE = {**TLS12_RSA, "key_exchange": "ECDHE-P256"}
TLS13_PQC = {"protocol": "TLS 1.3", "key_exchange": "X25519MLKEM768", "signature": "ML-DSA-65",
             "cipher": "AES-256-GCM", "hash": "SHA-384"}

# Realistic systems a bank or ministry would list. Expectations are relative, so they hold however
# the weights are tuned within reason.
SCENARIOS = [
    {"id": "login-rsa", "type": "tls_endpoint", "exposure": "internet", "data_lifetime_years": 7, "crypto_agility": "medium",
         "criticality": "high", "crypto": TLS12_RSA},
    {"id": "login-ecdhe", "type": "tls_endpoint", "exposure": "internet", "data_lifetime_years": 7, "crypto_agility": "medium",
         "criticality": "high", "crypto": TLS12_ECDHE},
    {"id": "login-pqc", "type": "tls_endpoint", "exposure": "internet", "data_lifetime_years": 7, "crypto_agility": "medium",
         "criticality": "high", "crypto": TLS13_PQC},
    {"id": "payments-hardcoded", "type": "application", "exposure": "partner", "data_lifetime_years": 10,
         "crypto_agility": "hardcoded", "criticality": "high", "crypto": TLS12_RSA},
    {"id": "root-ca", "type": "pki", "exposure": "isolated", "data_lifetime_years": 20, "crypto_agility": "low",
         "criticality": "high", "crypto": {"signature": "RSA-4096", "hash": "SHA-256"}},
    {"id": "hr-portal", "type": "application", "exposure": "internal", "data_lifetime_years": 2, "crypto_agility": "high",
         "criticality": "low", "crypto": {"protocol": "TLS 1.3", "key_exchange": "X25519", "signature": "ECDSA-P256",
                                    "cipher": "AES-128-GCM"}},
    {"id": "archive-aes", "type": "storage", "exposure": "isolated", "data_lifetime_years": 25, "crypto_agility": "medium",
         "criticality": "medium", "crypto": {"cipher": "AES-256-XTS", "hash": "SHA-512"}},
    {"id": "archive-rsa-wrap", "type": "storage", "exposure": "isolated", "data_lifetime_years": 25, "crypto_agility": "medium",
         "criticality": "medium", "crypto": {"cipher": "AES-256-GCM", "key_exchange": "RSA-2048"}},
    {"id": "legacy-partner", "type": "tls_endpoint", "exposure": "partner", "data_lifetime_years": 5, "crypto_agility": "low",
         "criticality": "medium", "crypto": {"protocol": "TLS 1.0", "cipher": "3DES", "key_exchange": "RSA-2048"}},
    {"id": "admin-ssh", "type": "ssh", "exposure": "internal", "data_lifetime_years": 1, "crypto_agility": "high",
         "criticality": "medium", "crypto": {"protocol": "SSH-2", "key_exchange": "X25519", "signature": "Ed25519",
                                       "cipher": "ChaCha20-Poly1305"}},
]


def _assess(*systems, org=None, config=None):
    data = {"organization": {"name": "T", "assessment_date": "2026-12-01", **(org or {})},
            "assets": [{"name": s["id"], "owner": "o", **s} for s in systems]}
    return assess(parse_inventory(data), config)


@pytest.fixture(scope="module")
def scores():
    return {r.asset.id: r for r in _assess(*SCENARIOS).risks}


def test_base_weights_sum_to_one_and_are_validated():
    c = RiskConfig()
    assert c.w_lifetime + c.w_exposure + c.w_agility + c.w_criticality == pytest.approx(1.0)
    with pytest.raises(ValueError):
        RiskConfig(w_lifetime=0.5)


def test_context_never_saturates_before_every_factor_is_maximal():
    cfg = RiskConfig()
    grid = itertools.product([i / 20 for i in range(21)], EXPOSURE_FACTOR.values(), AGILITY_FACTOR.values(),
                             CRITICALITY_FACTOR.values(), (False, True))
    capped = [(L, e, a, c) for L, e, a, c, p in grid if cfg.context(L, e, a, c, p) >= 1 - 1e-12]
    assert set(capped) == {(1.0, 1.0, 1.0, 1.0)}


def test_monotonic_in_every_factor():
    cfg = RiskConfig()
    for L, e, a, c in itertools.product([0, .3, .7], [.15, .7], [.2, .8], [.3, 1]):
        base = cfg.context(L, e, a, c, False)
        assert cfg.context(min(1, L + .1), e, a, c, False) > base
        assert cfg.context(L, e, a, c, True) > base       # missing forward secrecy always adds risk


def test_realistic_scenarios(scores):
    s = {k: r.score for k, r in scores.items()}
    assert s["login-rsa"] > s["login-ecdhe"] > s["hr-portal"]          # static RSA worse than ECDHE, both above HR
    assert s["login-rsa"] < 100                                          # not saturated
    assert s["login-pqc"] == 0 and s["archive-aes"] == 0                 # quantum-safe crypto carries no quantum risk
    assert s["payments-hardcoded"] > s["login-ecdhe"]                    # hard-coded and long-lived beats agile
    assert s["archive-rsa-wrap"] > s["hr-portal"] and scores["archive-rsa-wrap"].mosca_at_risk
    assert s["root-ca"] > s["admin-ssh"]
    assert scores["legacy-partner"].priority in ("critical", "high")     # broken today
    assert scores["login-rsa"].priority == "critical" and scores["hr-portal"].priority in ("low", "medium")
    assert len(set(s.values()) - {0}) == len([v for v in s.values() if v])  # every at-risk system distinguishable


def test_three_readiness_measures_and_blockers():
    eighty_twenty = {"id": "app", "type": "application", "exposure": "internet", "data_lifetime_years": 5,
                         "crypto_agility": "medium", "criticality": "high",
                         "crypto": {"cipher": ["AES-256-GCM"] * 1 + ["ChaCha20-Poly1305", "AES-128-GCM", "AES-256-CBC"],
                                 "signature": "RSA-2048"}}
    a = _assess(eighty_twenty)
    assert a.readiness_pct == 80.0                 # 4 of 5 components
    assert a.weighted_readiness_pct == 50.0        # symmetric weighs 0.25: 1.0 / 2.0
    assert a.critical_readiness_pct == 0.0         # the critical system still signs with RSA
    b = _assess(*SCENARIOS)
    blockers = {r.asset.id: r.blockers for r in b.critical_blockers}
    assert "root-ca" in blockers and "crypto agility low" in blockers["root-ca"]
    assert "payments-hardcoded" in blockers and "login-pqc" not in blockers


def test_unverified_claims_get_no_full_credit():
    from pqc_compass.core.agility import asset_agility
    base = {"id": "fw", "type": "network_device", "exposure": "internal", "data_lifetime_years": 5, "crypto_agility": "medium",
                "criticality": "high", "crypto": {"key_exchange": "ECDHE-P256"}}
    claimed = _assess({**base, "hardware_pqc_support": "yes"}).risks[0]
    checked = _assess({**base, "hardware_pqc_support": "yes", "pqc_support_verified": "yes"}).risks[0]
    assert asset_agility(claimed).factors["pqc_capability"] == 0.5
    assert asset_agility(checked).factors["pqc_capability"] == 1.0
    assert "hardware PQC support claimed, not verified" in claimed.blockers
    assert not any("hardware" in b for b in checked.blockers)


def test_threat_horizon_is_separate_from_regulatory_deadline():
    sys = dict(SCENARIOS[0])
    moderate = _assess(sys)
    early = _assess(sys, org={"crqc_scenario": "early"})
    assert moderate.config.crqc_year == 2035 and early.config.crqc_year == 2030
    assert early.risks[0].score >= moderate.risks[0].score
    # the threat scenario does not move regulatory dates ...
    assert [p.target for p in build_roadmap(early)][3:] == [p.target for p in build_roadmap(moderate)][3:]
    # ... and the jurisdiction does not move the threat
    au = _assess(sys, org={"jurisdiction": "australia"})
    assert au.config.crqc_year == 2035 and au.regulation.signatures == dt.date(2030, 12, 31)
    assert {p.key: p.target for p in build_roadmap(au)}["signatures-pki"] == "2030-12-31"


def test_profiles_appetite_and_overrides():
    assert set(PROFILES) >= {"reference", "us-federal", "us-nss", "eu", "uk", "canada", "australia", "uae"}
    assert {y for y, _ in CRQC_SCENARIOS.values()} == {2030, 2035, 2040}
    low = resolve("eu", risk_appetite="low", today=dt.date(2026, 12, 1))
    assert low.crqc_scenario == "early" and low.key_establishment == dt.date(2029, 12, 31)
    high = resolve("eu", risk_appetite="high", today=dt.date(2026, 12, 1))
    assert high.crqc_year == 2035                  # a high appetite does not push the threat later
    custom = _assess(SCENARIOS[0], org={"jurisdiction": "uae", "sector": "banking",
                                        "deadlines": {"key_establishment": "2028-06-30"}})
    reg = custom.regulation
    assert reg.key_establishment == dt.date(2028, 6, 30) and reg.sector == "financial"
    assert any("Central Bank" in n for n in reg.notes)
    assert custom.risks[0].deadline_at_risk        # medium agility: 2 years from 2026-12 passes 2028-06-30
    with pytest.raises(ValueError):
        _assess(SCENARIOS[0], org={"jurisdiction": "mars"})
