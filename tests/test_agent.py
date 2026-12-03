from pqc_compass.agent import AssistantAgent, build_context
from pqc_compass.agent.tools import TOOL_SPECS, TOOLS, call_tool
from pqc_compass.core.inventory import load_inventory
from pqc_compass.core.risk_engine import assess


def _ctx(path):
    return build_context(assess(load_inventory(path)))


def test_every_spec_has_a_tool():
    assert {t["name"] for t in TOOL_SPECS} == set(TOOLS)


def test_tools(example_path):
    ctx = _ctx(example_path)
    top = call_tool(ctx, "list_top_risks", {"limit": 3})
    assert len(top) == 3 and top[0]["score"] >= top[-1]["score"]
    assert call_tool(ctx, "get_system", {"asset_id": "nope"})["error"].startswith("Unknown system")
    sys_ = call_tool(ctx, "get_system", {"asset_id": "online-banking"})
    assert sys_["agility"]["score"] >= 0 and sys_["components"]
    pb = call_tool(ctx, "get_remediation", {"asset_id": "online-banking"})
    assert pb["platform"] == "nginx"
    wi = call_tool(ctx, "what_if", {"asset_id": "admin-ssh", "role": "key_exchange", "algorithms": ["mlkem768x25519-sha256"]})
    assert wi["new_score"] <= wi["old_score"]
    assert call_tool(ctx, "explain_algorithm", {"algorithm": "ML-KEM-768", "role": "key_exchange"})["status"] == "resistant"
    assert call_tool(ctx, "bogus", {})["error"]


def test_rules_fallback_routes(example_path):
    agent = AssistantAgent(_ctx(example_path), provider=None)
    assert agent.provider is None
    r = agent.ask("What should we fix first?")
    assert r.tool_calls[0]["tool"] == "list_top_risks" and "online-banking" in r.text
    assert agent.ask("how do I fix online-banking?").tool_calls[0]["tool"] == "get_remediation"
    assert agent.ask("what blocks our crypto agility?").tool_calls[0]["tool"] == "get_agility"
    assert agent.ask("hello").tool_calls[0]["tool"] == "get_summary"


class FakeProvider:
    """Plays a model that calls one tool, then answers from its result."""
    name = "fake"

    def __init__(self):
        self.calls = 0

    def chat(self, messages, tools):
        self.calls += 1
        if self.calls == 1:
            return {"content": "", "tool_calls": [{"id": "c1", "name": "get_agility", "arguments": {}}]}
        tool_msg = next(m for m in messages if m["role"] == "tool")
        return {"content": "From tool: " + tool_msg["content"][:30], "tool_calls": []}


class BrokenProvider:
    name = "broken"

    def chat(self, messages, tools):
        raise ConnectionError("down")


def test_llm_loop_uses_tools(example_path):
    r = AssistantAgent(_ctx(example_path), provider=FakeProvider()).ask("agility?")
    assert r.provider == "fake" and r.tool_calls == [{"tool": "get_agility", "arguments": {}}]
    assert r.text.startswith("From tool: {\"score\"")


def test_provider_failure_falls_back(example_path):
    r = AssistantAgent(_ctx(example_path), provider=BrokenProvider()).ask("What should we fix first?")
    assert "unavailable" in r.text and r.tool_calls[0]["tool"] == "list_top_risks"
