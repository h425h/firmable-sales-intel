"""LLM plumbing without the network: parsing, validation, caching and cost."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from llm.tasks import parse, prompt_for, keyword_industry  # noqa: E402
from llm.bedrock import Bedrock  # noqa: E402

class Fake:
    def __init__(self): self.n = 0
    def converse(self, **k):
        self.n += 1
        return {"output": {"message": {"content": [{"text": '{"industry": "legal", "confidence": 0.9, "reason": "law firm domain"}'}]}},
                "usage": {"inputTokens": 300, "outputTokens": 30}}

def test_parse_valid_and_invalid():
    assert parse("industry", '{"industry": "Legal", "confidence": 0.8}')["label"] == "legal"
    bad = parse("industry", '{"industry": "lawyers", "confidence": 0.8}')
    assert bad["label"] == "unknown" and bad["valid"] is False and bad["confidence"] == 0.0
    assert parse("role", "no json here")["label"] == "unclear"

def test_cache_and_cost(tmp_path):
    fake = Fake()
    llm = Bedrock("haiku", cache_path=str(tmp_path / "c.jsonl"), client=fake)
    c = {"company": "smrlegal.com.au", "org": "Telstra", "services": 1, "ips": 1}
    r1 = llm.complete("sys", prompt_for("industry", c)); r2 = llm.complete("sys", prompt_for("industry", c))
    assert fake.n == 1 and r2["cached"] is True
    assert round(llm.cost(300, 30), 6) == round(300 / 1e6 * 1.10 + 30 / 1e6 * 5.50, 6)

def test_keyword_baseline():
    assert keyword_industry({"company": "smrlegal.com.au"}) == "legal"
    assert keyword_industry({"company": "zzz.com.au"}) == "unknown"
