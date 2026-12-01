"""Two narrow LLM tasks, each with a fixed label set, JSON output and an 'unknown/unclear' escape hatch.

A. industry: what industry is this organisation in?   (feeds the regulated-sector context and a filter)
B. role:     is this a customer or a provider?         (fixes provider leaks the rules miss)
"""
from __future__ import annotations

import json
import re

INDUSTRIES = ["healthcare", "legal", "accounting_finance", "real_estate", "education", "government",
              "manufacturing_industrial", "retail_ecommerce", "hospitality_travel", "it_technology",
              "telecom_hosting", "construction_engineering", "nonprofit_community", "media_marketing",
              "transport_logistics", "energy_utilities", "other", "unknown"]
ROLES = ["customer", "provider", "unclear"]

SYSTEM = ("You classify organisations from internet-scan evidence for a B2B security sales team. "
          "Use only the evidence given. Domain names, certificate names and page titles are the main clues. "
          "If the evidence does not support an answer, choose the 'unknown' or 'unclear' option rather than guessing. "
          "Reply with one JSON object and nothing else.")

INDUSTRY_PROMPT = """Organisation evidence:
{evidence}

Which industry is this organisation in? Choose exactly one of: {labels}.
Reply as JSON: {{"industry": "<label>", "confidence": <0.0-1.0>, "reason": "<max 15 words citing the evidence>"}}"""

ROLE_PROMPT = """Organisation evidence:
{evidence}

Is this organisation a CUSTOMER (runs its own systems; a potential buyer of security services) or a PROVIDER
(hosting company, ISP, telco, cloud or managed-service provider whose IPs carry other people's systems)?
Many services, many unrelated hostnames, or hosting/telco words point to a provider.
Choose exactly one of: customer, provider, unclear.
Reply as JSON: {{"role": "<label>", "confidence": <0.0-1.0>, "reason": "<max 15 words citing the evidence>"}}"""


def evidence_text(c: dict) -> str:
    """Compact, bounded evidence block (keeps cost predictable: ~200-400 input tokens)."""
    lines = [f"company key: {c['company']}", f"network owner (org field): {c.get('org') or '-'}",
             f"city: {c.get('city') or '-'}", f"services seen: {c.get('services')}, distinct IPs: {c.get('ips')}",
             f"hostnames: {c.get('hostnames') or '-'}", f"certificate names: {c.get('cert_names') or '-'}",
             f"page titles: {c.get('page_titles') or '-'}"]
    return "\n".join(l[:300] for l in lines)


def prompt_for(task: str, c: dict) -> str:
    if task == "industry":
        return INDUSTRY_PROMPT.format(evidence=evidence_text(c), labels=", ".join(INDUSTRIES))
    return ROLE_PROMPT.format(evidence=evidence_text(c))


def parse(task: str, text: str) -> dict:
    """Parse and validate; anything malformed becomes unknown/unclear with confidence 0 (counted, not hidden)."""
    field, labels, fallback = ("industry", INDUSTRIES, "unknown") if task == "industry" else ("role", ROLES, "unclear")
    m = re.search(r"\{.*\}", text, re.S)
    try:
        d = json.loads(m.group(0)) if m else {}
    except ValueError:
        d = {}
    label = str(d.get(field, "")).strip().lower()
    ok = label in labels
    try:
        conf = float(d.get("confidence", 0))
    except (TypeError, ValueError):
        conf = 0.0
    return {"label": label if ok else fallback, "confidence": conf if ok else 0.0,
            "reason": str(d.get("reason", ""))[:200], "valid": ok}


# ---- non-LLM baselines the LLM must beat --------------------------------------------------------------
KEYWORDS = {
    "healthcare": r"health|medical|clinic|dental|doctor|hospital|pharma|physio|psych|aged ?care|surgery|patient",
    "legal": r"legal|law|lawyer|solicitor|barrister|attorney",
    "accounting_finance": r"account|tax|finance|financial|capital|invest|wealth|bank|credit|insurance|super",
    "real_estate": r"real ?estate|realty|property|properties|homes",
    "education": r"school|college|university|\.edu|academy|education|learning|tafe",
    "government": r"\.gov|council|government|department|shire",
    "manufacturing_industrial": r"manufactur|industrial|engineering|machinery|steel|plastics|factory",
    "retail_ecommerce": r"shop|store|retail|motors|cars|fashion|boutique",
    "hospitality_travel": r"hotel|travel|tours|club|restaurant|cafe|resort",
    "it_technology": r"tech|software|it ?services|computer|digital|systems|data",
    "telecom_hosting": r"host|server|cloud|telecom|broadband|isp|network",
    "construction_engineering": r"construct|builder|building|civil|plumb|electrical",
    "nonprofit_community": r"trust|foundation|charity|church|community|association",
    "transport_logistics": r"transport|logistic|freight|shipping|fleet",
    "energy_utilities": r"energy|power|electric|water|gas|grid|solar",
}


def keyword_industry(c: dict) -> str:
    blob = " ".join(str(c.get(k) or "") for k in ("company", "cert_names", "page_titles", "hostnames")).lower()
    for label, pat in KEYWORDS.items():
        if re.search(pat, blob):
            return label
    return "unknown"
