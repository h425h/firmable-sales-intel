#!/usr/bin/env python3
"""Preview the ranking on a JSONL extract with the current filters, attribution, signals and weights.
A Python reference for the DuckDB scoring in Step 31; also recounts signals after the full filter.

Usage: python scripts/rank_preview.py data/sample/au_records.jsonl [--top 25]
"""
import argparse, collections, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import orjson, yaml  # noqa: E402
from pipeline.filters import noise_reason  # noqa: E402
from pipeline.attribution import attribute, find_provider_orgs, is_foreign_org  # noqa: E402
from pipeline.signals import detect  # noqa: E402

ap = argparse.ArgumentParser(); ap.add_argument("path"); ap.add_argument("--top", type=int, default=25); a = ap.parse_args()
W = yaml.safe_load(open(os.path.join(os.path.dirname(__file__), "..", "scoring", "weights.yaml")))
def recs():
    for l in open(a.path, "rb"):
        try: yield orjson.loads(l)
        except orjson.JSONDecodeError: yield json.loads(l)

def points(f, owner_type, svc_signals):
    s = f.signal; w = W["signals"].get(s)
    if s in ("V1_value_at_risk", "M1_maturity"): return 0.0
    if isinstance(w, dict): w = w.get(f.kind, min(w.values()))
    if s == "E3_edge_device" and ({"E4_eol_software", "E7_known_cve"} & svc_signals): w += W["signals"]["E3_edge_with_version_bonus"]
    if s == "E2_data_exposure" and owner_type == "host": w = 0
    if s == "E8_ot_iot" and owner_type != "business": w = 0
    return w * (W["inferred_multiplier"] if f.certainty == "inferred" else 1)

prov = find_provider_orgs(recs())
seen = set(); comp = collections.defaultdict(list); otype = {}
sig_all = collections.Counter(); sig_biz = collections.Counter()
for d in recs():
    k = (d.get("ip_str") or d.get("ipv6"), d.get("port"), d.get("transport"))
    if k in seen: continue
    seen.add(k)
    if noise_reason(d): continue
    o = attribute(d, prov); fs = detect(d)
    if o.owner_type == "business" and is_foreign_org(d.get("org")):   # AU view: foreign-registered orgs out
        o = o.__class__(o.key, o.method, "foreign", o.confidence)
    for s in {f.signal for f in fs}:
        sig_all[s] += 1
        if o.owner_type == "business": sig_biz[s] += 1
    if o.key:
        otype[o.key] = o.owner_type
        comp[o.key].append((k, fs, (d.get("http") or {}).get("title") is not None))

mat = W["maturity"]; var = W["value_at_risk"]; pc = W["per_company"]; frac = W["per_service"]["fraction_of_others"]
ranked = []
for key, svcs in comp.items():
    if otype[key] not in W["owner_type_rules"]["score_only"]: continue
    scores = []
    for k, fs, _ in svcs:
        sig = {f.signal for f in fs}
        p = sorted((x for x in (points(f, otype[key], sig) for f in fs) if x > 0), reverse=True)
        if p: scores.append((p[0] + frac * sum(p[1:]), k, fs))
    if not scores: continue
    scores.sort(key=lambda x: -x[0])
    exposure = scores[0][0] + pc["extra_service_bonus"] * sum(s for s, _, _ in scores[1:1 + pc["extra_service_cap"]])
    allsig = {f.signal for _, fs, _ in svcs for f in fs}
    value = var["multiplier"] if "V1_value_at_risk" in allsig and allsig & set(var["requires_any_of"]) else 1.0
    web = [fs for _, fs, isweb in svcs if isweb]; matweb = [fs for fs in web if any(f.signal == "M1_maturity" for f in fs)]
    m = 1.0
    if len(web) >= mat["min_web_services"] and len(matweb) / len(web) >= mat["min_share_of_web_services"]:
        n = max(sum(f.signal == "M1_maturity" for f in fs) for fs in matweb); m = 1 - min(mat["max_penalty"], mat["penalty_per_signal"] * n)
    reasons = sorted(((f, s) for s, _, fs in scores for f in fs if f.signal.startswith("E")), key=lambda x: -x[1])[:3]
    ranked.append((exposure * value * m, key, len(svcs), [f.detail for f, _ in reasons]))
ranked.sort(key=lambda x: -x[0])
print(f"{len(seen):,} unique services; {sum(1 for t in otype.values() if t == 'business'):,} business owners; {len(ranked):,} scored\n")
print("signals after full filter (all owners | business owners):")
for s in sorted(sig_all): print(f"   {s:<20} {sig_all[s]:>6,} | {sig_biz[s]:>6,}")
print(f"\ntop {a.top}:")
for i, (s, k, n, r) in enumerate(ranked[: a.top], 1): print(f"{i:>3}. {s:5.1f}  {k:<34} {n:>3} svc  {' | '.join(r)}")
print("\nowner types:", collections.Counter(otype.values()).most_common())
