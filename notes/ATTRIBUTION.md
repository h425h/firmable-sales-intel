# Filtering and company attribution (Steps 23–24)

Code: `pipeline/filters.py`, `pipeline/attribution.py`. Report + hand-check sample: `python scripts/attribution_report.py data/sample/au_records.jsonl --check 50`.

## Step 23: filtering (tag, don't delete)

Order: deduplicate by IP:port:transport → scanner tags → provider domains the tags miss → empty responses. Each dropped record keeps its reason, so a reviewer can switch a filter off.

| Reason | AU records | Share |
|---|---|---|
| duplicate (same IP:port:transport) | 25,183 | 27.3% |
| `cloud` tag | 15,586 | 16.9% |
| `cdn` tag | 6,584 | 7.1% |
| empty response, no protocol data | 5,995 | 6.5% |
| provider domain without a tag (Google Cloud, Fly.io, Hetzner, parking...) | 1,283 | 1.4% |
| `honeypot` tag | 1,276 | 1.4% |
| **kept** | **36,374** | **39.4%** |

## Step 24: who owns each service

**Clue order (strongest first):** NTLM public domain → certificate name → certificate organisation → `org` that owns its own IP block → hostname → internal NTLM name (hint only). Each service gets an owner key, the method used, an owner type and a confidence.

**Provider detection, two ways:**
1. **Word lists** for ISPs, hosts, dynamic DNS, device vendors' default certificates, registrars.
2. **Data-driven (first pass):** an `org` whose IP space carries certificate/hostname names of ≥ 3 different registered domains is hosting other people, so its name is never used as the owner. Found 321 such orgs.

**Iterations (each found by reading the top of the list):**
| Run | Problem at the top of the list | Fix |
|---|---|---|
| 1 | Aussie Fibre, Symbio, Kinetix, Indonesian/Vietnamese registries ranked as "businesses" | Generic network words + data-driven provider detection |
| 2 | `hopto.org` (dynamic DNS), `draytek.com` (device default cert), `as45671.net`, IP brokers, registrars | Exclusion patterns |
| 3 | Long tail of small ISPs/hosts (Spintel, Launtel, syrahost...) | **Stopped tuning; measured instead** (hand-check below) |

**Result on AU kept services (36,374):**

| Method | Services | | Owner type | Services |
|---|---|---|---|---|
| none (can't name) | 16,575 (45.6%) | | business | 15,202 (41.8%) |
| own IP block | 11,857 (32.6%) | | ISP | 11,938 (32.8%) |
| certificate name | 3,767 (10.4%) | | unknown | 3,123 (8.6%) |
| hostname | 3,409 (9.4%) | | host | 2,459 (6.8%) |
| certificate org | 741 (2.0%) | | security vendor | 1,776 (4.9%) |
| NTLM domain | 25 | | government / education / enterprise | 758 / 678 / 440 |

**4,467 owner keys; 3,795 typed "business"; 1,172 businesses with at least one exposure signal.** Examples that look right: Cochlear, Ausgrid, `edwards.local` (RDP + EOL Windows + NTLM leak), isphone.com.au, webclick.com.au, neptune.net.au.

## Hand-check (precision of attribution)

`eval/attribution_check.csv`: 46 services, stratified by method so every clue type is checked. For each row, decide whether `owner_key` is really the organisation that runs that service, and put `y`, `n` or `?` in `correct`.

### Round 1 (v1 rules): my labels in `eval/attribution_labels_v1.csv`

Judged from `org`, `cert_cn`, `hostname` and `title` without looking domains up. **30 y, 8 n, 8 ?** → precision **79%** excluding unsure, **65%** counting unsure as wrong. Small sample (6–8 per method) with repeats (UNSW ×4, ServiceNow ×4, Ausgrid ×5), so treat per-method numbers as rough.

| Method | y | n | ? | Verdict → confidence |
|---|---|---|---|---|
| NTLM public domain | 7 | 1 | 0 | Strongest → **high** |
| Certificate name | 7 | 0 | 1 | Strong → **high** |
| Own IP block | 7 | 1 | 0 | Good when the org really owns the block → **medium** |
| Certificate organisation | 6 | 2 | 0 | Vendor defaults leak in → **medium** |
| Hostname | 3 | 2 | 3 | Weak → **low** |
| Internal NTLM name (`.local`) | 0 | 2 | 4 | Can't identify anyone → **removed** |

**Why the failures happened:** VMware default cert on an ESXi host (vendor, not operator); placeholder org "Dis" on `www.example.com`; hosts' automatic naming (`webhost.co.nz`, `bnr.la`); `frenchexperience.24livehost.com` (key names the host); IPXO (IP-leasing marketplace); `sec.local`, `mylab.internal` (could be anyone).

**Also found:** owner *type* is wrong more often than owner *key* (Ausgrid is critical infrastructure/large, City of Albany is a council, Queen Adelaide Club was "unknown"); trailing commas (`"servicenow,"`) broke key matching. Clear small-business hits were rare: Queen Adelaide Club, watchandglassesrepair.com.au, gardenproducts.com.au.

### Fixes (v2) and re-check on the same 46 services (`eval/recheck_attribution.py`)

- Reject certificate orgs that are placeholders or sit on default/localhost/example.com certificates; key normalisation strips punctuation and company suffixes.
- **Identify first, type second:** a hosting domain found in a certificate or NTLM name is kept as the owner but typed `host` (so it's excluded from scoring), instead of being rejected.
- Hostnames that follow a host's naming scheme are rejected; IPXO, Binary Lane etc. added to providers; "city of" → government; public-suffix list extended (`my.id`, `co.nz`, `com.sg`...).
- Internal NTLM names never create a company.
- A first attempt *rejected* hosting/enterprise names outright: it dropped all 8 wrong rows but also lost 8 correct ones (precision 100%, recall 20/30). Switching to "identify, then type" recovered them.

| | Correct kept | Wrong kept | Unsure kept | Precision (excl. unsure) |
|---|---|---|---|---|
| v1 | 30 | 8 | 8 | 79% |
| v2 (same rows) | 30 (25 identical + 5 fixed normalisation) | 1 (`24livehost.com`, now typed host, so not scored) | 3 | **97%** |

**Caveat: v2 was tuned on these same 46 rows, so 97% is optimistic.** A fresh, untouched sample is in `eval/attribution_check_v2.csv` (30 rows, different seed) to measure v2 honestly.

### Round 2 (v2 rules, fresh sample): `eval/attribution_check_v2.csv`

**Labelled by Claude, not by me** (the agent that wrote the rules, so not fully independent; my spot-check of rows 8, 18, 23 and 28 is pending). Judged from the raw record fields.

**23 y, 3 n, 4 ?** → precision **88%** excluding unsure, **77%** counting unsure as wrong. That's below the 97% on the tuned rows, as expected, and above v1's 79%.

| Method | y | n | ? |
|---|---|---|---|
| Own IP block | 6 | 0 | 0 |
| Certificate organisation | 5 | 1 | 0 |
| Certificate name | 5 | 0 | 1 |
| Hostname | 2 | 1 | 3 |
| NTLM public domain | 5 | 1 | 0 |

**New failure patterns (v3 candidates, not fixed yet, to avoid tuning on the test set again):**
- A WiFi network name in a certificate org field (`Snybervale_WiFi`).
- A research cloud (`nectar.org.au`) naming the cloud instead of its user.
- A typo-domain of a host (`hosring24.com.au`, lookalike of hosting24) typed as a business.

**Owner type is still the weaker field:** TPG Telecom typed business (should be ISP), Internet Information Group typed business (should be host), Ausgrid typed business (large critical infrastructure).

**Sampling flaw:** 6 of 30 rows were Ausgrid (it has many services). Next samples should take **one row per company**.

**Good leads surfaced by the sample:** Webb Legal (law firm, Sophos VPN portal), Nurture Health Centre (VPN portal), Psych Solutions, GGI Architects (WinRM exposed + internal AD domain), Metro Solutions (remote access), Queen Adelaide Club (RDP + NTLM leak).

### Summary
| Check | Rules | Sample | Precision (excl. unsure) |
|---|---|---|---|
| Round 1 | v1 | 46 stratified, labelled by me | 79% |
| Re-check | v2 | same 46 (tuned on them) | 97% (optimistic) |
| Round 2 | v2 | fresh 30, labelled by Claude | **88%** (the honest number) |

**v2 totals (AU kept services):** 4,375 owner keys; 3,834 businesses; 1,173 businesses with ≥ 1 exposure signal.

## Known limitations
- Rules-based provider detection is whack-a-mole: the long tail of small ISPs and hosts keeps leaking through. In production I'd use a maintained registry (ASN-to-organisation data, PeeringDB, WHOIS) or Firmable's own company database to resolve owners.
- No cross-key merging: `example.com.au` (from a certificate) and "Example Pty Ltd" (from `org`) count as two companies.
- Company size is still a proxy (number of attributed services).

## Review fixes (30 Nov evening)

**Provider rule spot-check (all 312 flagged orgs):** 141 were already caught by word lists; **18 were government or education bodies wrongly flagged** (government departments, universities, CSIRO, Defence), plus large companies such as Deloitte. They run many domains of their own (a department with six agency domains), which the "≥ 3 different owners" test mistook for hosting. Fix: government/education/enterprise orgs are exempt, and domains sharing a word with the org's name don't count (deloitte.com for "Deloitte Services").

**Leaks at the top of the ranking:** an ISP (belong.com.au), hosts (Zettagrid, Unified Layer, managed hosts) and foreign organisations geolocated to Australia (Indian "Private Limited" companies, Indonesian/Vietnamese registries). Fix: provider patterns extended and a new owner type, `foreign`, excluded from the default scoring (62 owners).

**Ranking preview after the fixes** (`scripts/rank_preview.py`): 3,762 business owners, 1,146 scored. The top 20 is now mostly real mid-market organisations with a quotable gap, chiefly unsupported on-prem Exchange (Baker Motors, SMR Legal, Disability Trust, Crescent Capital...). **Residual leaks I chose not to patch** (whack-a-mole): `emilcdvvustit.bio` (junk hostname on a host), Formosa Sydney, possibly Nawalogic (IT provider).
