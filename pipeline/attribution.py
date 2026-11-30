"""Step 24: who owns this service? Returns an owner key, how we know, owner type and confidence.

Clue order (strongest first):
  1. NTLM domain that is a public domain (e.g. skyreach.com.au)            -> high
  2. TLS certificate name (CN/SAN) on a non-provider domain                  -> high
  3. Certificate organisation (subject O) that isn't a vendor/default value  -> medium
  4. `org` when the organisation owns its own IP block (not ISP/host/cloud)  -> medium
  5. Hostname / reverse-DNS domain on a non-provider domain                  -> low
  6. NTLM domain ending .local/.internal (name hint only)                    -> low
Owner type is then assigned from the key and the org: business, isp, host, cloud, government,
education, enterprise, security_vendor, parked, unknown.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

# second-level public suffixes seen in the data (a full Public Suffix List is the production answer)
AU_SLD = {"com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au", "co.nz", "org.nz", "govt.nz", "ac.nz",
          "net.nz", "co.uk", "org.uk", "ac.uk", "my.id", "co.id", "or.id", "ac.id", "go.id", "web.id", "biz.id",
          "co.in", "net.in", "com.sg", "com.my", "com.vn", "com.cn", "com.hk", "co.jp", "co.kr", "com.br", "com.tw",
          "com.ph", "co.th", "in.th", "com.pk", "net.pk"}

ISP_WORDS = re.compile(r"(telstra|tpg|optus|vocus|aapt|iinet|internode|aussie broadband|superloop|dodo|exetel|"
                       r"leaptel|launtel|tangerine|spintel|nbn|vodafone|skymesh|skynet|pentanet|swoop|"
                       r"telcoinabox|5g network operations|uniti|occom|origin broadband|activ8me|harbour isp|"
                       r"frontier|vocus|singtel|kabul|"
                       r"network|networks|netw|communication|telecom|telco|internet|fibre|fiber|wholesale|"
                       r"broadband|wireless|idc|information cent|anycast|carrier|transit|isp\b|online|gaming|"
                       r"belong|opticomm|cyber space)", re.I)
HOST_WORDS = re.compile(r"(host|server|cloud|data ?cent|datacenter|vps|colo|web ?services|hostopia|vodien|"
                        r"dreamscape|digital ?pacific|crucial|mammoth|synergy wholesale|ventraip|iseek|"
                        r"micron21|equinix|ovh|contabo|linode|vultr|digitalocean|hetzner|leaseweb|rackmill|"
                        r"xtom|bunny|netcrafters|squiz|interconnect networks|macquarie technology|nextdc|"
                        r"network dynamics|intervolve|real world technology|fj networking|streamline|ipxo|binary lane|"
                        r"hostaway|relentless|managed|aumanaged|zettagrid|unified layer)", re.I)
# Org names that are clearly registered outside Australia (India, Indonesia, Romania, Germany...): the
# IP is geolocated to AU (often VPS ranges) but the organisation is not an Australian prospect.
FOREIGN_ORG = re.compile(r"(private limite|pvt\.? ltd|technology private|\bs\.?r\.?l\.?\b|\bgmbh\b|sdn\.? bhd|\bltda\b|"
                         r"\bjsc\b|\booo\b|co\.,? ?ltd\.?$|\bllp\b|pemerintah|badan nasional|vnnic|information center)", re.I)
HOST_IN_DOMAIN = re.compile(r"(host|server|vps|hosting|cloud|webhost|datacent|colo|bnr\.la|perthweb)", re.I)
PROVIDER_DOMAINS = re.compile(r"(tpgi|telstra|bigpond|optusnet|iinet|internode|aussiebb|superloop|dodo|exetel|"
                              r"nbn|vocus|aapt|servercontrol|smartservers|vodien|digitalpacific|hosting24|"
                              r"hostingplatform|ds\.network|crucialx|web24|aussiehost|ventraip|cpanel|plesk|"
                              r"dpvps|web-servers|stableserver|syd\d|mel\d|nexon|sslip\.io|nip\.io|"
                              r"in-addr\.arpa|one\.one|cloudflare|amazonaws|google|azure|microsoft|akamai|"
                              r"zscaler|service-now|salesforce|meraki|gpcloudservice|static|dynamic|"
                              r"broadband|dsl\.net|customer|vmh\d+|rs\d{4,}|sau-|"
                              # dynamic DNS / device cloud names: the name belongs to a service, not a company
                              r"hopto\.org|ddns|no-ip|noip|duckdns|dyndns|dynu|synology\.me|myqnapcloud|"
                              r"tplinkdns|asuscomm|mynetname|freeddns|zapto|servebeer|sytes|"
                              # device vendors' default certificate names
                              r"draytek|fortinet|mikrotik|ubnt|ui\.com|sophos|sonicwall|teltonika|"
                              # registrars, IP brokers, ASN-named domains
                              r"netregistry|crazydomains|godaddy|secureserver|ipxo|^as\d+|leaptel|"
                              r"[a-z]+\.network$|belong\.com|zettagrid|unifiedlayer|bluehost|hostgator|"
                              r"sbcglobal|att\.net|comcast|verizon|rr\.com|charter|cox\.net|shawcable|rogers)", re.I)
ENTERPRISE = re.compile(r"(servicenow|salesforce|apple|google|microsoft|meta platforms|amazon|ibm|oracle|webex|"
                        r"vmware|dell|hewlett|hp inc|lenovo|adobe|atlassian|"
                        r"walmart|optum|unitedhealth|cisco|vmware|huawei|alibaba|tencent|samsung|sony)", re.I)
SECURITY_VENDOR = re.compile(r"(zscaler|fortinet|palo alto|check ?point|sophos|crowdstrike|cloudflare|"
                             r"akamai|imperva|incapsula|watchguard|sonicwall|darktrace)", re.I)
GOV = re.compile(r"(\.gov\.au$|\.gov$|\.govt\.nz$|department|council|government|commission|authority|city of|"
                 r"\bministry\b|parliament|police|defence|state library|national library|healthshare|"
                 r"territory of|shire|citec|pemerintah|badan nasional)", re.I)
EDU = re.compile(r"(\.edu\.au$|\.edu$|\.ac\.nz$|universit|school|college|tafe|education|academy|"
                 r"catholic education|institute of technology)", re.I)
PARKED = re.compile(r"(parklogic|kanakakava|sedo|bodis|parkingcrew)", re.I)
DEFAULT_CERT_O = {"MyCompany", "NA", "none", "Acme Co", "XX", "Internet Widgits Pty Ltd", "Default Company Ltd",
                  "DrayTek Corp.", "Fortinet", "Fortinet Ltd.", "Cisco Systems Inc.", "Synology Inc.", "Plesk",
                  "Ubiquiti Inc.", "Digi International Inc.", "Zhejiang\xa0Dahua\xa0Technology\xa0Co.,Ltd.",
                  "MikroTik", "Teltonika", "QNAP Systems, Inc.", "Palo Alto Networks, Inc.", "WatchGuard",
                  "Private Internet Access", "Huawei", "Meraki LLC", "Cloudflare, Inc.", "CloudFlare, Inc."}
DEFAULT_CN = re.compile(r"^(localhost|fortigate|fg[0-9a-z]+|vigor router|router|draytek|teltonika|rk-|"
                        r"appliance_certificate|default|www\.example\.com|[0-9.]+$|[0-9a-f:]+$)", re.I)


def _norm_name(o: str) -> str:
    o = re.sub(r"[\s,.;:]+(pty\.?\s*)?(ltd\.?|limited|inc\.?|llc|corp\.?|co\.?)?[\s,.;:]*$", "", o.strip(), flags=re.I)
    return re.sub(r"[\s,.;:]+$", "", o).strip().lower()


def registered_domain(name: str | None) -> str | None:
    if not name:
        return None
    n = name.lower().strip().lstrip("*.").rstrip(".")
    if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", n) or DEFAULT_CN.search(n):
        return None
    parts = n.split(".")
    # second-level public suffixes: listed ones (com.au, my.id...) plus the generic pattern used by many
    # countries (com.pg, net.br, org.za, gov.xx...): a full Public Suffix List is the production answer
    generic_sld = parts[-2] in ("com", "net", "org", "gov", "edu", "co", "ac", "or", "go", "ne", "mil") and len(parts[-1]) == 2
    if len(parts) >= 3 and (".".join(parts[-2:]) in AU_SLD or generic_sld):
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


@dataclass(frozen=True)
class Owner:
    key: str | None        # company identifier: registered domain or normalised org name
    method: str            # which clue was used
    owner_type: str
    confidence: str        # high / medium / low / none


def _owner_type(key: str, org: str) -> str:
    if key in ("unknown", "none", "n/a", ""):
        return "unknown"
    blob = f"{key} {org}"
    if PARKED.search(blob):
        return "parked"
    if GOV.search(key) or (GOV.search(org) and not ISP_WORDS.search(org)):
        return "government"
    if EDU.search(key) or EDU.search(org):
        return "education"
    if SECURITY_VENDOR.search(key):
        return "security_vendor"
    if ENTERPRISE.search(key):
        return "enterprise"
    if PROVIDER_DOMAINS.search(key) or HOST_IN_DOMAIN.search(key) or HOST_WORDS.search(key):
        return "host" if HOST_WORDS.search(org) or not ISP_WORDS.search(org) else "isp"
    return "business"


def attribute(d: dict, provider_orgs: frozenset = frozenset()) -> Owner:
    """provider_orgs: orgs found (by a first pass over the data) to host several different
    certificate/hostname owners, so their IP space belongs to customers, not to them."""
    org = d.get("org") or ""
    cert = (d.get("ssl") or {}).get("cert") or {}
    subj = cert.get("subject") or {}
    ntlm = d.get("ntlm") or {}

    # 1. NTLM public domain
    nd = (ntlm.get("dns_domain_name") or "").lower()
    if nd and not re.search(r"\.(local|internal|lan|corp|int|ad|home)$", nd) and "." in nd:
        rd = registered_domain(nd)
        if rd and not PROVIDER_DOMAINS.search(rd):
            return Owner(rd, "ntlm_domain", _owner_type(rd, org), "high")   # a hosting domain is typed "host"
    # 2. certificate name
    for name in [subj.get("CN")] + list((d.get("ssl") or {}).get("cert", {}).get("extensions", {}) and [] or []):
        rd = registered_domain(name)
        if rd and rd != "example.com" and not PROVIDER_DOMAINS.search(rd):
            return Owner(rd, "cert_name", _owner_type(rd, org), "high")     # a hosting domain is typed "host"
    # 3. certificate organisation
    o = (subj.get("O") or "").strip()
    cn = (subj.get("CN") or "").lower()
    if (o and o not in DEFAULT_CERT_O and not SECURITY_VENDOR.search(o)
            and len(o) > 3 and "example.com" not in cn and not cn.startswith("localhost")):
        key = _norm_name(o)
        return Owner(key, "cert_org", _owner_type(key, org), "medium")
    # 4. org that owns its own IP space
    if (org and org not in provider_orgs and not ISP_WORDS.search(org) and not HOST_WORDS.search(org)
            and not re.match(r"Company [0-9a-f]{8}", org)):
        key = _norm_name(org)
        t = _owner_type(key, org)
        return Owner(key, "own_ip_block", t, "medium")
    # 5. hostname / reverse DNS
    for h in (d.get("hostnames") or []):
        rd = registered_domain(h)
        # hosting naming schemes (webhost.co.nz, bnr.la) are the provider's, not the customer's
        if rd and not PROVIDER_DOMAINS.search(rd) and not PROVIDER_DOMAINS.search(h) and not HOST_IN_DOMAIN.search(rd):
            return Owner(rd, "hostname", _owner_type(rd, org), "low")        # 3/8 correct in v1 check
    # 6. internal NTLM name as a hint
    # (internal NTLM names like sec.local / mylab.internal are not used: 0 of 6 were identifiable)
    # nobody we can name: ISP line, host or cloud
    t = "isp" if ISP_WORDS.search(org) else "host" if HOST_WORDS.search(org) else "unknown"
    return Owner(None, "none", t, "none")


def find_provider_orgs(records, min_distinct_owners: int = 3) -> frozenset:
    """First pass: an org whose IP space carries certificate/hostname names of >= N different
    registered domains (excluding its own) is a provider for other people.

    Not providers: government, education and enterprise orgs (they run many domains of their own,
    e.g. a department with 6 agency domains), and domains that share a word with the org's name
    (deloitte.com and deloitte.com.au for "Deloitte Services"). 18 gov/edu orgs and several large
    companies were wrongly flagged before this rule (Step 24 review)."""
    from collections import defaultdict
    owners = defaultdict(set)
    for d in records:
        org = d.get("org")
        if not org or GOV.search(org) or EDU.search(org) or ENTERPRISE.search(org):
            continue
        tokens = {t for t in re.findall(r"[a-z]{4,}", org.lower()) if t not in ("services", "group", "holdings", "australia", "limited", "technologies", "technology", "solutions")}
        cn = (((d.get("ssl") or {}).get("cert") or {}).get("subject") or {}).get("CN")
        for name in [cn] + list(d.get("hostnames") or []):
            rd = registered_domain(name)
            if rd and not PROVIDER_DOMAINS.search(rd) and not any(t in rd for t in tokens):
                owners[org].add(rd)
    return frozenset(o for o, ds in owners.items() if len(ds) >= min_distinct_owners)


def is_foreign_org(org: str | None) -> bool:
    """Org name registered outside Australia (India, Indonesia, Romania...). Market-relative, so it is a
    flag the Australian view filters on, not an owner type: an Indian company in India is a business."""
    return bool(org and FOREIGN_ORG.search(org))
