"""Step 23: noise filtering. Records are tagged with a reason, never deleted.

Layers (in order): scanner tags → cloud/CDN provider domains the tags miss → empty response.
Deduplication by ip:port:transport happens in the pipeline before this runs.
"""
from __future__ import annotations

NOISE_TAGS = ("honeypot", "cdn", "cloud")
# Provider domains that host other people's machines but carry no `cloud` tag (found in Step 16)
UNTAGGED_CLOUD_DOMAINS = {
    "googleusercontent.com", "amazonaws.com", "cloudfront.net", "azure.com", "cloudapp.net",
    "linodeusercontent.com", "flyio.net", "scw.cloud", "your-server.de", "contaboserver.net",
    "vultrusercontent.com", "digitaloceanspaces.com", "ovh.net", "ovh.ca", "sl-reverse.com",
    "hwclouds-dns.com", "colocrossing.com", "datapacket.com", "cloudflare.net", "akamaitechnologies.com",
    "parklogic.com", "kanakakava.com",   # domain-parking network (4,416 AU records)
}


def noise_reason(d: dict) -> str | None:
    tags = set(d.get("tags") or [])
    for t in NOISE_TAGS:
        if t in tags:
            return f"{t}_tag"
    doms = set(d.get("domains") or [])
    if doms & UNTAGGED_CLOUD_DOMAINS:
        return "provider_domain"
    if not d.get("data") and not any(k in d for k in ("http", "ssl", "ssh", "ntlm", "isakmp", "rdp_encryption")):
        return "empty_response"
    return None
