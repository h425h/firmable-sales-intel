# Records I read by hand (Steps 11–13)

Read with `./scripts/peek.sh <type> <n>` on the 1-in-1000 random sample.
Caveat: without `--random`, peek shows the *first* matches, which come from the start of the file (timestamps within a few minutes). Use these to learn the shapes, not for frequencies.

## Step 11: one record, field by field

Record: `./scripts/peek.sh web 1`

- **Where is it?** IP 77.179.202.90, port 8089, Frankfurt, Germany, scanned 2026-11-27. Port 8089 is non-standard; with no product or banner, the record doesn't say what runs there.
- **What is it?** Almost nothing. `product` and `version` are missing. The raw `data` is an empty "404 Not Found": no page title, no server name, no components. Something answered, but the scan couldn't tell what.
- **Who owns the IP?** Telefonica Germany, an ISP (`isp`, ASN AS6805). `org` says "NCC" (probably a registry placeholder; to check). `link: "DSL"` suggests a broadband line.
- **Who might the customer be?** Unknown. The hostname `dynamic-077-179-202-090.77.179.pool.telefonica.de` is an automatic name from the ISP's dynamic pool, which points to a home or small-office line. `domains` = telefonica.de is the ISP, not a customer. No certificate, no title.
- **Is anything wrong with it?** Nothing visible: `vulns` null, no `tags`, no `ssl`. Code must handle missing fields without breaking.

**What it means for the project**
- ISP consumer lines are real and common: "owns the IP but isn't the buyer".
- Cheap to spot: pool-style hostnames (`dynamic-...pool...`), `link: DSL`, and `isp` matching the hostname's domain.
- Don't treat `domains` as the company's domain without checking who it belongs to.

## Step 12–13: varied records

| # | Type | IP / port | What the machine is | Who owns it | How I could tell | Would sales care, and why |
|---|---|---|---|---|---|---|
| 1 | ISP consumer line | 77.179.202.90 : 8089 | Unknown service returning an empty 404 | Telefonica Germany (ISP) | `isp`, hostname `dynamic-...pool.telefonica.de`, `link: DSL` | No. Home/small-office line in Germany, no company named |
| 2 | Hosting, CVEs | 31.70.101.195 : 443 | nginx 1.24.0 on Ubuntu serving a Polish exam-prep site | IONOS SE (host) | `org`, `isp`; cert is only an sslip.io name; page title is the only clue | No. Outside Australia, no company named. CVE-2023-44487 has EPSS 0.99999 but `verified: false`: likely a false lead |
| 3 | Honeypot, CVE-heavy *(probable match; re-check)* | 173.255.192.63 : 12284 | Fake web app claiming ~30 technologies at once (Jenkins, WordPress, Drupal, ColdFusion, Rails...), 234 CVEs | Linode / Akamai Connected Cloud | Tags `cloud` + `honeypot`; impossible mix of components | No. The most "vulnerable" record is fake. CVE count alone would rank it first |
| 4 | Honeypot | 8.157.4.244 : 12231 | "Java Message Service" with a garbage version (`=unV`) | Alibaba Cloud (China) | Tags `cloud`, `honeypot`; no hostnames | No. Fake system; product label can't be trusted |
| 5 | CDN edge | 192.230.81.134 : 8086 | Imperva/Incapsula WAF returning 503 | Incapsula | Tag `cdn`, hostname `...incapdns.net` | No. Vendor infrastructure; customer behind it unknown |
| 6 | CDN edge | 192.230.104.13 : 5560 | Same Incapsula 503 | Incapsula | Same as #5 | No. Same network appears in Singapore and Colombia, so location isn't the customer's |
| 7 | Hosting, mail | 27.50.65.251 : 587 | Exim mail server (STARTTLS) | Servers Australia (host) | Hostname `...servercontrol.com.au`, `org`; cert names the host's own server | No. Host's mail server; Australian but not a buyer; `vulns` null |
| 8 | Hosting, SSH | 51.161.199.138 : 22 | OpenSSH 8.2p1 on Ubuntu | OVH Australia | `org`; OVH default hostname pattern | Probably no. Rented server, no customer named |
| 9 | Cloud, SSH | 170.64.202.202 : 22 | OpenSSH 9.6p1 on Ubuntu | DigitalOcean | Tag `cloud`, `cloud.provider`; no hostname | No. Nothing identifies the customer |
| 10 | CDN edge, named customer | 184.85.88.234 : 443 | Akamai edge returning "Invalid URL" | Akamai | Tag `cdn`; cert + hostnames say `api-mercury.jio.com` | No. Names a customer (Jio, large Indian telco) but the IP is Akamai's; Frankston East is just where the edge sits |
| 11 | Cloud, CDN | 65.8.138.125 : 443 | CloudFront edge, TLS handshake failed | Amazon | Tags `cloud`, `cdn`; hostname `...cloudfront.net` | No. No customer identified, no certificate |

## Patterns I noticed

1. **Every record I read is owned by infrastructure**: hosts, CDNs, cloud and ISPs, including every Australian one. None clearly names an Australian mid-market business. Strong evidence for the Step 6 exclusions. *(Only 11 records from the start of the file, below the 20–30 planned. **At scale this pattern only partly held:** most records are infrastructure, but 3,762 business owners exist in the AU extract; see `ATTRIBUTION.md`.)*
2. **Tags are a free first filter.** `cdn`, `cloud`, `honeypot`, `eol-product` already classify records. Use them before writing custom rules.
3. **Location is where the machine sits, not where the customer is.** Akamai and CloudFront edges show Australian cities for foreign customers. Don't use `country_code` alone to mean "Australian company".
4. **The best customer clues are the certificate subject, hostnames and page title**, and they're often missing or misleading (#2 sslip.io, #7 the host's own name). Build owner resolution around them and measure how often it fails.
5. **Risk numbers need a confidence signal.** Heavy CVE lists are `verified: false`, and the biggest list belongs to a honeypot (#3). Keep verified status, owner confidence and risk as separate fields.

## Questions this raised
- What does `org: "NCC"` mean?
- How many non-CDN web records have a usable certificate organisation or page title?
- Among Australian records, are there *any* real businesses, or is it almost all infrastructure?
