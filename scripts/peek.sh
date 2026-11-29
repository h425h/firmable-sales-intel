#!/usr/bin/env bash
# Read sample records by type, with bulky fields (HTML, favicon, cert chain) removed.
# Usage: ./scripts/peek.sh <type> [n] [--random] [--brief] [--file path]
#   --random  pick records at random instead of the first matches (which come from the start of the file)
#   --brief   one compact line per record: owner clues, product, CVE count, tags
# Types: any web ssh cve honeypot au ot eol expired risky cdn mail
t=${1:-any}; n=${2:-3}; shift 2 2>/dev/null
f=data/sample/sample_1in1000.jsonl; random=0; brief=0
while [ $# -gt 0 ]; do case $1 in --random) random=1;; --brief) brief=1;; --file) f=$2; shift;; esac; shift; done
has_tag() { echo "(.tags // []) | index(\"$1\")"; }
case $t in
  any)      q='true' ;;
  web)      q='.http and ((.tags // []) | index("cdn") | not) and ((.tags // []) | index("cloud") | not)' ;;
  ssh)      q='._shodan.module == "ssh"' ;;
  cve)      q='.vulns != null' ;;
  honeypot) q="$(has_tag honeypot)" ;;
  au)       q='.location.country_code == "AU"' ;;
  ot)       q='(._shodan.module // "") | test("omron|modbus|s7|bacnet|dahua|dnp3|fox|ethernetip")' ;;
  eol)      q="$(has_tag eol-product)" ;;
  expired)  q='.ssl.cert.expired == true' ;;
  risky)    q='[.port] | inside([3389,445,23,21,3306,5432,6379,9200,27017,5900,1433,502])' ;;
  cdn)      q="$(has_tag cdn)" ;;
  mail)     q='(._shodan.module // "") | test("smtp|imap|pop3")' ;;
  *) echo "unknown type: $t"; exit 1 ;;
esac
SLIM='del(.http.html, .http.favicon, .http.robots, .http.sitemap, .ssl.chain, .ssl.cert.extensions, .ssl.cert.pubkey, .ssl.dhparams, .ssl.handshake_states, .opts, .hash)
      | .vulns |= (if . then with_entries(.value |= {cvss, epss, verified}) else . end)
      | .data |= (if (. | length) > 600 then .[0:600] + " …[truncated]" else . end)'
BRIEF='{ip: .ip_str, port, cc: .location.country_code, city: .location.city, org, isp, hostnames, domains,
        cert: .ssl.cert.subject, title: .http.title, product, version, tags, cves: (.vulns // {} | length)}'
pick() { if [ $random = 1 ]; then awk 'BEGIN{srand()} {printf "%.8f\t%s\n", rand(), $0}' | sort -n | cut -f2-; else cat; fi; }
if [ $brief = 1 ]; then
  jq -c "select($q)" "$f" | pick | head -n "$n" | jq -c "$BRIEF"
else
  jq -c "select($q)" "$f" | pick | head -n "$n" | jq "$SLIM"
fi
