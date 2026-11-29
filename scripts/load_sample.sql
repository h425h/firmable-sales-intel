-- Loads the 1-in-1000 sample into a DuckDB table `s` with the fields we explore.
-- Run: duckdb data/sample/sample.duckdb < scripts/load_sample.sql
CREATE OR REPLACE TABLE s AS
SELECT
  ip_str, port, transport, org, isp, asn, hostnames, domains, tags, product, version,
  location.country_code                                        AS cc,
  location.city                                                AS city,
  _shodan.module                                               AS module,
  json_extract_string(to_json(http), '$.title')                AS title,
  json_extract_string(to_json(ssl),  '$.cert.subject.O')       AS cert_o,
  json_extract_string(to_json(ssl),  '$.cert.subject.CN')      AS cert_cn,
  CAST(json_extract(to_json(ssl), '$.cert.expired') AS BOOLEAN) AS cert_expired,
  vulns IS NOT NULL                                            AS has_vulns,
  coalesce(list_contains(tags, 'cdn') OR list_contains(tags, 'cloud') OR list_contains(tags, 'honeypot'), false) AS is_noise,
  length(data)                                                 AS data_len
FROM read_json('data/sample/sample_1in1000.jsonl',
               format = 'newline_delimited', sample_size = -1,
               union_by_name = true, maximum_object_size = 67108864);
SELECT count(*) AS records_loaded FROM s;
