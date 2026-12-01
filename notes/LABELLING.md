# Labelling guide (Step 33)

Sheet: `eval/labels_companies.csv`, 60 Australian companies in random order. Scores and ranks are hidden in `eval/labels_companies_key.csv`; don't open it until labelling is done.

Judge each row from its company name, org, hostnames, certificate names, page titles and findings. Look a domain up if unsure. Fill three columns:

## priority_label: would a security rep call them this week?
- **hot**: a real organisation with a serious, quotable gap a rep could open with (unsupported Exchange, exposed RDP/SMB/database, exposed admin page with a known flaw).
- **warm**: a real organisation, but the gap is minor or uncertain (legacy TLS, expired certificate, inferred-only findings).
- **cold**: not worth a call (not a real prospect, a provider, a parked or junk domain, or nothing meaningful found).

## industry_label: one of
`healthcare` · `legal` · `accounting_finance` · `real_estate` · `education` · `government` · `manufacturing_industrial` · `retail_ecommerce` · `hospitality_travel` · `it_technology` · `telecom_hosting` · `construction_engineering` · `nonprofit_community` · `media_marketing` · `transport_logistics` · `energy_utilities` · `other` · `unknown`

Use `unknown` when the row gives no real clue (don't guess from the name alone if it's ambiguous).

## role_label: who is this?
- **customer**: an organisation running its own systems (a potential buyer).
- **provider**: a hosting company, ISP, telco, cloud or managed-service provider whose IPs carry other people's systems.
- **unclear**: can't tell.

## notes
Anything surprising, e.g. "domain is parked", "this is an IT provider, findings may be its clients'".
