# CyberLens MVP Contract

**Status:** Locked for first implementation  
**Wedge:** Linux syslog / auth-style text (+ a few Apache/httpd lines)  
**Product set:** Closed (see `data/products.json`)  
**Non-goals:** ATT&CK, graphs, microservices, open-world CPE, LLM CVE prediction

## Event taxonomy (T1)

`AUTHENTICATION_FAILURE` · `AUTHENTICATION_SUCCESS` · `PRIVILEGE_ESCALATION` · `PROCESS_CREATION` · `NETWORK_CONNECTION` · `SERVICE_ERROR` · `SOFTWARE_BANNER` · `UNRESOLVED`

## Success for this increment

1. CLI `analyze` on a log file produces span-grounded entities and findings.
2. CVE IDs come only from `data/cve_store.json`.
3. `eval` reports T1–T5 baseline metrics on `data/datasets/`.
4. Missing product/version is explicit (`Unresolved`), never fabricated.
