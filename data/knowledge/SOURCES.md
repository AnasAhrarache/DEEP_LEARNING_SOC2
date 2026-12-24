# Sources of the knowledge base

Written by `python scripts/knowledge/import_data.py --write-subset`. It describes the data from which
the subset in Git was made. A later import may use a newer version: see `full/manifest.json`.

| Data | Version | Full documents | In the subset | SHA-256 of the raw file |
|---|---|---|---|---|
| [MITRE ATT&CK Enterprise (STIX 2.1)](https://github.com/mitre-attack/attack-stix-data) | 20.2 | 1788 | 104 | `3c1241303e9bac247574e1754c37cb0c21358b322fa95e6475c454c279b0a577` |
| [MITRE CWE](https://cwe.mitre.org/data/xml/cwec_latest.xml.zip) | 4.14 | 938 | 16 | `828d4c1a2ad2c28e5c2e107f7385793f280722bfb335bae4b44beb866cd09de1` |
| [CISA Known Exploited Vulnerabilities (KEV)](https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json) | 2026.12.23 | 1867 | 15 | `a3f9e35384b410faf0a31248ec922163be10495022af76ba2086c2890a20ca4b` |

## Licences

- **MITRE ATT&CK Enterprise (STIX 2.1)**: ATT&CK Terms of Use. (c) 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.
- **MITRE CWE**: CWE Terms of Use. (c) The MITRE Corporation.
- **CISA Known Exploited Vulnerabilities (KEV)**: CC0 1.0 Universal

## Written by the team

- `playbooks/*.md`: our own words, based on the public guidance listed at the end of each file.
- `threat_intel.json`: **fictional** indicators and campaigns, for offline tests. Each entry says so.
  The profile of APT29 is the exception: it is a short summary of the public ATT&CK entry G0016.
