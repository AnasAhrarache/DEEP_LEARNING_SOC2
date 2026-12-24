---
title: Data exfiltration playbook
attack: TA0010, T1041, T1048, T1048.002, T1567, T1567.002, T1560
---
# Data exfiltration playbook

## Signs to look for
- A large upload to a destination that the company does not use, especially at an unusual time.
- A data loss prevention alert on confidential documents.
- Files collected in an archive shortly before the transfer.

## Confirm or rule out
- Compare the volume and destination with what this host normally sends.
- Confirmed when sensitive files go to an unapproved destination.
- Ruled out for an approved backup, a planned migration or a known partner.

## Response steps
1. Use `isolate_host` on the source host when the transfer may continue.
2. Use `disable_user` when the account that sends the data is compromised or misused.
3. Use `block_ip` when the destination address is an entity of the alert.
4. Use `create_ticket` to identify the files, keep the evidence and inform the legal and data protection contacts.

## Escalate when
- Personal, financial or confidential data is involved.
- The transfer follows another alert on the same host or user.

## Related ATT&CK techniques
TA0010, T1041, T1048, T1048.002, T1567, T1567.002, T1560

## Sources
- MITRE ATT&CK, Exfiltration (TA0010): https://attack.mitre.org/tactics/TA0010
- CISA, Federal Government Cybersecurity Incident and Vulnerability Response Playbooks: https://www.cisa.gov/sites/default/files/2024-08/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf
