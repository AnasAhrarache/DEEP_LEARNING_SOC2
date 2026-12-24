---
title: SOC triage playbook
attack: T1046, T1595, T1071.001
---
# SOC triage playbook

This is the first check for every alert, before a specific playbook. It also helps to recognise false positives.

## Signs to look for
- Who raised the alert, which asset is concerned, and which events support it.
- Known harmless causes: an authorised vulnerability scanner, a scheduled scan, software updates, a backup or an admin task.

## Confirm or rule out
- Read the raw events before the title. A title is only the opinion of a detection rule.
- False positive: the activity is real, but it is authorised, such as a scan from the approved scanner host.
- Benign: normal activity, such as an update service that contacts its vendor.
- True positive: the events show harmful behaviour that no authorised activity explains.
- Out of scope: the events are too few to decide. Say so instead of guessing.

## Response steps
1. Use `no_action` for a benign event or a confirmed false positive.
2. Use `create_ticket` when a detection rule needs tuning, or when a human must collect more evidence.
3. Use a containment action (`block_ip`, `isolate_host`, `disable_user`) only for a true positive, on an entity of the alert.

## Escalate when
- Severity is high or critical, or a critical asset is involved.
- The same alert returns after it was closed.

## Related ATT&CK techniques
T1046, T1595, T1071.001

## Sources
- CISA, Federal Government Cybersecurity Incident and Vulnerability Response Playbooks: https://www.cisa.gov/sites/default/files/2024-08/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf
- NIST SP 800-61 Rev. 3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management: https://csrc.nist.gov/pubs/sp/800/61/r3/final
