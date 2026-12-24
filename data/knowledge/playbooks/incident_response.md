---
title: Incident response playbook
attack: T1078, T1190, T1059, T1053.005, T1134, T1068
---
# Incident response playbook

Use this playbook when no specific playbook fits, or when an alert shows several stages of an attack.

## Signs to look for
- Code started by a service or web server account, or a process that suddenly runs as SYSTEM.
- A new scheduled task, service or account created shortly after a suspicious event.
- Several alerts on the same host, user or address within a short time.

## Confirm or rule out
- Build a short timeline from the event ids. Separate what the logs show from what is supposed.
- Confirmed when at least two independent events support the same attack stage.
- Ruled out when a planned change, an approved tool or a test explains every event.

## Response steps
1. Contain first when harm is in progress: `isolate_host` for a host that runs attacker code.
2. Use `disable_user` when an account acts for the attacker, and `block_ip` for an external source that is still active.
3. Use `create_ticket` to request evidence collection, removal of the cause, recovery and a review of lessons learned.
4. On a critical server, prefer `create_ticket` with an urgent owner, because isolation can stop a business service.

## Escalate when
- A domain controller, backup server or administrator account is involved.
- More than one host is affected, or data may have left the network.

## Related ATT&CK techniques
T1078, T1190, T1059, T1053.005, T1134, T1068

## Sources
- NIST SP 800-61 Rev. 3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management: https://csrc.nist.gov/pubs/sp/800/61/r3/final
- CISA, Federal Government Cybersecurity Incident and Vulnerability Response Playbooks: https://www.cisa.gov/sites/default/files/2024-08/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf
