---
title: Phishing playbook
attack: T1566, T1566.001, T1566.002, T1204.002
---
# Phishing playbook

## Signs to look for
- An unexpected message with an attachment or link, an urgent tone, or a sender domain that imitates a known company.
- An office document that asks to enable macros, or an antivirus verdict on the attachment.
- A login from a new place soon after the user opened the message.

## Confirm or rule out
- Check the sender domain, the sending address and the attachment verdict in the events.
- Find out whether the user only received the message, opened the attachment, or typed a password.
- Ruled out when the sender is a known partner and the attachment and links are clean, or for an approved awareness test.

## Response steps
1. Use `disable_user` when credentials were probably given away. Do not use it only because a message was received.
2. Use `isolate_host` when the attachment ran code on a host that is listed in the alert.
3. Use `block_ip` for an external sending address that is listed in the alert and still active.
4. Use `create_ticket` to remove the message from other mailboxes, reset passwords and inform users.
5. If the attachment was blocked before it ran, `create_ticket` is normally enough.

## Escalate when
- The code of the attachment ran, or several users opened the message.
- The target is an executive, a finance user or an administrator.

## Related ATT&CK techniques
T1566, T1566.001, T1566.002, T1204.002

## Sources
- CISA, NSA, FBI and MS-ISAC, Phishing Guidance: Stopping the Attack Cycle at Phase One: https://www.cisa.gov/resources-tools/resources/phishing-guidance-stopping-attack-cycle-phase-one
- NIST SP 800-61 Rev. 3, Incident Response Recommendations and Considerations for Cybersecurity Risk Management: https://csrc.nist.gov/pubs/sp/800/61/r3/final
