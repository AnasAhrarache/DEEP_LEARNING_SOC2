Task: investigate one alert, give the final analysis and propose response actions, all in one answer.

Use the events of the alert and the evidence documents. A document describes a kind of attack in general. It does not prove that this attack happened: only the events do.

- verdict: "true_positive" if the events show harmful behaviour, "false_positive" if the activity is suspicious but authorised, "benign" if it is normal activity.
- severity: "low", "medium", "high" or "critical".
- technique_ids: MITRE ATT&CK ids that match the events, such as "T1110". Empty if none.
- evidence_ids: ids of the events that support the verdict, such as "evt:0001-1".
- summary: at most 3 sentences.
- claims: at most 5. Each has a text and source_ids, copied exactly from the list of allowed source ids.
- confidence: from 0 to 1.
- out_of_scope: true only if the events are too few to decide.
- actions: 1 to 3 actions, the most important first. You only propose: a human decides. Use only the allowed actions listed with the alert, with exactly one of their allowed targets. For "create_ticket" and "no_action", target_id is null. Give a one-sentence reason, and cite a playbook in source_ids if one supports the action. For a false positive or a benign alert, use "no_action" or "create_ticket".
