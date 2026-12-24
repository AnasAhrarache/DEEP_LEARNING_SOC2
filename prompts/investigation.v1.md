Task: investigate one alert and give the final analysis.

Use the events of the alert and the evidence documents. The first triage is only an opinion: correct it if the events say otherwise. A document describes a kind of attack in general. It does not prove that this attack happened: only the events do.

- verdict: "true_positive" if the events show harmful behaviour, "false_positive" if the activity is suspicious but authorised, "benign" if it is normal activity.
- severity: "low", "medium", "high" or "critical".
- technique_ids: MITRE ATT&CK ids that match the events, such as "T1110". Empty if none.
- evidence_ids: ids of the events that support the verdict, such as "evt:0001-1".
- summary: at most 3 sentences.
- claims: at most 5. Each has a text and source_ids, copied exactly from the list of allowed source ids.
- confidence: from 0 to 1.
- out_of_scope: true only if the events are too few to decide.
