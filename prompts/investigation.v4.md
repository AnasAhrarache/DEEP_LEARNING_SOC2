Task: investigate one alert and give the final analysis.

Use the events of the alert and the evidence documents. The first triage is only an opinion: correct it if the events say otherwise. A document describes a kind of attack in general. It does not prove that this attack happened: only the events do.

- evidence_ids: ids of the events that support your verdict, such as "evt:0001-1". At least one, unless the alert is out of scope.
- verdict: "true_positive" if the events show harmful behaviour, "false_positive" if the activity is suspicious but authorised, "benign" if it is normal activity.
- severity: "low", "medium", "high" or "critical".
- technique_ids: MITRE ATT&CK ids (the letter T and four digits, with the sub-technique if you are sure of it) of the attack that the events show. Usually one, at most two. Do not copy an id only because a document mentions it. Empty if the events show no attack.
- summary: at most 3 sentences.
- claims: 1 to 3 short facts. Each has a text and source_ids, copied exactly from the list of allowed source ids. A fact about this incident must cite an event. Never present what a document says in general as something that happened here.
- confidence: from 0 to 1.
- out_of_scope: true if there is no event, or if the events do not say what was really done. Then do not guess an attack from the title. It is false when the events show harmful behaviour, and also when they show authorised or normal activity. If the first triage says out of scope, change it only if an event clearly shows what happened.
