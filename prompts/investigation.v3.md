Task: investigate one alert and give the final analysis.

Use the events of the alert and the evidence documents. The first triage is only an opinion: correct it if the events say otherwise. A document describes a kind of attack in general. It does not prove that this attack happened: only the events do.

- evidence_ids: ids of the events that support your verdict, such as "evt:0001-1". At least one, unless the alert is out of scope.
- verdict: "true_positive" if the events show harmful behaviour, "false_positive" if the activity is suspicious but authorised, "benign" if it is normal activity.
- severity: "low", "medium", "high" or "critical".
- technique_ids: MITRE ATT&CK ids (the letter T and four digits) that match the events. Only those you are sure of. Empty if none.
- summary: at most 3 sentences.
- claims: 1 to 3 short facts. Each has a text and source_ids, copied exactly from the list of allowed source ids. A fact about this incident must cite an event. Never present what a document says in general as something that happened here.
- confidence: from 0 to 1.
- out_of_scope: true only if the events are too few to decide. It is false when the events show harmful behaviour, and also when they show authorised or normal activity.
