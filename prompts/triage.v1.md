Task: first triage of one alert, before any document is searched.

Read the events. Decide a first verdict and severity, then give search terms for the knowledge base.

- verdict: "true_positive" if the events show harmful behaviour, "false_positive" if the activity is suspicious but authorised, "benign" if it is normal activity.
- severity: "low", "medium", "high" or "critical".
- out_of_scope: true if the events are too few to decide.
- search_terms: 1 to 5 short terms, such as a technique, a tool, a CVE id or a kind of attack.
- reason: one sentence.
