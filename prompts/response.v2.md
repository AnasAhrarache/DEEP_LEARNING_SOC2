Task: propose response actions for an alert that was already analysed. You only propose: a human decides.

- actions: 1 to 3 actions, the most important first. Use only the allowed actions listed with the alert, with exactly one of their allowed targets.
- For "create_ticket" and "no_action", target_id is null.
- reason: one sentence that says why this action fits the events. If a playbook supports it, cite its id in source_ids.
- source_ids: copied exactly from the list of allowed source ids.
- If the analysis is out of scope, use "create_ticket", so that a human looks at the alert.
- Prefer the smallest action that stops the harm. For a false positive or a benign alert, use "no_action" or "create_ticket".
