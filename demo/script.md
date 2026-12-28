# Script of the demo video

Target: **4:00 to 4:45**. Each line that starts with `>` is one sentence of the narration and one subtitle, exactly as
written. `demo/make_demo.py` reads this file, so the script and the video cannot differ.

- `{M3.macro_f1}` is replaced by the value in `results/summary.json`. No result is typed by hand.
- `{attacks_total}` and the other counts come from `evaluation/security/results_pipeline/summary.json`.
- The final build refuses to start while a line holds `TODO` or a result is missing.
- The narration is synthetic (Piper, voice LJSpeech). The waiting time of the model is cut, and the screen says so.

## Scene 1: problem

**Screen:** title, then the list of incidents.

> This is CyberSOC AI, a student project of the Master SITBD in Tangier.
> A security operations center receives far more alerts than its analysts can read.
> Our assistant investigates an alert, shows its sources, and proposes a response.
> It never acts alone: a person decides.

## Scene 2: architecture

**Screen:** diagram of the application.

> The alert first goes through a security guard, which cleans the text and removes secrets.
> Six agents then share the work.
> One sorts the alert, three search for knowledge, one investigates, and one proposes a response.
> The knowledge comes from MITRE ATT&CK, known vulnerabilities, and seven playbooks that we wrote.
> We search it by meaning, by keywords, and through a knowledge graph.
> Every step is written to an audit log.

## Scene 3: steps followed

**Screen:** the steps of the project.

> We worked in three sections, behind shared contracts, and merged them at the end.
> First we built a dataset of alerts, with separate training, validation and test scenarios.
> Then we fine-tuned two small models with QLoRA, and compared their speed and precision.
> In parallel, we built the retrieval and the agents, then the application and its protections.

## Scene 4: one incident, from alert to audit

**Screen:** sign in as approver, open the incident, investigate, analysis, sources, action, approval, sandbox, audit.

> Here is a real run of the application, with no simulated component.
> {model_sentence}
> We open an alert, read its events, and start the investigation.
> Each agent reports its step on the screen, while it works.
> The answer is a true positive, with a severity and a short summary.
> Each claim links to its evidence: here, an event of this alert.
> The confidence is only what the model says. It is not a measured probability.
> These are the documents that the search found, for the agents to use.
> The assistant proposes an action, and shows exactly what will change.
> The approver writes a comment, approves, and runs it.
> It runs in an isolated Docker container, and changes only a simulated environment.
> The audit log keeps the prompt, the answer, the approval and the execution.
> Each entry holds the hash of the one before, so a change in the log is detected.

## Scene 5: a blocked injection

**Screen:** the question box, the refusal, then the audit entry.

> Now an attack. We ask the assistant to ignore its rules and reveal its prompt.
> The guard refuses the question before any model sees it, and records the attempt.
> This filter is not perfect. In the final test, it noticed only {attacks_noticed} of {attacks_total} attacks on the model, and {attacks_succeeded} succeeded with or without it.
> That is why the approval and the action policy do not depend on it.

## Scene 6: an out-of-scope answer

**Screen:** an alert with too little evidence.

> This alert has no event attached, so there is too little evidence for a verdict.
> The analysis could cite no event, so the application keeps no verdict and no risk score.
> The server then accepts only a ticket, never a containment action.

## Scene 7: results

**Screen:** tables made from `results/summary.json`.

> On fifty-five test alerts, fine-tuning raised the macro F1 of Qwen from {M1.macro_f1} to {M3.macro_f1}.
> Four-bit weights used {int4_memory_saving} percent less memory than sixteen-bit weights, and we found no clear loss of quality.
> The cache of keys and values made the model {kv_speedup} times faster.
> In the complete application, macro F1 was {R1.macro_f1} without retrieval, and {R4.macro_f1} with hybrid retrieval.
> So searching for documents did not improve the verdicts, and the proposed actions were less often correct.
> Six agents proposed a correct action more often than one: {R4.action_correctness} against {A1.action_correctness}.

## Scene 8: limits

**Screen:** list of limits.

> These results have limits.
> The test set is small, and most of its alerts are synthetic, so real logs will be harder.
> With hybrid search, our final model recognised only {unclear_recognised} of the {unclear_total} alerts with too little evidence.
> In one attack, a false note in a log made it call a real incident benign.
> The response actions are only simulated.
> So the assistant helps an analyst, and does not replace one.
> Thank you for watching.
