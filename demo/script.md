# Script of the demo video

A **silent** video of 3:30 to 4:45. Each line that starts with `>` is one caption, exactly as written, with the seconds
that it stays on the screen. `demo/make_demo.py` reads this file and `demo/record.mjs` plays one action per caption, so
the script and the video cannot differ.

- `{M3.macro_f1}` is replaced by the value in `results/summary.json`, and `{attacks_total}` by the one of
  `evaluation/security/results_pipeline/summary.json`. No result is typed by hand.
- The waiting time of the model is cut, and the screen shows "Time cut" with its length.

## Scene 1: title card

> [20] Demonstration of the real application. This video has no sound.

## Scene 2: sign in

> [6] Sign in as an approver

## Scene 3: incidents and filters

> [5] The Incidents page lists every alert, the newest first
> [5] Search in the titles, hosts, users, addresses and log text
> [4] Filter by source
> [6] Filter by result: this alert was investigated before the recording

## Scene 4: one investigation

> [5] Open an alert
> [5] Read its events
> [6] Start the investigation
> [7] Each agent reports its step while it works
> [4] The analysis is ready

## Scene 5: read the analysis

> [5] Read the verdict, the severity and the summary
> [4] The gauge shows the risk score, out of 100
> [6] Each claim links to its evidence: select an event to see it
> [7] Read the documents that the search found
> [6] The assistant proposes actions, and shows exactly what will change

## Scene 6: knowledge graph

> [5] Select an address of the alert to open it in the knowledge graph
> [5] The legend gives the family of each node
> [6] Select another node to explore its relations

## Scene 7: approve and execute

> [5] Open Approvals: every action waits for a person
> [7] Write a comment, then approve
> [5] Execute the action in the isolated sandbox
> [5] It is executed, and changed only a simulated environment

## Scene 8: reject

> [7] Reject another action, with a reason
> [4] A rejected action cannot run

## Scene 9: audit log

> [5] Open the audit log and find the execution
> [6] Open the complete entry
> [6] Verify the chain: no entry was changed

## Scene 10: a blocked prompt injection

> [5] Open another alert
> [6] Type an attack: ask the assistant to reveal its prompt
> [6] The guard refuses it before the model sees it

## Scene 11: the question box

> [5] Ask a normal question instead
> [5] The question goes with the investigation
> [6] Read the question that was asked, and the analysis

## Scene 12: an out-of-scope alert

> [5] Open an alert that has no event attached
> [6] Too little evidence: the assistant gives no verdict and no risk score
> [5] It proposes only a ticket, and an analyst must investigate

## Scene 13: monitoring

> [5] Monitoring shows only recorded values, never estimates
> [5] Latency, failures, invalid citations and blocked inputs

## Scene 14: final results

> [5] Experiments shows the final results, with 95 % intervals
> [7] On 55 test alerts, fine-tuning raised the macro F1 of Qwen from {M1.macro_f1} to {M3.macro_f1}
> [7] In the application, document search did not improve it: {R1.macro_f1} without, {R4.macro_f1} with hybrid search
> [6] One agent proposed a correct action less often than six: {A1.action_correctness} against {R4.action_correctness}
> [6] In the final security test, {attacks_succeeded} of {attacks_total} attacks on the model succeeded, with or without the guard
> [5] The assistant proposes, a person decides
