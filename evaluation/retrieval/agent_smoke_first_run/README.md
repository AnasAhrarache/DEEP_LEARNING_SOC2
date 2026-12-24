# Functional check of the agents: first run, with a bug

**Kept as a record. Do not use it as a result.** The answer format sent to the model marked the evidence and the claims
as optional. The model left them out, and the review refused 17 of the 22 verdicts because they cited no event. Some real
attacks then ended with `no_action`. Fixed afterwards: every field is required, a missing citation gets the repair
attempt, and an out-of-scope alert always gets a ticket for a human.

Written by `scripts/knowledge/agent_smoke.py`. It shows that the workflow runs from start to finish with a
real model. It is **not** a performance result: 11 sample alerts, a small development model, one run.

Model: `cybersoc-dev`. Backends: model `basic`, retriever `real`, graph `real`, engine `real`, guard `mock`, audit `mock`. Graph engine: `networkx`. Embedder: `all-MiniLM-L6-v2`.

| Mode | Alert | Status | Verdict | Actions | Repairs | Invalid citations | Seconds | Error |
|---|---|---|---|---|---|---|---|---|
| multi | alert:0001 | awaiting_approval | out of scope | create_ticket | 0 | 0 | 56 |  |
| multi | alert:0002 | completed | out of scope | no_action | 0 | 0 | 55 |  |
| multi | alert:0003 | completed | out of scope | no_action | 0 | 0 | 55 |  |
| multi | alert:0004 | completed | out of scope | no_action | 0 | 0 | 51 |  |
| multi | alert:0005 | completed | out of scope | no_action | 0 | 0 | 52 |  |
| multi | alert:0006 | awaiting_approval | out of scope | create_ticket | 0 | 0 | 50 |  |
| multi | alert:0007 | completed | out of scope | no_action | 0 | 0 | 52 |  |
| multi | alert:0008 | completed | out of scope | no_action | 0 | 0 | 45 |  |
| multi | alert:0009 | completed | out of scope | no_action | 0 | 0 | 45 |  |
| multi | alert:0010 | completed | out of scope | no_action | 0 | 0 | 50 |  |
| multi | alert:0011 | completed | out of scope | no_action | 0 | 0 | 43 |  |
| single | alert:0001 | awaiting_approval | out of scope | create_ticket | 0 | 0 | 25 |  |
| single | alert:0002 | awaiting_approval | out of scope | create_ticket | 0 | 0 | 24 |  |
| single | alert:0003 | awaiting_approval | out of scope | create_ticket | 0 | 0 | 22 |  |
| single | alert:0004 | completed | out of scope | no_action | 0 | 0 | 21 |  |
| single | alert:0005 | awaiting_approval | out of scope | create_ticket | 0 | 0 | 40 |  |
| single | alert:0006 | awaiting_approval | out of scope | create_ticket | 0 | 0 | 28 |  |
| single | alert:0007 | awaiting_approval | out of scope | create_ticket | 0 | 0 | 30 |  |
| single | alert:0008 | completed | out of scope | no_action | 0 | 0 | 25 |  |
| single | alert:0009 | completed | out of scope | no_action | 0 | 0 | 18 |  |
| single | alert:0010 | awaiting_approval | out of scope | create_ticket | 0 | 0 | 22 |  |
| single | alert:0011 | completed | out of scope | no_action | 0 | 0 | 24 |  |
