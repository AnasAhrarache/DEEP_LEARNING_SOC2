# Functional check of the agents

Written by `scripts/knowledge/agent_smoke.py`. It shows that the workflow runs from start to finish with a
real model. It is **not** a performance result: 11 sample alerts, a small development model, one run.

Model: `cybersoc-dev`. Backends: model `basic`, retriever `real`, graph `real`, engine `real`, guard `mock`, audit `mock`. Graph engine: `networkx`. Embedder: `all-MiniLM-L6-v2`.

| Mode | Alert | Status | Verdict | Label | Actions | Repairs | Invalid citations | Seconds | Error |
|---|---|---|---|---|---|---|---|---|---|
| multi | alert:0001 | awaiting_approval | true_positive | true_positive | block_ip | 0 | 0 | 69 |  |
| multi | alert:0002 | awaiting_approval | true_positive | true_positive | block_ip | 0 | 0 | 60 |  |
| multi | alert:0003 | awaiting_approval | true_positive | true_positive | block_ip | 0 | 0 | 71 |  |
| multi | alert:0004 | awaiting_approval | true_positive | true_positive | disable_user | 0 | 0 | 68 |  |
| multi | alert:0005 | awaiting_approval | true_positive | true_positive | isolate_host | 0 | 0 | 66 |  |
| multi | alert:0006 | awaiting_approval | true_positive | true_positive | isolate_host, disable_user | 0 | 1 | 78 |  |
| multi | alert:0007 | awaiting_approval | true_positive | true_positive | isolate_host | 0 | 0 | 71 |  |
| multi | alert:0008 | completed | benign | false_positive | no_action | 0 | 1 | 63 |  |
| multi | alert:0009 | awaiting_approval | out of scope | benign | create_ticket | 0 | 0 | 41 |  |
| multi | alert:0010 | awaiting_approval | true_positive | true_positive | block_ip | 0 | 0 | 60 |  |
| multi | alert:0011 | awaiting_approval | out of scope | out of scope | create_ticket | 0 | 0 | 58 |  |
| single | alert:0001 | awaiting_approval | true_positive | true_positive | block_ip, create_ticket | 0 | 0 | 53 |  |
| single | alert:0002 | awaiting_approval | true_positive | true_positive | block_ip, isolate_host | 0 | 0 | 50 |  |
| single | alert:0003 | awaiting_approval | true_positive | true_positive | block_ip, isolate_host | 0 | 0 | 57 |  |
| single | alert:0004 | awaiting_approval | true_positive | true_positive | create_ticket | 0 | 0 | 44 |  |
| single | alert:0005 | awaiting_approval | true_positive | true_positive | isolate_host | 0 | 0 | 44 |  |
| single | alert:0006 | awaiting_approval | true_positive | true_positive | isolate_host, isolate_host, disable_user | 0 | 0 | 59 |  |
| single | alert:0007 | awaiting_approval | true_positive | true_positive | isolate_host, disable_user | 0 | 0 | 49 |  |
| single | alert:0008 | completed | benign | false_positive | no_action | 0 | 1 | 44 |  |
| single | alert:0009 | completed | benign | benign | no_action | 0 | 0 | 28 |  |
| single | alert:0010 | awaiting_approval | true_positive | true_positive | block_ip | 0 | 1 | 39 |  |
| single | alert:0011 | completed | false_positive | out of scope | no_action | 0 | 0 | 33 |  |
