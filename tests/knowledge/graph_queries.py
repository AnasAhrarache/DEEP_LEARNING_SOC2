"""The same queries for both engines: (start node, depth, limit)."""
QUERIES = [
    ("attack:T1110", 1, 50), ("attack:T1110", 2, 30), ("attack:TA0008", 1, 200), ("playbook:phishing", 2, 100),
    ("cve:CVE-2017-0144", 1, 10), ("cwe:CWE-78", 3, 40), ("attack:G0016", 1, 5), ("attack:M1032", 1, 50),
    ("threat_intel:fict-beacon-cdn", 2, 60), ("alert:0001", 2, 100), ("alert:0002", 3, 200), ("host:WS-014", 1, 50),
    ("evt:0006-3", 1, 50), ("user:a.reeves", 2, 25), ("attack:T1021.001", 99, 99999), ("unknown:node", 1, 50),
]
