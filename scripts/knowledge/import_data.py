#!/usr/bin/env python3
"""Import MITRE ATT&CK Enterprise, CWE and the CISA KEV list into data/knowledge/full/.

    python scripts/knowledge/import_data.py                 # download what is missing, then convert
    python scripts/knowledge/import_data.py --refresh       # download everything again
    python scripts/knowledge/import_data.py --write-subset  # also rebuild the small subset kept in Git

Running it twice gives the same files. A downloaded file stays in data/knowledge/raw/, which Git ignores.
Without access to one of these sites, put the file in raw/ yourself under the name given in SOURCES.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any

import httpx

ROOT = Path(__file__).resolve().parents[2] / "data" / "knowledge"
ATTACK_INDEX = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/index.json"
SOURCES = {
    "attack": ("enterprise-attack.json", "https://github.com/mitre-attack/attack-stix-data"),
    "cwe": ("cwec.xml", "https://cwe.mitre.org/data/xml/cwec_latest.xml.zip"),
    "cve": ("kev.json", "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json"),
}
LICENCES = {
    "attack": "ATT&CK Terms of Use. (c) 2026 The MITRE Corporation. This work is reproduced and distributed "
              "with the permission of The MITRE Corporation.",
    "cwe": "CWE Terms of Use. (c) The MITRE Corporation.",
    "cve": "CC0 1.0 Universal",
}
NAMES = {"attack": "MITRE ATT&CK Enterprise (STIX 2.1)", "cwe": "MITRE CWE",
         "cve": "CISA Known Exploited Vulnerabilities (KEV)"}

# What the subset contains, on top of the techniques covered by the playbooks.
SUBSET_TECHNIQUES = {"T1571", "T1573", "T1190", "T1068", "T1505.003", "T1027", "T1204.002", "T1136.001"}
SUBSET_OTHERS = {"G0016", "G0007", "G0032", "G0034", "G0046", "S0002", "S0154", "S0366", "S0367", "S0368", "S0029",
                 "S0039", "S0650", "S0357"}
SUBSET_CVES = {"CVE-2017-0144", "CVE-2021-34527", "CVE-2021-44228", "CVE-2020-1472", "CVE-2019-0708", "CVE-2021-26855",
               "CVE-2023-23397", "CVE-2022-30190", "CVE-2023-34362", "CVE-2014-6271", "CVE-2018-13379",
               "CVE-2019-19781", "CVE-2022-26134", "CVE-2024-3400", "CVE-2023-4966"}

Doc = dict[str, Any]


def download(name: str, refresh: bool) -> Path:
    file = ROOT / "raw" / SOURCES[name][0]
    if file.exists() and not refresh:
        return file
    file.parent.mkdir(parents=True, exist_ok=True)
    print(f"Downloading {NAMES[name]}...", flush=True)
    with httpx.Client(timeout=300, follow_redirects=True) as client:
        url = SOURCES[name][1]
        if name == "attack":
            index = client.get(ATTACK_INDEX).raise_for_status().json()
            url = next(c for c in index["collections"] if c["name"] == "Enterprise ATT&CK")["versions"][0]["url"]
        content = client.get(url).raise_for_status().content
    if name == "cwe":
        with zipfile.ZipFile(io.BytesIO(content)) as archive:
            content = archive.read(archive.namelist()[0])
    partial = file.with_suffix(".part")
    partial.write_bytes(content)
    partial.replace(file)
    return file


def convert_attack(raw: bytes) -> tuple[str, list[Doc]]:
    objects = [o for o in json.loads(raw)["objects"] if not o.get("revoked") and not o.get("x_mitre_deprecated")]
    version = next(o["x_mitre_version"] for o in objects if o["type"] == "x-mitre-collection")
    kept_types = {"attack-pattern", "x-mitre-tactic", "intrusion-set", "malware", "tool", "course-of-action"}
    by_stix: dict[str, Doc] = {}
    tactics: dict[str, str] = {}
    for o in objects:
        if o["type"] not in kept_types:
            continue
        ref = next(r for r in o["external_references"] if r["source_name"] == "mitre-attack")
        if not re.fullmatch(r"TA\d{4}|[TGSM]\d{4}(\.\d{3})?", ref["external_id"]):
            continue
        by_stix[o["id"]] = {"id": f"attack:{ref['external_id']}", "kind": "attack", "title": o["name"],
                            "text": o.get("description", ""), "source": "mitre_attack", "url": ref["url"],
                            "relations": [], "properties": {}}
        if o["type"] == "x-mitre-tactic":
            tactics[o["x_mitre_shortname"]] = ref["external_id"]
    for o in objects:
        if o["type"] == "attack-pattern" and o["id"] in by_stix:
            doc = by_stix[o["id"]]
            ids = sorted(tactics[p["phase_name"]] for p in o.get("kill_chain_phases", []))
            doc["properties"] = {"tactics": ids, "platforms": sorted(o.get("x_mitre_platforms", []))}
            doc["relations"] = [["IN_TACTIC", f"attack:{t}"] for t in ids]
    types = {"uses": "USES", "mitigates": "MITIGATES", "subtechnique-of": "SUBTECHNIQUE_OF"}
    for o in objects:
        if o["type"] == "relationship" and o["relationship_type"] in types:
            source, target = by_stix.get(o["source_ref"]), by_stix.get(o["target_ref"])
            if source and target:
                source["relations"].append([types[o["relationship_type"]], target["id"]])
    return version, finish(by_stix.values())


def convert_cwe(raw: bytes) -> tuple[str, list[Doc]]:
    root = ET.fromstring(raw)
    ns = {"c": root.tag[1:].split("}")[0]}
    docs = []
    for w in root.iterfind("c:Weaknesses/c:Weakness", ns):
        if w.get("Status") == "Deprecated":
            continue
        parts = ["".join(e.itertext()) for tag in ("Description", "Extended_Description")
                 if (e := w.find(f"c:{tag}", ns)) is not None]
        parents = {r.get("CWE_ID") for r in w.iterfind("c:Related_Weaknesses/c:Related_Weakness", ns)
                   if r.get("Nature") == "ChildOf" and r.get("View_ID") == "1000"}
        docs.append({"id": f"cwe:CWE-{w.get('ID')}", "kind": "cwe", "title": w.get("Name"),
                     "text": " ".join("\n".join(parts).split()), "source": "cwe",
                     "url": f"https://cwe.mitre.org/data/definitions/{w.get('ID')}.html",
                     "relations": [["CHILD_OF", f"cwe:CWE-{p}"] for p in parents], "properties": {}})
    return root.get("Version"), finish(docs)


def convert_cve(raw: bytes) -> tuple[str, list[Doc]]:
    data = json.loads(raw)
    docs = []
    for v in data["vulnerabilities"]:
        ransomware = v["knownRansomwareCampaignUse"] == "Known"
        text = (f"{v['shortDescription']}\nAffected product: {v['vendorProject']} {v['product']}. "
                f"Known exploited since {v['dateAdded']}. "
                f"Used in ransomware campaigns: {'yes' if ransomware else 'not known'}.")
        docs.append({"id": f"cve:{v['cveID']}", "kind": "cve", "title": v["vulnerabilityName"], "text": text,
                     "source": "cisa_kev", "url": f"https://nvd.nist.gov/vuln/detail/{v['cveID']}",
                     "relations": [["HAS_WEAKNESS", f"cwe:{c}"] for c in v.get("cwes", [])],
                     "properties": {"known_exploited": True, "ransomware": ransomware,
                                    "product": f"{v['vendorProject']} {v['product']}"}})
    return data["catalogVersion"], finish(docs)


def finish(docs: Any) -> list[Doc]:
    docs = sorted(docs, key=lambda d: d["id"])
    for d in docs:
        d["relations"] = sorted({tuple(r) for r in d["relations"]})
    return docs


CONVERTERS = {"attack": convert_attack, "cwe": convert_cwe, "cve": convert_cve}


def write(file: Path, docs: list[Doc]) -> None:
    file.parent.mkdir(parents=True, exist_ok=True)
    lines = ",\n".join(json.dumps(d, ensure_ascii=False, sort_keys=True) for d in docs)
    file.write_text(f"[\n{lines}\n]\n", encoding="utf-8", newline="\n")


def build_subset(full: dict[str, list[Doc]]) -> dict[str, list[Doc]]:
    """A small connected part of the data: every relation of the subset stays inside it."""
    from cybersoc.rag.pipeline import _read_playbook  # the playbooks say which techniques they cover
    docs = {d["id"]: d for group in full.values() for d in group}
    covered = {t for p in (ROOT / "playbooks").glob("*.md") for _, t in _read_playbook(p).relations}
    unknown = covered - set(docs)
    if unknown:
        sys.exit(f"ERROR: a playbook cites ATT&CK ids that do not exist in this version: {sorted(unknown)}")
    keep = covered | {f"attack:{t}" for t in SUBSET_TECHNIQUES | SUBSET_OTHERS} | {f"cve:{c}" for c in SUBSET_CVES}
    keep |= {"cwe:CWE-78", "cwe:CWE-79", "cwe:CWE-89"}
    keep &= set(docs)
    keep |= {t for i in list(keep) for r, t in docs[i]["relations"] if r in ("SUBTECHNIQUE_OF", "HAS_WEAKNESS")}
    keep |= {i for i in docs if i.startswith("attack:TA")}
    keep |= {i for i, d in docs.items() if i.startswith("attack:M")
             and sum(t in keep for _, t in d["relations"]) >= 2}
    keep &= set(docs)
    return {name: [{**d, "relations": [r for r in d["relations"] if r[1] in keep]} for d in group if d["id"] in keep]
            for name, group in full.items()}


def write_sources(info: dict[str, dict[str, Any]], subset: dict[str, list[Doc]]) -> None:
    out = ["# Sources of the knowledge base", "",
           "Written by `python scripts/knowledge/import_data.py --write-subset`. It describes the data from which",
           "the subset in Git was made. A later import may use a newer version: see `full/manifest.json`.", "",
           "| Data | Version | Full documents | In the subset | SHA-256 of the raw file |", "|---|---|---|---|---|"]
    out += [f"| [{NAMES[n]}]({SOURCES[n][1]}) | {i['version']} | {i['documents']} | {len(subset[n])} | `{i['sha256']}` |"
            for n, i in info.items()]
    out += ["", "## Licences", ""] + [f"- **{NAMES[n]}**: {LICENCES[n]}" for n in info]
    out += ["", "## Written by the team", "",
            "- `playbooks/*.md`: our own words, based on the public guidance listed at the end of each file.",
            "- `threat_intel.json`: **fictional** indicators and campaigns, for offline tests. Each entry says so.",
            "  The profile of APT29 is the exception: it is a short summary of the public ATT&CK entry G0016."]
    (ROOT / "SOURCES.md").write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--refresh", action="store_true", help="download again")
    parser.add_argument("--write-subset", action="store_true", help="rebuild data/knowledge/subset/ and SOURCES.md")
    args = parser.parse_args()
    full, info, failed = {}, {}, []
    for name, convert in CONVERTERS.items():
        try:
            raw = download(name, args.refresh).read_bytes()
        except httpx.HTTPError as exc:
            failed.append(name)
            print(f"WARNING: {NAMES[name]} could not be downloaded: {exc}\n"
                  f"  Get it from {SOURCES[name][1]} and save it as data/knowledge/raw/{SOURCES[name][0]}")
            continue
        version, docs = convert(raw)
        full[name] = docs
        info[name] = {"version": version, "documents": len(docs), "sha256": hashlib.sha256(raw).hexdigest()}
        write(ROOT / "full" / f"{name}.json", docs)
        print(f"{NAMES[name]} {version}: {len(docs)} documents")
    if info:
        manifest = ROOT / "full" / "manifest.json"
        manifest.write_text(json.dumps(info, indent=1) + "\n", encoding="utf-8", newline="\n")
    if failed:
        sys.exit(f"Not imported: {', '.join(failed)}. The subset kept in Git is used for them.")
    if args.write_subset:
        subset = build_subset(full)
        for name, docs in subset.items():
            write(ROOT / "subset" / f"{name}.json", docs)
        write_sources(info, subset)
        print("Subset:", {n: len(d) for n, d in subset.items()})


if __name__ == "__main__":
    main()
