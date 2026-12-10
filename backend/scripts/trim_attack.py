"""Trim MITRE's Enterprise ATT&CK STIX bundle to what SentinelAI needs.

Usage: python scripts/trim_attack.py enterprise-attack.json app/attack/enterprise-techniques.json
(the bundle is enterprise-attack/enterprise-attack.json in
github.com/mitre-attack/attack-stix-data). Revoked and deprecated objects are dropped.
"""

import json
import sys

SOURCE = (
    "MITRE ATT&CK Enterprise (https://attack.mitre.org), "
    "STIX data from github.com/mitre-attack/attack-stix-data"
)
LICENSE = (
    "ATT&CK is a registered trademark of The MITRE Corporation; used under the ATT&CK "
    "Terms of Use (https://attack.mitre.org/resources/legal-and-branding/terms-of-use/)"
)


def _active(obj: dict) -> bool:
    return not obj.get("revoked") and not obj.get("x_mitre_deprecated")


def trim(bundle: dict) -> dict:
    objs = bundle["objects"]
    collection = next(o for o in objs if o.get("type") == "x-mitre-collection")
    tactic_names = {
        o["x_mitre_shortname"]: o["name"]
        for o in objs
        if o.get("type") == "x-mitre-tactic" and _active(o)
    }
    techniques = {}
    for o in objs:
        if o.get("type") != "attack-pattern" or not _active(o):
            continue
        refs = o.get("external_references", [])
        ref = next((r for r in refs if r.get("source_name") == "mitre-attack"), None)
        if not ref:
            continue
        tactics = [
            tactic_names.get(p["phase_name"], p["phase_name"])
            for p in o.get("kill_chain_phases", [])
            if p.get("kill_chain_name") == "mitre-attack"
        ]
        techniques[ref["external_id"]] = {"name": o["name"], "tactics": tactics, "url": ref["url"]}
    return {
        "source": SOURCE,
        "version": collection.get("x_mitre_version"),
        "modified": collection.get("modified"),
        "license": LICENSE,
        "techniques": dict(sorted(techniques.items())),
    }


if __name__ == "__main__":
    src, dst = sys.argv[1], sys.argv[2]
    with open(src, encoding="utf-8") as f:
        out = trim(json.load(f))
    with open(dst, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
    print(out["version"], out["modified"], len(out["techniques"]))
