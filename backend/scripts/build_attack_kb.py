"""Extract ATT&CK technique descriptions for the knowledge base.

Usage (from backend/):
    python -m scripts.build_attack_kb enterprise-attack.json \
        app/knowledge/bundled/attack-techniques.json

Only the techniques SentinelAI's rules map to, plus a few the runbooks refer to, are kept,
so the bundled knowledge base stays small enough to embed on the free AI tier.
"""

import json
import re
import sys

from scripts.trim_attack import LICENSE, SOURCE

EXTRA = ["T1566", "T1566.001", "T1048", "T1048.003", "T1068", "T1027", "T1547.001", "T1078.003"]


def rule_techniques() -> set[str]:
    from app.detection.host_rules import _LOLBIN_PATTERNS
    from app.detection.rules import RULES

    ids = {t for r in RULES for t in r.techniques}
    ids |= {entry[3] for entry in _LOLBIN_PATTERNS}
    ids |= {"T1071.001"}
    return ids


def _clean(text: str) -> str:
    text = re.sub(r"\(Citation:[^)]*\)", "", text)
    text = re.sub(r"\[([^\]]+)\]\(https?://[^)]+\)", r"\1", text)  # keep link text only
    text = re.sub(r"<code>(.*?)</code>", r"`\1`", text)
    return re.sub(r"[ \t]+", " ", text).strip()


def build(bundle: dict, wanted: set[str]) -> dict:
    tactics = {
        o["x_mitre_shortname"]: o["name"]
        for o in bundle["objects"]
        if o.get("type") == "x-mitre-tactic"
    }
    out = []
    for o in bundle["objects"]:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ref = next(r for r in o["external_references"] if r.get("source_name") == "mitre-attack")
        if ref["external_id"] not in wanted:
            continue
        out.append(
            {
                "id": ref["external_id"],
                "name": o["name"],
                "url": ref["url"],
                "tactics": [tactics[p["phase_name"]] for p in o.get("kill_chain_phases", [])],
                "description": _clean(o.get("description", "")),
            }
        )
    out.sort(key=lambda t: t["id"])
    version = next(o for o in bundle["objects"] if o.get("type") == "x-mitre-collection")
    return {
        "source": SOURCE,
        "license": LICENSE,
        "version": version.get("x_mitre_version"),
        "techniques": out,
    }


if __name__ == "__main__":
    data = build(json.load(open(sys.argv[1])), rule_techniques() | set(EXTRA))
    with open(sys.argv[2], "w") as f:
        json.dump(data, f, indent=1, ensure_ascii=False)
        f.write("\n")
    print(f"{len(data['techniques'])} techniques written")
