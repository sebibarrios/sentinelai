"""MITRE ATT&CK Enterprise techniques, bundled from MITRE's official STIX data.

`enterprise-techniques.json` is generated (by scripts/trim_attack.py:
techniques and tactics only, revoked and deprecated entries removed) and pinned to the
version recorded in the file. Mappings anywhere in the app must use IDs that exist
here; tests enforce it, so a technique ID can never be made up.
"""

import json
from dataclasses import dataclass
from functools import cache
from pathlib import Path

_DATA = Path(__file__).with_name("enterprise-techniques.json")


@dataclass(frozen=True)
class Technique:
    id: str
    name: str  # full name; sub-techniques include their parent ("Brute Force: Password Guessing")
    tactics: tuple[str, ...]
    url: str


# Enterprise ATT&CK tactics in kill-chain order (v20 split Defense Evasion into Stealth and
# Defense Impairment).
TACTIC_ORDER = (
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Stealth",
    "Defense Impairment",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
)


@cache
def _load() -> dict:
    return json.loads(_DATA.read_text(encoding="utf-8"))


def dataset_version() -> str:
    return str(_load()["version"])


@cache
def technique(technique_id: str) -> Technique:
    """Look up a technique; raises KeyError for an ID that isn't in ATT&CK."""
    entry = _load()["techniques"][technique_id]
    name = entry["name"]
    if "." in technique_id:
        parent = _load()["techniques"][technique_id.split(".")[0]]["name"]
        name = f"{parent}: {name}"
    return Technique(technique_id, name, tuple(entry["tactics"]), entry["url"])


def exists(technique_id: str) -> bool:
    return technique_id in _load()["techniques"]
