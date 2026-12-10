"""Detection rules for Windows process, service, DNS and beaconing telemetry.

Same contract as rules.py: pure functions from time-sorted events to alert candidates.
Each rule looks for one well-documented attacker behavior and says why it fired in
`details`, so an analyst can check the reasoning against the evidence.
"""

import base64
import binascii
import hashlib
import math
import re
from collections import Counter
from collections.abc import Sequence
from datetime import timedelta
from statistics import median

from app.detection.base import AlertCandidate, Event, bursts, group_by
from app.models.enums import Severity

# --- helpers ------------------------------------------------------------------------


def basename(path: str | None) -> str:
    """'C:\\Windows\\System32\\cmd.exe' -> 'cmd.exe' (lowercase)."""
    return re.split(r"[\\/]", path or "")[-1].lower()


def _digest(text: str) -> str:
    """Stable short fingerprint (Python's hash() changes between processes)."""
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def shannon_entropy(text: str) -> float:
    """Bits per character; random-looking strings score higher than words."""
    if not text:
        return 0.0
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def _process_events(events: Sequence[Event]) -> list[Event]:
    return [e for e in events if e.category == "process" and e.process_name]


# --- WIN-001 suspicious PowerShell --------------------------------------------------

POWERSHELL = {"powershell.exe", "pwsh.exe", "powershell_ise.exe"}
_ENCODED = re.compile(r"(?:^|\s)-e(?:nc(?:odedcommand)?|c)?\s+([A-Za-z0-9+/=]{16,})", re.I)
_PS_INDICATORS: dict[str, re.Pattern[str]] = {
    "download cradle": re.compile(
        r"downloadstring|downloadfile|net\.webclient|invoke-webrequest|\biwr\b|start-bitstransfer",
        re.I,
    ),
    "runs downloaded code": re.compile(r"\biex\b|invoke-expression", re.I),
    "hidden window": re.compile(r"-w(?:indowstyle)?\s+hid(?:den)?\b", re.I),
    "execution policy bypass": re.compile(r"-ex(?:ec(?:utionpolicy)?)?\s+bypass", re.I),
    "no profile": re.compile(r"(?:^|\s)-nop(?:rofile)?\b", re.I),
}


def _decode_powershell(b64: str) -> str | None:
    """PowerShell -EncodedCommand is base64 of UTF-16LE text."""
    try:
        return base64.b64decode(b64, validate=True).decode("utf-16-le")[:500]
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None


def suspicious_powershell(events: Sequence[Event]) -> list[AlertCandidate]:
    alerts = []
    for e in _process_events(events):
        if basename(e.process_name) not in POWERSHELL or not e.command_line:
            continue
        cmd = e.command_line
        found = [name for name, pattern in _PS_INDICATORS.items() if pattern.search(cmd)]
        decoded = None
        if m := _ENCODED.search(cmd):
            found.insert(0, "encoded command")
            decoded = _decode_powershell(m.group(1))
            if decoded:  # look inside the hidden command too
                found += [
                    f"{n} (in decoded command)"
                    for n, p in _PS_INDICATORS.items()
                    if p.search(decoded) and n not in found
                ]
        # Flags like -NoProfile alone are common in admin scripts; alert on what's
        # actually suspicious: hidden code, downloading code, or hiding + bypassing.
        strong = {"encoded command", "download cradle", "runs downloaded code"}
        if not (strong & set(found) or {"hidden window", "execution policy bypass"} <= set(found)):
            continue
        details: dict = {"indicators": found, "command_line": cmd[:1000], "host": e.host}
        if decoded:
            details["decoded_command"] = decoded
        if e.parent_process:
            details["parent_process"] = e.parent_process
        alerts.append(
            AlertCandidate(
                rule_id="WIN-001",
                title=f"Suspicious PowerShell on {e.host}: {found[0]}",
                severity=Severity.high,
                events=[e],
                details=details,
                username=e.username,
                dedupe_key=f"{e.host}|{e.occurred_at.isoformat()}|{_digest(cmd)}",
            )
        )
    return alerts


# --- WIN-002 Office application spawning a shell ------------------------------------

OFFICE_APPS = {
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "msaccess.exe",
    "onenote.exe",
    "mspub.exe",
}
SHELLS = {
    "cmd.exe",
    "powershell.exe",
    "pwsh.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
}


def office_spawns_shell(events: Sequence[Event]) -> list[AlertCandidate]:
    alerts = []
    for e in _process_events(events):
        parent, child = basename(e.parent_process), basename(e.process_name)
        if parent in OFFICE_APPS and child in SHELLS:
            alerts.append(
                AlertCandidate(
                    rule_id="WIN-002",
                    title=f"{parent} started {child} on {e.host}",
                    severity=Severity.high,
                    events=[e],
                    details={
                        "parent_process": e.parent_process,
                        "process": e.process_name,
                        "command_line": (e.command_line or "")[:1000],
                        "host": e.host,
                        "why": "Office documents rarely start shells; macros in phishing "
                        "attachments do.",
                    },
                    username=e.username,
                    dedupe_key=f"{e.host}|{e.occurred_at.isoformat()}|{child}",
                )
            )
    return alerts


# --- WIN-003 system binaries used to run or fetch code ------------------------------

# (binary, pattern in its command line, what it means, ATT&CK technique)
_LOLBIN_PATTERNS: list[tuple[str, re.Pattern[str], str, str]] = [
    (
        "certutil.exe",
        re.compile(r"-urlcache|-split\s+-f|https?://", re.I),
        "downloads a file",
        "T1105",
    ),
    ("certutil.exe", re.compile(r"-decode\b", re.I), "decodes a hidden payload", "T1105"),
    ("bitsadmin.exe", re.compile(r"/transfer|/addfile", re.I), "downloads a file", "T1197"),
    (
        "mshta.exe",
        re.compile(r"https?://|javascript:|vbscript:", re.I),
        "runs a remote or inline script",
        "T1218.005",
    ),
    (
        "regsvr32.exe",
        re.compile(r"/i:\s*https?://|scrobj\.dll", re.I),
        "loads a remote scriptlet",
        "T1218.010",
    ),
    (
        "rundll32.exe",
        re.compile(r"javascript:|https?://|url\.dll", re.I),
        "runs script or remote content",
        "T1218.011",
    ),
]


def system_binary_abuse(events: Sequence[Event]) -> list[AlertCandidate]:
    alerts = []
    for e in _process_events(events):
        name, cmd = basename(e.process_name), e.command_line or ""
        for binary, pattern, meaning, technique_id in _LOLBIN_PATTERNS:
            if name == binary and pattern.search(cmd):
                alerts.append(
                    AlertCandidate(
                        rule_id="WIN-003",
                        title=f"{binary} {meaning} on {e.host}",
                        severity=Severity.high,
                        events=[e],
                        details={
                            "process": e.process_name,
                            "command_line": cmd[:1000],
                            "host": e.host,
                            "behavior": meaning,
                        },
                        username=e.username,
                        dedupe_key=f"{e.host}|{e.occurred_at.isoformat()}|{binary}",
                        techniques=(technique_id,),
                    )
                )
                break  # one alert per process start
    return alerts


# --- WIN-004 service installed from a user-writable location ------------------------

_USER_WRITABLE = re.compile(
    r"\\users\\|\\appdata\\|\\temp\\|\\tmp\\|\\programdata\\|\\public\\|\\downloads\\", re.I
)
_SCRIPT_SERVICE = re.compile(r"powershell|cmd(?:\.exe)?\s+/c|\.ps1\b|\.bat\b|\.vbs\b|\.js\b", re.I)


def suspicious_service_install(events: Sequence[Event]) -> list[AlertCandidate]:
    alerts = []
    for e in events:
        if e.category != "service" or not e.process_name:
            continue
        reasons = []
        if _USER_WRITABLE.search(e.process_name):
            reasons.append("binary in a user-writable folder")
        if _SCRIPT_SERVICE.search(e.process_name):
            reasons.append("service runs a script or shell")
        if not reasons:
            continue
        alerts.append(
            AlertCandidate(
                rule_id="WIN-004",
                title=f"Suspicious service '{e.service_name}' installed on {e.host}",
                severity=Severity.high,
                events=[e],
                details={
                    "service_name": e.service_name,
                    "service_binary": e.process_name,
                    "host": e.host,
                    "reasons": reasons,
                },
                username=e.username,
                dedupe_key=f"{e.host}|{e.service_name}|{e.occurred_at.isoformat()}",
            )
        )
    return alerts


# --- DNS-001 DNS tunneling -----------------------------------------------------------

TUNNEL_QUERIES = 20  # suspicious queries to one domain...
TUNNEL_WINDOW = timedelta(minutes=10)  # ...within this window
TUNNEL_LABEL_LENGTH = 25
TUNNEL_ENTROPY = 3.8


def registered_domain(name: str) -> str:
    """Last two labels ('a.b.example.com' -> 'example.com'). Doesn't know multi-part
    public suffixes like co.uk; good enough to group queries, documented as a limit."""
    labels = name.split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else name


def _subdomain(name: str) -> str:
    labels = name.split(".")
    return "".join(labels[:-2])


def _looks_encoded(sub: str) -> bool:
    return len(sub) >= TUNNEL_LABEL_LENGTH or (
        len(sub) >= 12 and shannon_entropy(sub) >= TUNNEL_ENTROPY
    )


def dns_tunneling(events: Sequence[Event]) -> list[AlertCandidate]:
    alerts = []
    suspicious = [
        e
        for e in events
        if e.category == "dns" and e.query_name and _looks_encoded(_subdomain(e.query_name))
    ]
    for (src, domain), group in group_by(
        suspicious, lambda e: (e.src_ip, registered_domain(e.query_name or ""))
    ).items():
        dense = lambda w: len({e.query_name for e in w}) >= TUNNEL_QUERIES  # noqa: E731
        for burst in bursts(group, TUNNEL_WINDOW, dense):
            subs = [_subdomain(e.query_name or "") for e in burst]
            alerts.append(
                AlertCandidate(
                    rule_id="DNS-001",
                    title=f"Possible DNS tunneling: {src} sent {len(burst)} encoded-looking "
                    f"queries to {domain}",
                    severity=Severity.medium,
                    events=burst,
                    details={
                        "domain": domain,
                        "queries": len(burst),
                        "distinct_subdomains": len(set(subs)),
                        "avg_subdomain_length": round(sum(map(len, subs)) / len(subs), 1),
                        "avg_entropy_bits": round(sum(map(shannon_entropy, subs)) / len(subs), 2),
                        "query_types": sorted({e.query_type for e in burst if e.query_type}),
                        "sample": [e.query_name for e in burst[:3]],
                    },
                    src_ip=src,
                    dedupe_key=f"{src}|{domain}|{burst[0].occurred_at.isoformat()}",
                )
            )
    return alerts


# --- DNS-002 algorithmically generated domains --------------------------------------

DGA_DOMAINS = 10
DGA_WINDOW = timedelta(minutes=10)
DGA_MIN_LENGTH = 10
DGA_ENTROPY = 3.3


def _dga_like(name: str) -> bool:
    label = name.split(".")[0]
    return len(label) >= DGA_MIN_LENGTH and shannon_entropy(label) >= DGA_ENTROPY


def dga_domains(events: Sequence[Event]) -> list[AlertCandidate]:
    alerts = []
    failed = [
        e
        for e in events
        if e.category == "dns"
        and e.outcome == "failure"
        and e.query_name
        and _dga_like(e.query_name)
    ]
    for src, group in group_by(failed, lambda e: e.src_ip).items():
        dense = lambda w: len({e.query_name for e in w}) >= DGA_DOMAINS  # noqa: E731
        for burst in bursts(group, DGA_WINDOW, dense):
            names = sorted({e.query_name for e in burst if e.query_name})
            alerts.append(
                AlertCandidate(
                    rule_id="DNS-002",
                    title=f"{src} looked up {len(names)} random-looking domains that don't exist",
                    severity=Severity.medium,
                    events=burst,
                    details={
                        "failed_lookups": len(burst),
                        "distinct_domains": len(names),
                        "sample": names[:5],
                        "why": "Malware that generates domain names tries many until one "
                        "resolves; most don't exist (NXDOMAIN).",
                    },
                    src_ip=src,
                    dedupe_key=f"{src}|{burst[0].occurred_at.isoformat()}",
                )
            )
    return alerts


# --- NET-003 beaconing ---------------------------------------------------------------

BEACON_MIN_CONNECTIONS = 10
BEACON_MIN_INTERVAL = timedelta(seconds=20)
BEACON_MIN_SPAN = timedelta(minutes=10)
BEACON_TOLERANCE = 0.10  # an interval within ±10% of the median counts as regular
BEACON_REGULAR_SHARE = 0.80  # ...and this share of intervals must be regular


def beaconing(events: Sequence[Event]) -> list[AlertCandidate]:
    """Connections to one destination at near-constant intervals, as malware does when
    it checks in with its command-and-control server. Humans and browsers don't keep a
    metronome; a share threshold (not all intervals) tolerates a missed check-in."""
    alerts = []
    allowed = [e for e in events if e.category == "network" and e.outcome == "allowed" and e.dst_ip]
    for (src, dst, port), group in group_by(
        allowed, lambda e: (e.src_ip, e.dst_ip, e.dst_port)
    ).items():
        if len(group) < BEACON_MIN_CONNECTIONS:
            continue
        span = group[-1].occurred_at - group[0].occurred_at
        pairs = zip(group, group[1:], strict=False)
        intervals = [(b.occurred_at - a.occurred_at).total_seconds() for a, b in pairs]
        typical = median(intervals)
        if span < BEACON_MIN_SPAN or typical < BEACON_MIN_INTERVAL.total_seconds():
            continue
        regular = sum(abs(i - typical) <= typical * BEACON_TOLERANCE for i in intervals)
        share = regular / len(intervals)
        if share < BEACON_REGULAR_SHARE:
            continue
        web = port in (80, 443, 8080, 8443)
        alerts.append(
            AlertCandidate(
                rule_id="NET-003",
                title=f"Beaconing: {src} contacted {dst}:{port} every ~{round(typical)}s",
                severity=Severity.high,
                events=group,
                details={
                    "connections": len(group),
                    "typical_interval_seconds": round(typical, 1),
                    "regular_share": round(share, 2),
                    "duration_minutes": round(span.total_seconds() / 60, 1),
                    "destination": f"{dst}:{port}",
                },
                src_ip=src,
                dedupe_key=f"{src}|{dst}|{port}|{group[0].occurred_at.date().isoformat()}",
                techniques=("T1071.001",) if web else ("T1071",),
            )
        )
    return alerts
