"""Canonical security event schema. Every upload format is normalized to this shape."""

import ipaddress
import re
from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Category = Literal["auth", "network", "process", "service", "dns"]
Outcome = Literal["success", "failure", "allowed", "denied"]

# Windows Security / System event IDs this schema understands, and what they mean.
# 4624/4625 are sign-ins, so they're normalized to category "auth" and every
# sign-in rule applies to them as it does to any other sign-in source.
WINDOWS_EVENTS: dict[int, tuple[str, str | None]] = {
    4624: ("auth", "success"),  # An account was successfully logged on
    4625: ("auth", "failure"),  # An account failed to log on
    4688: ("process", "success"),  # A new process has been created
    7045: ("service", "success"),  # A service was installed in the system
}
_DNS_NAME = re.compile(
    r"^(?=.{1,253}$)([A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.)*"
    r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?\.?$"
)

# Common alternative column names seen in real log exports -> canonical names.
FIELD_ALIASES: dict[str, str] = {
    "@timestamp": "timestamp",
    "time": "timestamp",
    "event_time": "timestamp",
    "ts": "timestamp",
    "user": "username",
    "user_name": "username",
    "account": "username",
    "source_ip": "src_ip",
    "src": "src_ip",
    "client_ip": "src_ip",
    "ipaddress": "src_ip",  # Windows logon events (4624/4625)
    "ip": "src_ip",
    "destination_ip": "dst_ip",
    "dst": "dst_ip",
    "destination_port": "dst_port",
    "port": "dst_port",
    "result": "outcome",
    "status": "outcome",
    "event_type": "category",
    "type": "category",
    "proto": "protocol",
    "ua": "user_agent",
    "geo": "country",
    # Windows event exports (Security/System logs, Sysmon-style field names)
    "eventid": "event_code",
    "event_id": "event_code",
    "computer": "host",
    "hostname": "host",
    "computername": "host",
    "image": "process_name",
    "newprocessname": "process_name",
    "process": "process_name",
    "imagepath": "process_name",  # 7045: the installed service's binary
    "service_file_name": "process_name",
    "parentimage": "parent_process",
    "parentprocessname": "parent_process",
    "commandline": "command_line",
    "servicename": "service_name",
    "targetusername": "username",
    # DNS logs
    "query": "query_name",
    "qname": "query_name",
    "domain": "query_name",
    "queryname": "query_name",
    "qtype": "query_type",
    "querytype": "query_type",
    "rcode": "response_code",
    "responsecode": "response_code",
}

CANONICAL_FIELDS = {
    "timestamp",
    "category",
    "action",
    "outcome",
    "username",
    "src_ip",
    "dst_ip",
    "dst_port",
    "protocol",
    "user_agent",
    "country",
    "event_code",
    "host",
    "process_name",
    "parent_process",
    "command_line",
    "service_name",
    "query_name",
    "query_type",
    "response_code",
}


def _blank_to_none(v: object) -> object:
    if isinstance(v, str):
        v = v.strip()
        return v or None
    return v


class EventIn(BaseModel):
    """One validated row. Raises ValidationError with a readable reason on bad input."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="ignore")

    timestamp: datetime
    category: Category | None = None  # inferred from a known Windows event_code if blank
    action: str | None = Field(None, min_length=1, max_length=50)
    outcome: Outcome | None = None  # inferred where the event type implies it
    src_ip: str | None = None
    username: str | None = Field(None, max_length=128)
    dst_ip: str | None = None
    dst_port: int | None = Field(None, ge=0, le=65535)
    protocol: str | None = Field(None, max_length=16)
    user_agent: str | None = Field(None, max_length=500)
    country: str | None = Field(None, pattern=r"^[A-Za-z]{2}$")
    event_code: int | None = Field(None, ge=1, le=65535)
    host: str | None = Field(None, max_length=255)
    process_name: str | None = Field(None, max_length=520)
    parent_process: str | None = Field(None, max_length=520)
    command_line: str | None = Field(None, max_length=8000)
    service_name: str | None = Field(None, max_length=256)
    query_name: str | None = Field(None, max_length=253)
    query_type: str | None = Field(None, max_length=10)
    response_code: str | None = Field(None, max_length=16)

    @field_validator(
        "category",
        "action",
        "outcome",
        "src_ip",
        "username",
        "dst_ip",
        "dst_port",
        "protocol",
        "user_agent",
        "country",
        "event_code",
        "host",
        "process_name",
        "parent_process",
        "command_line",
        "service_name",
        "query_name",
        "query_type",
        "response_code",
        mode="before",
    )
    @classmethod
    def blanks(cls, v: object) -> object:
        return _blank_to_none(v)

    @field_validator("category", "outcome", "action", "protocol", mode="before")
    @classmethod
    def lower(cls, v: object) -> object:
        return v.strip().lower() if isinstance(v, str) else v

    @field_validator("query_type", "response_code", mode="before")
    @classmethod
    def upper(cls, v: object) -> object:
        return v.strip().upper() if isinstance(v, str) else v

    @field_validator("query_name")
    @classmethod
    def valid_dns_name(cls, v: str | None) -> str | None:
        if v is None:
            return v
        if not _DNS_NAME.match(v):
            raise ValueError(f"'{v[:80]}' is not a valid DNS name")
        return v.rstrip(".").lower()

    @field_validator("country")
    @classmethod
    def upper_country(cls, v: str | None) -> str | None:
        return v.upper() if v else v

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def valid_ip(cls, v: str | None) -> str | None:
        if v is None:
            return v
        try:
            return str(ipaddress.ip_address(v))
        except ValueError as exc:
            raise ValueError(f"'{v}' is not a valid IP address") from exc

    @field_validator("timestamp")
    @classmethod
    def assume_utc(cls, v: datetime) -> datetime:
        # Naive timestamps are treated as UTC; aware ones are converted to UTC.
        return v.replace(tzinfo=UTC) if v.tzinfo is None else v.astimezone(UTC)

    @model_validator(mode="after")
    def category_rules(self) -> "EventIn":
        # Fill in what a known Windows event ID implies, and refuse contradictions.
        if self.event_code in WINDOWS_EVENTS:
            implied_category, implied_outcome = WINDOWS_EVENTS[self.event_code]
            if self.category is None:
                self.category = implied_category  # type: ignore[assignment]
            elif self.category != implied_category:
                raise ValueError(
                    f"event {self.event_code} is a {implied_category} event, not {self.category}"
                )
            if implied_outcome and self.outcome is None:
                self.outcome = implied_outcome  # type: ignore[assignment]
            elif implied_outcome and self.category == "auth" and self.outcome != implied_outcome:
                raise ValueError(f"event {self.event_code} always has outcome {implied_outcome}")
        if self.category is None:
            raise ValueError("category is required (auth, network, process, service or dns)")

        match self.category:
            case "auth":
                if not self.username:
                    raise ValueError("auth events require a username")
                if self.outcome not in ("success", "failure"):
                    raise ValueError("auth events must have outcome success or failure")
                if not self.src_ip:
                    raise ValueError("auth events require src_ip")
                self.action = self.action or "login"
            case "network":
                if self.outcome not in ("allowed", "denied"):
                    raise ValueError("network events must have outcome allowed or denied")
                if not self.src_ip:
                    raise ValueError("network events require src_ip")
                self.action = self.action or "connection"
            case "process":
                if not (self.process_name and self.host):
                    raise ValueError("process events require process_name and host")
                self.outcome = self.outcome or "success"
                self.action = self.action or "process_created"
            case "service":
                if not (self.service_name and self.process_name and self.host):
                    raise ValueError(
                        "service events require service_name, process_name (the service "
                        "binary) and host"
                    )
                self.outcome = self.outcome or "success"
                self.action = self.action or "service_installed"
            case "dns":
                if not (self.query_name and self.src_ip):
                    raise ValueError("dns events require query_name and src_ip")
                if self.outcome is None:
                    # A response code says whether the name resolved.
                    rcode = self.response_code or "NOERROR"
                    self.outcome = "success" if rcode == "NOERROR" else "failure"  # type: ignore[assignment]
                if self.outcome not in ("success", "failure"):
                    raise ValueError("dns events must have outcome success or failure")
                self.action = self.action or "query"
        if self.outcome is None:
            raise ValueError("outcome is required")
        return self
