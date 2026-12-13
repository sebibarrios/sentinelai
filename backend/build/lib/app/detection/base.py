from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

from app.models.enums import Severity


@dataclass(frozen=True)
class Event:
    """Minimal view of a normalized event that rules operate on.

    `ref` identifies the event in the caller's world (e.g. its index in the upload),
    so alerts can link back to the exact rows that triggered them.
    """

    ref: int
    occurred_at: datetime
    category: str
    outcome: str
    src_ip: str | None = None
    username: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    country: str | None = None
    event_code: int | None = None
    host: str | None = None
    process_name: str | None = None
    parent_process: str | None = None
    command_line: str | None = None
    service_name: str | None = None
    query_name: str | None = None
    query_type: str | None = None
    response_code: str | None = None


@dataclass
class AlertCandidate:
    rule_id: str
    title: str
    severity: Severity
    events: list[Event]
    details: dict[str, Any] = field(default_factory=dict)
    src_ip: str | None = None
    username: str | None = None
    dedupe_key: str = ""
    # Overrides the rule's techniques when one alert is more specific (e.g. which
    # system binary was abused). Must also be IDs from the bundled ATT&CK data.
    techniques: tuple[str, ...] = ()

    @property
    def first_seen(self) -> datetime:
        return min(e.occurred_at for e in self.events)

    @property
    def last_seen(self) -> datetime:
        return max(e.occurred_at for e in self.events)


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    description: str
    severity: Severity
    detect: Callable[[Sequence[Event]], list[AlertCandidate]]
    # MITRE ATT&CK techniques this behavior corresponds to. Fixed per rule and checked
    # against the bundled ATT&CK data in tests, so these are verified, not AI-suggested.
    techniques: tuple[str, ...] = ()


def group_by(events: Iterable[Event], key: Callable[[Event], Any]) -> dict[Any, list[Event]]:
    groups: dict[Any, list[Event]] = {}
    for e in events:
        k = key(e)
        if k is not None:
            groups.setdefault(k, []).append(e)
    return groups


def bursts(
    events: Sequence[Event],
    window: timedelta,
    threshold: int,
    distinct: Callable[[Event], Any] | None = None,
) -> list[list[Event]]:
    """Find maximal bursts in time-sorted events.

    A sliding window [left, right] moves across the events. The window is "dense" when
    it holds at least `threshold` events, or, with `distinct`, at least `threshold`
    different values of distinct(event) (e.g. different usernames or ports). Every
    event of a dense window joins the current burst; overlapping dense windows merge,
    so one sustained attack produces one alert, not dozens.

    Runs in O(n): counts are updated as events enter and leave the window, rather than
    recomputed per step. (Recomputing made a hostile upload that packs tens of
    thousands of events into one window take minutes; see test_detection_is_linear.)
    """
    result: list[list[Event]] = []
    counts: dict[Any, int] = {}
    left = 0
    burst_start = burst_end = -1  # current burst = events[burst_start : burst_end + 1]

    def add(e: Event) -> None:
        if distinct is not None:
            k = distinct(e)
            counts[k] = counts.get(k, 0) + 1

    def remove(e: Event) -> None:
        if distinct is not None:
            k = distinct(e)
            counts[k] -= 1
            if counts[k] == 0:
                del counts[k]

    for right in range(len(events)):
        add(events[right])
        while events[right].occurred_at - events[left].occurred_at > window:
            remove(events[left])
            left += 1
        size = len(counts) if distinct is not None else right - left + 1
        if size < threshold:
            continue
        # A dense window that starts after the current burst ends (and strictly later in
        # time) begins a new burst; otherwise it extends the current one.
        if (
            burst_end >= 0
            and left > burst_end
            and events[left].occurred_at > events[burst_end].occurred_at
        ):
            result.append(list(events[burst_start : burst_end + 1]))
            burst_start = left
        elif burst_end < 0:
            burst_start = left
        burst_end = right
    if burst_end >= 0:
        result.append(list(events[burst_start : burst_end + 1]))
    return result
