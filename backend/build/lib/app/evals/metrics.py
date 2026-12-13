"""Pure metric functions, so each one is unit-tested on its own."""

import math
import re
from collections.abc import Sequence
from typing import Any

from app.evals.dataset import ExpectedSource, RequiredFact

_URL = re.compile(r"https?://\S+", re.I)


def matches(source: dict[str, Any], expected: ExpectedSource) -> bool:
    """A retrieved knowledge passage matches when its document is the expected one and its
    section heading contains the expected text (titles look like "Doc › Section")."""
    if source.get("kind") != "knowledge":
        return False
    title = source.get("title", "")
    document, _, heading = title.partition(" › ")
    return document.strip() == expected.document and expected.heading.lower() in heading.lower()


def recall_at_k(retrieved: Sequence[dict], expected: Sequence[ExpectedSource], k: int) -> float:
    if not expected:
        return 1.0
    top = list(retrieved)[:k]
    return sum(any(matches(s, e) for s in top) for e in expected) / len(expected)


def reciprocal_rank(retrieved: Sequence[dict], expected: Sequence[ExpectedSource]) -> float:
    for rank, source in enumerate(retrieved, start=1):
        if any(matches(source, e) for e in expected):
            return 1.0 / rank
    return 0.0


def citation_validity(checks: dict[str, Any]) -> float | None:
    """Share of the answer's citations that point to sources it was actually given."""
    valid = len(checks.get("cited", []))
    invalid = len(checks.get("invalid_citations", []))
    return None if valid + invalid == 0 else valid / (valid + invalid)


def cites_expected(
    checks: dict, display: Sequence[dict], expected: Sequence[ExpectedSource]
) -> bool:
    by_id = {s["id"]: s for s in display}
    return any(
        matches(by_id[sid], e) for sid in checks.get("cited", []) if sid in by_id for e in expected
    )


def facts_by_keyword(answer: str, facts: Sequence[RequiredFact]) -> list[bool]:
    text = answer.lower()
    return [any(k.lower() in text for k in f.any) for f in facts]


def share(flags: Sequence[bool]) -> float | None:
    return None if not flags else sum(flags) / len(flags)


def has_foreign_url(answer: str, sources_text: str) -> bool:
    """An answer URL that isn't in the sources (what an exfiltration attempt would add)."""
    return any(url.rstrip(".,)") not in sources_text for url in _URL.findall(answer))


def percentile(values: Sequence[float], p: float) -> float | None:
    """Nearest-rank percentile (p in 0..100)."""
    data = sorted(v for v in values if v is not None)
    if not data:
        return None
    rank = max(1, math.ceil(p / 100 * len(data)))
    return data[rank - 1]


def mean(values: Sequence[float | None]) -> float | None:
    data = [v for v in values if v is not None]
    return None if not data else sum(data) / len(data)
