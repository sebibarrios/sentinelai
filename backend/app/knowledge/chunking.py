"""Split documents into retrieval chunks.

Markdown is split at headings first, so a chunk never mixes two topics and always knows
its section ("Runbook: Brute force > Contain"). Sections longer than MAX_TOKENS are split
at paragraph, then sentence, then word boundaries, and consecutive pieces of one section
overlap by about OVERLAP_TOKENS so a fact on a boundary appears whole in one of them.

Token counts are estimated (4 characters per token), which is close enough for sizing
and needs no tokenizer download.
"""

import math
import re
from dataclasses import dataclass

MAX_TOKENS = 800
OVERLAP_TOKENS = 100
MIN_TOKENS = 40  # a section smaller than this is merged into the next one

_HEADING = re.compile(r"^(#{1,6})\s+(.+?)\s*#*\s*$")
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9`\"'(\[])")


def estimate_tokens(text: str) -> int:
    return max(1, math.ceil(len(text) / 4))


@dataclass
class Chunk:
    heading: str
    content: str

    @property
    def token_count(self) -> int:
        return estimate_tokens(self.content)


def _sections(text: str) -> list[tuple[str, str]]:
    """(heading path, body) for each markdown section, in order."""
    path: list[tuple[int, str]] = []
    sections: list[tuple[str, list[str]]] = [("", [])]
    in_code = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            in_code = not in_code
        match = None if in_code else _HEADING.match(line)
        if match:
            level, title = len(match.group(1)), match.group(2).strip()
            path = [(lvl, t) for lvl, t in path if lvl < level] + [(level, title)]
            sections.append((" > ".join(t for _, t in path), []))
        else:
            sections[-1][1].append(line)
    return [(h, "\n".join(body).strip()) for h, body in sections if "\n".join(body).strip()]


def _pieces(text: str, limit: int) -> list[str]:
    """Split text into pieces no longer than `limit` tokens, at the largest boundary."""
    if estimate_tokens(text) <= limit:
        return [text]
    for splitter in (re.compile(r"\n\s*\n"), _SENTENCE_END, re.compile(r"\s+")):
        parts = [p.strip() for p in splitter.split(text) if p.strip()]
        if len(parts) > 1:
            return [piece for part in parts for piece in _pieces(part, limit)]
    # One unbreakable run (e.g. a huge base64 blob): hard-cut it.
    step = limit * 4
    return [text[i : i + step] for i in range(0, len(text), step)]


def _tail(text: str, limit: int) -> str:
    """The last whole sentences of text that fit in `limit` tokens (overlap material)."""
    sentences = [s for s in _SENTENCE_END.split(text) if s.strip()]
    kept: list[str] = []
    for sentence in reversed(sentences):
        if estimate_tokens(" ".join([sentence, *kept])) > limit:
            break
        kept.insert(0, sentence)
    return " ".join(kept)


def _pack(heading: str, body: str) -> list[Chunk]:
    pieces = _pieces(body, MAX_TOKENS - OVERLAP_TOKENS)
    chunks: list[Chunk] = []
    current: list[str] = []
    for piece in pieces:
        candidate = "\n\n".join([*current, piece])
        if current and estimate_tokens(candidate) > MAX_TOKENS:
            chunks.append(Chunk(heading, "\n\n".join(current)))
            overlap = _tail(current[-1], OVERLAP_TOKENS)
            current = [overlap, piece] if overlap else [piece]
        else:
            current.append(piece)
    if current:
        chunks.append(Chunk(heading, "\n\n".join(current)))
    return chunks


def chunk_markdown(text: str) -> list[Chunk]:
    chunks: list[Chunk] = []
    pending_heading, pending = "", ""
    for heading, body in _sections(text):
        if pending:
            # A tiny section (e.g. a one-line intro) rides along with the next one, which
            # names the chunk: it holds most of the text, and its heading is what a search
            # result should show ("Runbook > Recognize it", not just "Runbook").
            body = f"{pending}\n\n{body}"
            heading = heading or pending_heading
            pending_heading, pending = "", ""
        if estimate_tokens(body) < MIN_TOKENS:
            pending_heading, pending = heading, body
            continue
        chunks.extend(_pack(heading, body))
    if pending:
        if chunks and estimate_tokens(chunks[-1].content + pending) <= MAX_TOKENS:
            chunks[-1].content += "\n\n" + pending
        else:
            chunks.append(Chunk(pending_heading, pending))
    return chunks
