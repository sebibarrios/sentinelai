"""Rendered PDFs, kept in memory by report version.

Saved versions never change, so a version's PDF only needs rendering once. Bounded by
total size; the least recently used PDFs are dropped first.
"""

import threading
from collections import OrderedDict

MAX_BYTES = 32 * 1024 * 1024

_lock = threading.Lock()
_pdfs: OrderedDict[str, bytes] = OrderedDict()
_size = 0


def get(key: str) -> bytes | None:
    with _lock:
        data = _pdfs.get(key)
        if data is not None:
            _pdfs.move_to_end(key)
        return data


def put(key: str, data: bytes) -> None:
    global _size
    if len(data) > MAX_BYTES:
        return
    with _lock:
        if key in _pdfs:
            return
        _pdfs[key] = data
        _size += len(data)
        while _size > MAX_BYTES:
            _, dropped = _pdfs.popitem(last=False)
            _size -= len(dropped)


def clear() -> None:
    global _size
    with _lock:
        _pdfs.clear()
        _size = 0
