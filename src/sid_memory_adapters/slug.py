"""Slug grammar for the minipae model.

Reference: minipae ``NAMESPACES.md`` (read-only, implemented fresh — see
docs/MINIPAE-REFERENCE.md). Rules mirrored: ``[a-z0-9_-]`` per segment,
each segment at most 64 bytes, whole slug at most 255 bytes; a namespace is
the first path segment after ``mem/``.
"""
from __future__ import annotations

import re

_SEGMENT = re.compile(r"^[a-z0-9_-]+$")
MAX_SEGMENT_BYTES = 64
MAX_SLUG_BYTES = 255


def validate_slug(slug: object) -> bool:
    if not isinstance(slug, str) or not slug:
        return False
    if len(slug.encode("utf-8")) > MAX_SLUG_BYTES:
        return False
    for segment in slug.split("/"):
        if not segment:
            return False
        if len(segment.encode("utf-8")) > MAX_SEGMENT_BYTES:
            return False
        if not _SEGMENT.match(segment):
            return False
    return True


def require_slug(slug: str) -> str:
    if not validate_slug(slug):
        raise ValueError(f"invalid slug: {slug!r}")
    return slug


def namespace_slug(ns_id: str) -> str:
    """Our registered namespace: ``mem/sid/<16-hex ns_id>``."""
    if not re.fullmatch(r"[0-9a-f]{16}", ns_id):
        raise ValueError("ns_id must be 16 hex characters")
    return f"mem/sid/{ns_id}"
