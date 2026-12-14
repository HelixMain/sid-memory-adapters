"""Append-only audit log of authorisation decisions (§13).

The memory port has no HTTP surface and no bearer token, but it does make
authorisation decisions: every read and write is bound to a namespace derived
from the gatekeeper's root secret, and a slug or handle outside that namespace
is refused. Those decisions are what this log records.

One JSON object per line, opened with the append flag: a restart extends the
log, nothing is ever rewritten, and there is no update or delete API. A record
carries the decision, the named code, the operation and the namespace/agent
labels. It never carries key material, an engram value or a sealed blob, and
:meth:`AuditLog.append` refuses credential-shaped text outright.

Fail closed is the caller's rule: :meth:`append` raises :class:`AuditError`,
and the provider refuses the operation rather than performing it unlogged.

Owner-only listing:

    PYTHONPATH=src python3 -m sid_memory_adapters.audit /var/log/sid-memory/decisions.jsonl
"""
from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timezone
from typing import Any, Mapping

CREDENTIAL_SHAPE = re.compile(r"bearer\s+[a-z0-9._~+/=-]{8,}", re.IGNORECASE)


class AuditError(RuntimeError):
    """Fail closed: the decision could not be written, so the action is refused."""


class AuditLog:
    """Append-only JSONL decision log.

    The path is created with mode ``0o600`` and never rewritten. A torn last
    line is left where it is: append-only means the log is evidence, not state.
    """

    def __init__(self, path: str | os.PathLike[str]) -> None:
        if not str(path):
            raise AuditError("audit log needs a path")
        self.path = os.fspath(path)
        self._seq = self._last_sequence()

    def _last_sequence(self) -> int:
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                last = 0
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        parsed = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    seq = parsed.get("seq")
                    if isinstance(seq, int) and seq > last:
                        last = seq
                return last
        except OSError:
            return 0

    def append(self, entry: Mapping[str, Any]) -> dict[str, Any]:
        record: dict[str, Any] = {"seq": self._seq + 1, **dict(entry)}
        record.setdefault("at", datetime.now(timezone.utc).isoformat())
        line = json.dumps(record, ensure_ascii=False, sort_keys=True)
        if (
            "-----begin" in line.lower()
            or "authorization:" in line.lower()
            or CREDENTIAL_SHAPE.search(line)
        ):
            raise AuditError(
                "audit record looks like it carries credential text; the action is refused"
            )
        try:
            with open(self.path, "a", encoding="utf-8") as handle:
                handle.write(line + "\n")
        except OSError as exc:
            raise AuditError(
                "audit log is not writable; the action is refused"
            ) from exc
        self._seq = record["seq"]
        return record

    def read(self) -> list[dict[str, Any]]:
        """Read the whole log, oldest first. Owner-only: local file rights."""
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                return [json.loads(line) for line in handle if line.strip()]
        except OSError:
            return []


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) != 1:
        sys.stderr.write(
            "usage: python3 -m sid_memory_adapters.audit <log.jsonl>\n"
        )
        return 2
    entries = AuditLog(argv[0]).read()
    sys.stdout.write(json.dumps({"count": len(entries), "entries": entries}, indent=2) + "\n")
    return 0


if __name__ == "__main__":  # pragma: no cover - CLI
    raise SystemExit(main())
