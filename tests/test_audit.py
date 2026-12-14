"""Decision log for the memory port (§13).

There is no HTTP surface here, so the log is a JSONL file the gatekeeper names
and the listing is ``python3 -m sid_memory_adapters.audit <path>``. What the
tests prove: one entry per decision, the namespace labels, a monotonic sequence
across restarts, fail-closed behaviour when the log cannot be written, and no
key material or engram value inside a record.
"""

import json
import pathlib
import tempfile
import unittest

from sid_memory_adapters import AgentRef, KeyBoundary, MinipaeMemoryProvider, OwnerRef, StoreError
from sid_memory_adapters.audit import AuditError, AuditLog
from sid_memory_adapters.keys import generate_root_secret


def read_log(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


class AuditTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = pathlib.Path(self._tmp.name)
        self.file = self.dir / "decisions.jsonl"
        self.boundary = KeyBoundary(generate_root_secret())
        self.provider = MinipaeMemoryProvider(self.boundary, audit=AuditLog(self.file))
        self.owner = OwnerRef("owner-1")
        self.agent = AgentRef("sid_oracle-7")
        # Creating the namespace is the first recorded decision (seq 1).
        self.ns = self.provider.create_namespace(self.owner, self.agent)

    def codes(self):
        return [entry["code"] for entry in read_log(self.file)]

    def test_namespace_creation_is_recorded_once_with_labels(self):
        entries = read_log(self.file)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["decision"], "allow")
        self.assertEqual(entries[0]["code"], "memory.namespace.allowed")
        self.assertEqual(entries[0]["sid"], "sid_oracle-7")
        self.assertEqual(entries[0]["tenant"], "owner-1")
        self.assertEqual(entries[0]["seq"], 1)

    def test_an_allowed_read_records_one_entry(self):
        self.provider.put(self.ns, "profile/name", "Oracle")
        self.provider.get(self.ns, "profile/name")
        self.assertEqual(self.codes().count("memory.read.allowed"), 1)
        self.assertNotIn("memory.read.refused", self.codes())

    def test_a_refused_read_leaves_exactly_one_refusal_and_no_value_text(self):
        self.provider.put(self.ns, "profile/secret", "engram-value-must-not-be-logged")
        with self.assertRaises(StoreError):
            self.provider.get(self.ns, "mem/sid/0000000000000000/profile/secret")
        self.assertEqual(self.codes().count("memory.read.refused"), 1)
        self.assertEqual(self.codes().count("memory.read.allowed"), 0)
        self.assertNotIn("engram-value-must-not-be-logged", self.file.read_text(encoding="utf-8"))

    def test_an_unwritable_log_refuses_the_operation(self):
        provider = MinipaeMemoryProvider(
            self.boundary, audit=AuditLog(self.dir / "missing-dir" / "a.jsonl")
        )
        with self.assertRaises(AuditError):
            provider.create_namespace(self.owner, AgentRef("sid_other-1"))

    def test_sequence_numbers_continue_across_a_restart(self):
        restarted = MinipaeMemoryProvider(self.boundary, audit=AuditLog(self.file))
        restarted.create_namespace(self.owner, self.agent)
        self.assertEqual([e["seq"] for e in read_log(self.file)], [1, 2])

    def test_the_listing_reads_oldest_first(self):
        self.provider.put(self.ns, "a", "1")
        entries = AuditLog(self.file).read()
        self.assertEqual([e["seq"] for e in entries], [1, 2])
        self.assertEqual(entries[1]["code"], "memory.write.allowed")

    def test_a_credential_shaped_record_is_refused_and_writes_nothing(self):
        fresh = self.dir / "separate.jsonl"
        audit = AuditLog(fresh)
        with self.assertRaises(AuditError):
            audit.append(
                {"decision": "refuse", "code": "probe", "note": "authorization: Bearer abcdef0123456"}
            )
        self.assertFalse(fresh.exists())

    def test_the_module_cli_prints_the_log(self):
        from sid_memory_adapters.audit import main

        self.provider.put(self.ns, "a", "1")
        import contextlib, io, sys

        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            self.assertEqual(main([str(self.file)]), 0)
        listing = json.loads(buffer.getvalue())
        self.assertEqual(listing["count"], 2)
        self.assertEqual(listing["entries"][0]["code"], "memory.namespace.allowed")


if __name__ == "__main__":
    unittest.main()
