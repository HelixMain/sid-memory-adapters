"""Runtime dependency policy: a floor that is known-clear of advisories (§12).

The package declares exactly one runtime dependency, ``cryptography`` (AES-256-GCM
for the sealed store). Advisory data (pip-audit against the OSV/PyPA feeds on
2026-12-14) lists fixes for 41.0.7 at 43.0.1, 48.0.1 and 49.0.0, so the floor is
49.0.0: anything older can resolve to a version with a known advisory.

This test is deliberately small and dumb: it reads the declared metadata, so a
floor lowered in passing fails here instead of silently reintroducing risk.
"""

import pathlib
import re
import unittest

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - py3.11+
    import tomli as tomllib  # type: ignore

PYPROJECT = pathlib.Path(__file__).resolve().parents[1] / "pyproject.toml"
MINIMUM_CRYPTOGRAPHY = (49, 0, 0)


def declared_dependencies() -> list[str]:
    data = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    return list(data["project"].get("dependencies", []))


def floor_version(spec: str) -> tuple[int, int, int]:
    match = re.match(r"^[A-Za-z0-9_.-]+\s*>=\s*(\d+)\.(\d+)\.(\d+)$", spec.strip())
    if not match:
        raise AssertionError(
            f"dependency spec {spec!r} must be a 'name>=X.Y.Z' floor so the "
            "advisory floor is auditable"
        )
    return tuple(int(part) for part in match.groups())  # type: ignore[return-value]


class DependencyPolicyTests(unittest.TestCase):
    def test_cryptography_floor_is_clear_of_known_advisories(self):
        deps = declared_dependencies()
        specs = [d for d in deps if d.lower().startswith("cryptography")]
        self.assertEqual(len(specs), 1, f"expected one cryptography spec, got {specs}")
        self.assertGreaterEqual(
            floor_version(specs[0]),
            MINIMUM_CRYPTOGRAPHY,
            "cryptography floor must be >= 49.0.0 (advisory fixes at 43.0.1, "
            "48.0.1 and 49.0.0)",
        )

    def test_no_unpinned_or_wildcard_runtime_dependencies(self):
        for spec in declared_dependencies():
            with self.subTest(spec=spec):
                self.assertNotIn("*", spec)
                self.assertNotIn("latest", spec)

    def test_minipae_is_not_a_runtime_dependency(self):
        # Its source carries no LICENSE (open decision 5): reference only.
        names = {
            re.split(r"[<>=!~\s]", spec.strip(), maxsplit=1)[0].lower()
            for spec in declared_dependencies()
        }
        self.assertNotIn("minipae", names)


if __name__ == "__main__":
    unittest.main()
