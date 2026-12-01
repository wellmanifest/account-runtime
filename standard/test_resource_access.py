#!/usr/bin/env python3
"""Conformance, schema-parity and boundary tests for resource-access v1."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from standard import conformance as conf
from standard import resource_access_conformance as ra

ROOT = Path(__file__).resolve().parents[1]

try:
    import jsonschema
except ImportError:  # pragma: no cover - optional parity dependency
    jsonschema = None


def _resource(doc: dict, rid: str) -> dict:
    return next(item for item in doc["resources"] if item["id"] == rid)


class ResourceAccessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.contracts = ra.ResourceAccessContracts()
        self.contracts.integrity()

    def test_suite_accepts_example_and_rejects_every_adversarial_case(self) -> None:
        report = ra.run_resource_access_conformance()
        self.assertEqual(report["schema"], "wellmanifest.resource-access-conformance/v1")
        self.assertEqual(report["resourcesAccepted"], 10)
        self.assertEqual(sorted(ra.KINDS), report["kindsCovered"])
        self.assertGreaterEqual(len(report["adversarialRejected"]), 19)

    def test_run_all_includes_resource_access(self) -> None:
        report = conf.run_all()
        self.assertTrue(report["ok"])
        self.assertEqual(
            report["resourceAccess"]["schema"], "wellmanifest.resource-access-conformance/v1"
        )

    def test_validate_document_dispatches_resource_access(self) -> None:
        conf.validate_document(copy.deepcopy(self.contracts.example))
        bad = copy.deepcopy(self.contracts.example)
        _resource(bad, "lan-printer")["invocable"] = True
        with self.assertRaises(ra.ContractError):
            conf.validate_document(bad)

    def test_cli_file_mode_accepts_example(self) -> None:
        result = subprocess.run(
            [sys.executable, "standard/conformance.py", "--file",
             "standard/resource-access.example.json"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("PASS", result.stdout)

    def test_cli_file_mode_rejects_credential_value_channel(self) -> None:
        bad = copy.deepcopy(self.contracts.example)
        _resource(bad, "hosting-api-key")["address"] = "env://HOSTING_API_KEY"
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text(json.dumps(bad), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "standard/conformance.py", "--file", str(path)],
                cwd=ROOT, capture_output=True, text=True, check=False,
            )
        self.assertEqual(result.returncode, 1)
        self.assertIn("RESACCESS-SECRET-001", result.stdout)

    def test_ssh_user_without_password_is_a_valid_locator(self) -> None:
        doc = copy.deepcopy(self.contracts.example)
        _resource(doc, "backup-agent")["address"] = "ssh://deploy@host.example.test:22/srv"
        ra.validate_resource_access(self.contracts, doc)

    def test_unexpired_discovered_entry_may_feed_a_gap_but_never_invocation(self) -> None:
        doc = copy.deepcopy(self.contracts.example)
        printer = _resource(doc, "lan-printer")
        printer["effects"] = ["observe", "write"]
        printer["control"] = {
            "grantMode": "exact-plan-single-use-grant",
            "readbackOperationRefs": ["operation://example.test/printer/queue/v1"],
        }
        ra.validate_resource_access(self.contracts, doc)
        printer["invocable"] = True
        with self.assertRaisesRegex(ra.ContractError, "RESACCESS-PROVENANCE-001"):
            ra.validate_resource_access(self.contracts, doc)

    def test_schema_constants_match_conformance_constants(self) -> None:
        defs = self.contracts.schema["$defs"]
        self.assertEqual(set(defs["kind"]["enum"]), set(ra.KINDS))
        self.assertEqual(set(defs["effect"]["enum"]), set(ra.EFFECTS))
        self.assertEqual(set(defs["provenance"]["properties"]["mode"]["enum"]),
                         set(ra.PROVENANCE_MODES))
        self.assertEqual(set(defs["resource"]["required"]), ra.RESOURCE_KEYS)
        self.assertEqual(set(defs["gap"]["required"]), ra.GAP_KEYS)
        self.assertEqual(
            {k: v["const"] for k, v in defs["catalogBoundary"]["properties"].items()},
            ra.EXPECTED_BOUNDARY,
        )

    @unittest.skipIf(jsonschema is None, "jsonschema not installed")
    def test_json_schema_parity_for_example_and_structural_rejections(self) -> None:
        validator = jsonschema.Draft202012Validator(self.contracts.schema)
        validator.validate(self.contracts.example)
        mutations = (
            lambda d: d["boundary"].update(acts=True),
            lambda d: _resource(d, "lan-printer").update(invocable=True),
            lambda d: _resource(d, "lan-printer")["provenance"].update(expiresAt=None),
            lambda d: _resource(d, "lab-relay")["control"].update(grantMode="none"),
            lambda d: _resource(d, "lab-relay")["control"].update(readbackOperationRefs=[]),
            lambda d: _resource(d, "hosting-api-key").update(address="env://HOSTING_API_KEY"),
            lambda d: _resource(d, "relay-actuation-grant").update(invocable=True),
            lambda d: _resource(d, "weekly-plan").update(effects=[]),
            lambda d: d.update(extra=True),
        )
        for mutate in mutations:
            candidate = copy.deepcopy(self.contracts.example)
            mutate(candidate)
            self.assertFalse(validator.is_valid(candidate))


if __name__ == "__main__":
    unittest.main()
