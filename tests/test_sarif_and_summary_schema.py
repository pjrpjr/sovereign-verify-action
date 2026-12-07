"""Strict SARIF 2.1.0 and canonical sovereign.summary.v1 JSON schema validation tests."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import tempfile
import unittest

from sovereign_core.sarif import (
    SARIF_SCHEMA_URI,
    SARIF_VERSION,
    SUMMARY_SCHEMA_VERSION,
    build_json_summary,
    build_sarif_report,
    normalize_sarif_uri,
    validate_json_summary_schema,
    validate_sarif_schema,
)
from tests._helpers import (
    FIXTURES_DIR,
    REPO_ROOT,
    SCHEMAS_DIR,
    run_runner,
    validate_against_json_schema,
)


class TestSarifAndSummarySchemas(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.summary_schema = json.loads(
            (SCHEMAS_DIR / "sovereign-summary.v1.schema.json").read_text(encoding="utf-8")
        )
        cls.sarif_schema = json.loads(
            (SCHEMAS_DIR / "sarif-2.1.0-subset.schema.json").read_text(encoding="utf-8")
        )

    def test_committed_json_schema_files_have_required_metadata(self) -> None:
        self.assertEqual(self.summary_schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertEqual(self.summary_schema["properties"]["schema_version"]["const"], SUMMARY_SCHEMA_VERSION)
        self.assertEqual(self.sarif_schema["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertEqual(self.sarif_schema["properties"]["$schema"]["const"], SARIF_SCHEMA_URI)
        self.assertEqual(self.sarif_schema["properties"]["version"]["const"], SARIF_VERSION)

    def test_live_outputs_conform_to_both_json_schemas_and_semantic_validators(self) -> None:
        scenarios = [
            ("all_demo_pass", ["--adapter", "all-demo"], 0, 0),
            ("single_pass", ["--adapter", "eu-dora"], 0, 0),
            (
                "valid_bundle_pass",
                ["--adapter", "eu-cra", "--verify-bundle", str(FIXTURES_DIR / "valid_eu_cra_bundle.json")],
                0,
                0,
            ),
            (
                "noncompliant_multi_blocker",
                ["--adapter", "eu-cra", "--input-file", str(FIXTURES_DIR / "noncompliant_eu_cra_package.json")],
                2,
                2,
            ),
            (
                "tampered_bundle_block",
                ["--adapter", "eu-ai-act", "--verify-bundle", str(FIXTURES_DIR / "tampered_signature_eu_ai_act_bundle.json")],
                2,
                1,
            ),
            (
                "malformed_bundle_block",
                ["--adapter", "eu-cra", "--verify-bundle", str(FIXTURES_DIR / "malformed_bundle.json")],
                2,
                1,
            ),
        ]

        with tempfile.TemporaryDirectory(prefix="sov_schema_") as td:
            tdir = Path(td)
            for name, cli_args, expected_rc, min_sarif_results in scenarios:
                with self.subTest(scenario=name):
                    sarif_path = tdir / f"{name}.sarif.json"
                    summary_path = tdir / f"{name}.summary.json"
                    rc, _, stderr, stdout_summary = run_runner(
                        [*cli_args, "--sarif-file", str(sarif_path), "--summary-json-file", str(summary_path)]
                    )
                    self.assertEqual(rc, expected_rc, msg=f"{name}: stderr={stderr}")
                    self.assertEqual(stderr, "")

                    file_summary = json.loads(summary_path.read_text(encoding="utf-8"))
                    self.assertEqual(file_summary, stdout_summary)
                    self.assertEqual(validate_json_summary_schema(file_summary), [])
                    self.assertEqual(validate_against_json_schema(file_summary, self.summary_schema), [])

                    sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
                    self.assertEqual(validate_sarif_schema(sarif_doc), [])
                    self.assertEqual(validate_against_json_schema(sarif_doc, self.sarif_schema), [])

                    run = sarif_doc["runs"][0]
                    if min_sarif_results == 0:
                        self.assertEqual(run["results"], [])
                    else:
                        self.assertGreaterEqual(len(run["results"]), min_sarif_results)

                    # Cross-check summary <-> SARIF consistency
                    expected_total_blockers = sum(
                        len(r["blockers"]) for r in file_summary["results"] if not r["passed"]
                    )
                    self.assertEqual(len(run["results"]), expected_total_blockers)
                    self.assertEqual(run["invocations"][0]["exitCode"], file_summary["exit_code"])
                    self.assertEqual(run["properties"]["allPassed"], file_summary["all_passed"])
                    self.assertEqual(run["properties"]["verdict"], file_summary["verdict"])

                    # Verify every SARIF finding URI is relative & points inside repo fixtures when applicable
                    for finding in run["results"]:
                        uri = finding["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
                        self.assertFalse(uri.startswith("/"))
                        self.assertNotIn("..", uri.split("/"))
                        if "fixtures/" in " ".join(cli_args):
                            self.assertTrue(uri.startswith("tests/fixtures/"), msg=f"unexpected uri={uri}")

    def test_normalize_sarif_uri_handles_absolute_traversal_and_windows_paths(self) -> None:
        in_repo = REPO_ROOT / "tests" / "fixtures" / "valid_eu_cra_bundle.json"
        self.assertEqual(normalize_sarif_uri(in_repo), "tests/fixtures/valid_eu_cra_bundle.json")
        self.assertEqual(normalize_sarif_uri("/outside/system/path/bundle.json"), "bundle.json")
        self.assertEqual(normalize_sarif_uri("../../etc/passwd"), "etc/passwd")
        self.assertEqual(normalize_sarif_uri(r"tests\fixtures\a.json"), "tests/fixtures/a.json")
        self.assertEqual(normalize_sarif_uri(""), "sovereign_action_runner.py")

    def test_negative_summary_schema_mutations_are_rejected(self) -> None:
        valid_hex = "a" * 64
        good_summary = build_json_summary(
            mode="seal",
            requested_adapter="eu-cra",
            results=[
                {
                    "adapter": "eu-cra",
                    "passed": True,
                    "verdict": "PASS_EU_CRA_SBOM_DOC_SEALED",
                    "merkle_root": valid_hex,
                    "payload_sha256": valid_hex,
                    "blockers": [],
                    "cert_id": "EU_CRA_SBOM_SEAL-AAAAAAAAAAAA",
                    "verify_reason": "VERIFIED_BILATERAL_ED25519_RFC3161",
                    "schema": "sovereign.cosign.v1",
                }
            ],
            all_passed=True,
            verdict="PASS_EU_CRA_SBOM_DOC_SEALED",
            exit_code=0,
            merkle_root=valid_hex,
            payload_sha256=valid_hex,
            generated_at_utc="2026-12-07T06:00:00Z",
        )
        self.assertEqual(validate_json_summary_schema(good_summary), [])
        self.assertEqual(validate_against_json_schema(good_summary, self.summary_schema), [])

        bad_cases = [
            ("wrong_schema_version", lambda d: d.__setitem__("schema_version", "sovereign.summary.v99"), True),
            ("invalid_mode", lambda d: d.__setitem__("mode", "unsupported"), True),
            ("invalid_hex_merkle", lambda d: d.__setitem__("merkle_root", "not-hex"), True),
            ("bad_timestamp", lambda d: d.__setitem__("generated_at_utc", "2026/12/07"), True),
            ("empty_results", lambda d: d.__setitem__("results", []), True),
            ("non_bool_all_passed", lambda d: d.__setitem__("all_passed", "true"), True),
            ("extra_top_field", lambda d: d.__setitem__("unexpected", 123), False),
            (
                "passing_with_blockers",
                lambda d: d["results"][0].__setitem__("blockers", ["LEAKED_BLOCKER"]),
                False,
            ),
            (
                "all_passed_contradiction",
                lambda d: d.__setitem__("all_passed", False),
                False,
            ),
        ]
        for label, mutate, must_fail_json_schema in bad_cases:
            with self.subTest(mutation=label):
                mutated = copy.deepcopy(good_summary)
                mutate(mutated)
                sem_errors = validate_json_summary_schema(mutated)
                js_errors = validate_against_json_schema(mutated, self.summary_schema)
                if must_fail_json_schema:
                    self.assertTrue(js_errors, msg=f"{label}: JSON Schema failed to reject")
                    self.assertTrue(sem_errors, msg=f"{label}: semantic validator failed to reject")
                else:
                    self.assertTrue(sem_errors or js_errors, msg=f"{label}: neither validator rejected")

    def test_negative_sarif_schema_mutations_are_rejected(self) -> None:
        bad_summary = build_json_summary(
            mode="verify-bundle",
            requested_adapter="eu-cra",
            results=[
                {
                    "adapter": "eu-cra",
                    "passed": False,
                    "verdict": "BLOCK_TAMPERED_OR_INVALID_BUNDLE",
                    "merkle_root": "",
                    "payload_sha256": "",
                    "blockers": ["BUNDLE_VERIFY_FAILED:payload_sha256_mismatch"],
                    "cert_id": "EU_CRA_SBOM_SEAL-1234567890AB",
                    "verify_reason": "payload_sha256_mismatch",
                    "schema": "sovereign.cosign.v1",
                }
            ],
            all_passed=False,
            verdict="BLOCK_TAMPERED_OR_INVALID_BUNDLE",
            exit_code=2,
            merkle_root="",
            payload_sha256="",
            generated_at_utc="2026-12-07T06:00:00Z",
        )
        good_sarif = build_sarif_report(bad_summary, artifact_uri="tests/fixtures/tampered_payload_eu_cra_bundle.json")
        self.assertEqual(validate_sarif_schema(good_sarif), [])
        self.assertEqual(validate_against_json_schema(good_sarif, self.sarif_schema), [])

        bad_cases = [
            ("wrong_sarif_version", lambda d: d.__setitem__("version", "2.0.0")),
            ("wrong_schema_uri", lambda d: d.__setitem__("$schema", "https://example.invalid/sarif.json")),
            ("empty_runs", lambda d: d.__setitem__("runs", [])),
            ("undeclared_rule_id", lambda d: d["runs"][0]["results"][0].__setitem__("ruleId", "SOV/does-not-exist")),
            ("mismatched_rule_index", lambda d: d["runs"][0]["results"][0].__setitem__("ruleIndex", 99)),
            ("invalid_level", lambda d: d["runs"][0]["results"][0].__setitem__("level", "critical")),
            (
                "absolute_artifact_uri",
                lambda d: d["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"].__setitem__(
                    "uri", "/etc/passwd"
                ),
            ),
            (
                "traversal_artifact_uri",
                lambda d: d["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"].__setitem__(
                    "uri", "../secret.json"
                ),
            ),
            (
                "duplicate_rule_id",
                lambda d: d["runs"][0]["tool"]["driver"]["rules"].append(
                    copy.deepcopy(d["runs"][0]["tool"]["driver"]["rules"][0])
                ),
            ),
            (
                "zero_start_line",
                lambda d: d["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"].__setitem__(
                    "startLine", 0
                ),
            ),
        ]
        for label, mutate in bad_cases:
            with self.subTest(mutation=label):
                mutated = copy.deepcopy(good_sarif)
                mutate(mutated)
                self.assertTrue(
                    validate_sarif_schema(mutated),
                    msg=f"{label}: validate_sarif_schema failed to reject mutated SARIF",
                )


if __name__ == "__main__":
    unittest.main()
