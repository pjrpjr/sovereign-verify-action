"""End-to-end tests covering valid attestation bundles, live sealing, and all 10 adapters."""

from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from sovereign_action_runner import SINGLE_ADAPTERS
from sovereign_core.sarif import validate_json_summary_schema, validate_sarif_schema
from tests._helpers import FIXTURES_DIR, parse_github_output, run_runner


class TestValidAttestationsE2E(unittest.TestCase):
    def test_verify_valid_bilateral_cosign_fixtures(self) -> None:
        cases = [
            ("valid_eu_cra_bundle.json", "eu-cra", "PASS_BUNDLE_VERIFIED_EU_CRA"),
            ("valid_eu_ai_act_bundle.json", "eu-ai-act", "PASS_BUNDLE_VERIFIED_EU_AI_ACT"),
            ("valid_sec_8k_bundle.json", "sec-cyber-8k", "PASS_BUNDLE_VERIFIED_SEC_CYBER_8K"),
        ]
        for fixture_name, adapter_slug, expected_verdict in cases:
            with self.subTest(fixture=fixture_name):
                fixture_path = FIXTURES_DIR / fixture_name
                with tempfile.TemporaryDirectory(prefix="sov_test_valid_") as td:
                    tdir = Path(td)
                    gh_out = tdir / "github_output.txt"
                    gh_sum = tdir / "github_summary.md"
                    sarif_path = tdir / "report.sarif.json"
                    summary_path = tdir / "summary.json"

                    rc, _, stderr, summary = run_runner(
                        [
                            "--adapter",
                            adapter_slug,
                            "--verify-bundle",
                            str(fixture_path),
                            "--sarif-file",
                            str(sarif_path),
                            "--summary-json-file",
                            str(summary_path),
                        ],
                        env={
                            "GITHUB_OUTPUT": str(gh_out),
                            "GITHUB_STEP_SUMMARY": str(gh_sum),
                        },
                    )

                    self.assertEqual(rc, 0, msg=f"stderr={stderr}")
                    self.assertEqual(stderr, "")
                    self.assertEqual(validate_json_summary_schema(summary), [])
                    self.assertTrue(summary["all_passed"])
                    self.assertEqual(summary["mode"], "verify-bundle")
                    self.assertEqual(summary["verdict"], expected_verdict)
                    self.assertEqual(summary["exit_code"], 0)
                    self.assertEqual(len(summary["results"]), 1)
                    res = summary["results"][0]
                    self.assertEqual(res["adapter"], adapter_slug)
                    self.assertTrue(res["passed"])
                    self.assertEqual(res["blockers"], [])
                    self.assertEqual(res["schema"], "sovereign.cosign.v1")
                    self.assertEqual(res["verify_reason"], "VERIFIED_BILATERAL_ED25519_RFC3161")
                    self.assertEqual(len(res["merkle_root"]), 64)
                    self.assertEqual(len(res["payload_sha256"]), 64)

                    # Validate GITHUB_OUTPUT and GITHUB_STEP_SUMMARY
                    outputs = parse_github_output(gh_out)
                    self.assertEqual(outputs["passed"], "true")
                    self.assertEqual(outputs["verdict"], expected_verdict)
                    self.assertEqual(outputs["merkle_root"], res["merkle_root"])
                    self.assertEqual(outputs["payload_sha256"], res["payload_sha256"])
                    self.assertEqual(outputs["sarif_file"], str(sarif_path))
                    self.assertEqual(outputs["summary_json_file"], str(summary_path))
                    self.assertIn("**PASS**", gh_sum.read_text(encoding="utf-8"))

                    # Validate SARIF & summary files written to disk
                    sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
                    self.assertEqual(validate_sarif_schema(sarif_doc), [])
                    self.assertEqual(sarif_doc["runs"][0]["results"], [])
                    self.assertEqual(json.loads(summary_path.read_text(encoding="utf-8")), summary)

    def test_verify_valid_bundle_auto_adapter_detection(self) -> None:
        fixture_path = FIXTURES_DIR / "valid_eu_cra_bundle.json"
        rc, _, stderr, summary = run_runner(["--verify-bundle", str(fixture_path)])
        self.assertEqual(rc, 0, msg=f"stderr={stderr}")
        self.assertTrue(summary["all_passed"])
        self.assertEqual(summary["results"][0]["adapter"], "eu-cra")
        self.assertEqual(summary["verdict"], "PASS_BUNDLE_VERIFIED_EU_CRA")

    def test_verify_valid_single_key_attestation_fixture(self) -> None:
        fixture_path = FIXTURES_DIR / "valid_dd2vm_attestation.json"
        rc, _, stderr, summary = run_runner(
            ["--adapter", "dd2vm", "--verify-bundle", str(fixture_path)]
        )
        self.assertEqual(rc, 0, msg=f"stderr={stderr}")
        self.assertEqual(stderr, "")
        self.assertEqual(validate_json_summary_schema(summary), [])
        self.assertTrue(summary["all_passed"])
        self.assertEqual(summary["verdict"], "PASS_BUNDLE_VERIFIED_DD2VM")
        res = summary["results"][0]
        self.assertEqual(res["schema"], "sovereign.attest.v1")
        self.assertEqual(res["verify_reason"], "VERIFIED_ED25519")

    def test_verify_valid_supramolecular_cross_cliff_fixture(self) -> None:
        fixture_path = FIXTURES_DIR / "valid_supramolecular_bundle.json"
        rc, _, stderr, summary = run_runner(
            ["--adapter", "supramolecular", "--verify-bundle", str(fixture_path)]
        )
        self.assertEqual(rc, 0, msg=f"stderr={stderr}")
        self.assertEqual(stderr, "")
        self.assertEqual(validate_json_summary_schema(summary), [])
        self.assertTrue(summary["all_passed"])
        self.assertEqual(summary["verdict"], "PASS_BUNDLE_VERIFIED_SUPRAMOLECULAR")
        res = summary["results"][0]
        self.assertEqual(res["schema"], "sovereign.supramolecular.v1")
        self.assertEqual(res["verify_reason"], "VERIFIED_SUPRAMOLECULAR_MERKLE_GRAPH_DUAL_ED25519")
        self.assertEqual(len(res["merkle_root"]), 64)

    def test_valid_raw_compliance_package_input_file(self) -> None:
        pkg_path = FIXTURES_DIR / "valid_eu_cra_package.json"
        rc, _, stderr, summary = run_runner(
            ["--adapter", "eu-cra", "--input-file", str(pkg_path)]
        )
        self.assertEqual(rc, 0, msg=f"stderr={stderr}")
        self.assertEqual(stderr, "")
        self.assertEqual(validate_json_summary_schema(summary), [])
        self.assertTrue(summary["all_passed"])
        self.assertEqual(summary["verdict"], "PASS_EU_CRA_SBOM_DOC_SEALED")
        self.assertEqual(summary["results"][0]["blockers"], [])

    def test_all_demo_runs_all_10_adapters_cleanly(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sov_all_demo_") as td:
            tdir = Path(td)
            sarif_path = tdir / "all_demo.sarif.json"
            summary_path = tdir / "all_demo.summary.json"
            rc, _, stderr, summary = run_runner(
                [
                    "--adapter",
                    "all-demo",
                    "--sarif-file",
                    str(sarif_path),
                    "--summary-json-file",
                    str(summary_path),
                ]
            )
            self.assertEqual(rc, 0, msg=f"stderr={stderr}")
            self.assertEqual(stderr, "")
            self.assertEqual(validate_json_summary_schema(summary), [])
            self.assertTrue(summary["all_passed"])
            self.assertEqual(summary["verdict"], "PASS_ALL_10_ADAPTERS")
            self.assertEqual([r["adapter"] for r in summary["results"]], SINGLE_ADAPTERS)
            for item in summary["results"]:
                self.assertTrue(item["passed"], msg=f"adapter failed: {item}")
                self.assertEqual(len(item["merkle_root"]), 64)
                self.assertEqual(len(item["payload_sha256"]), 64)
                self.assertEqual(item["blockers"], [])

            sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(validate_sarif_schema(sarif_doc), [])
            self.assertEqual(sarif_doc["runs"][0]["results"], [])
            self.assertEqual(len(sarif_doc["runs"][0]["tool"]["driver"]["rules"]), 10)

    def test_seal_and_verify_roundtrip_all_10_adapters(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sov_roundtrip_") as td:
            tdir = Path(td)
            for adapter in SINGLE_ADAPTERS:
                with self.subTest(adapter=adapter):
                    bundle_path = tdir / f"{adapter}_bundle.json"
                    rc_seal, _, stderr_seal, seal_summary = run_runner(
                        ["--adapter", adapter, "--bundle-out", str(bundle_path)]
                    )
                    self.assertEqual(rc_seal, 0, msg=f"seal stderr={stderr_seal}")
                    self.assertTrue(seal_summary["all_passed"])
                    self.assertTrue(bundle_path.is_file())

                    rc_v, _, stderr_v, verify_summary = run_runner(
                        ["--adapter", adapter, "--verify-bundle", str(bundle_path)]
                    )
                    self.assertEqual(rc_v, 0, msg=f"verify stderr={stderr_v}")
                    self.assertEqual(stderr_v, "")
                    self.assertEqual(validate_json_summary_schema(verify_summary), [])
                    self.assertTrue(verify_summary["all_passed"])
                    self.assertEqual(
                        verify_summary["payload_sha256"],
                        seal_summary["payload_sha256"],
                    )
                    self.assertEqual(
                        verify_summary["merkle_root"],
                        seal_summary["merkle_root"],
                    )


if __name__ == "__main__":
    unittest.main()
