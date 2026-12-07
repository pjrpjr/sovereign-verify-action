"""End-to-end fail-closed tests for tampered bundles, invalid inputs, and statutory blockers."""

from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
import tempfile
import unittest

from adapters.eu_ai_act_annex_iv import build_sample_ai_act_package
from adapters.eu_cbam_surrender_seal import build_sample_cbam_package
from adapters.eu_cra_sbom_seal import build_sample_cra_package
from adapters.eu_dora_ict_roi import build_sample_dora_package
from adapters.eu_nis2_incident_seal import build_sample_nis2_package
from adapters.eu_ppwr_pfas_doc import build_sample_ppwr_package
from adapters.pfe_macr_48e_seal import build_sample_macr_package
from adapters.sec_cyber_8k_seal import build_sample_sec_8k_package
from sovereign_core.attest import sha256_hex
from sovereign_core.sarif import validate_json_summary_schema, validate_sarif_schema
from tests._helpers import FIXTURES_DIR, parse_github_output, run_runner


def _flip_first_b64_byte(b64_str: str) -> str:
    raw = bytearray(base64.b64decode(b64_str))
    raw[0] ^= 0xAA
    return base64.b64encode(bytes(raw)).decode("ascii")


class TestTamperedBundlesFailClosed(unittest.TestCase):
    def test_static_tampered_bundle_fixtures_fail_closed_exit_2(self) -> None:
        cases = [
            (
                "tampered_payload_eu_cra_bundle.json",
                "eu-cra",
                "BLOCK_TAMPERED_OR_INVALID_BUNDLE",
                "payload_sha256_mismatch",
                "SOV/crypto/bundle-tampered",
            ),
            (
                "tampered_signature_eu_ai_act_bundle.json",
                "eu-ai-act",
                "BLOCK_TAMPERED_OR_INVALID_BUNDLE",
                "counterparty_ed25519_signature_invalid",
                "SOV/crypto/bundle-tampered",
            ),
            (
                "tampered_tsa_sec_8k_bundle.json",
                "sec-cyber-8k",
                "BLOCK_TAMPERED_OR_INVALID_BUNDLE",
                "rfc3161_tsq_sha256_mismatch",
                "SOV/crypto/bundle-tampered",
            ),
            (
                "tampered_self_cosign_bundle.json",
                "eu-cra",
                "BLOCK_TAMPERED_OR_INVALID_BUNDLE",
                "same_key_self_cosign_forbidden",
                "SOV/crypto/bundle-tampered",
            ),
            (
                "tampered_dd2vm_attestation.json",
                "dd2vm",
                "BLOCK_TAMPERED_OR_INVALID_BUNDLE",
                "ed25519_signature_invalid",
                "SOV/crypto/bundle-tampered",
            ),
            (
                "tampered_supramolecular_leaf_bundle.json",
                "supramolecular",
                "BLOCK_TAMPERED_OR_INVALID_BUNDLE",
                "child_cert_invalid:",
                "SOV/crypto/bundle-tampered",
            ),
            (
                "malformed_bundle.json",
                "eu-cra",
                "BLOCK_INPUT_ERROR",
                "input_error:malformed_bundle_json:",
                "SOV/runner/input-error",
            ),
        ]

        for fixture_name, adapter, expected_verdict, expected_reason_prefix, expected_rule_id in cases:
            with self.subTest(fixture=fixture_name):
                fixture_path = FIXTURES_DIR / fixture_name
                with tempfile.TemporaryDirectory(prefix="sov_tamper_") as td:
                    tdir = Path(td)
                    gh_out = tdir / "github_output.txt"
                    gh_sum = tdir / "github_summary.md"
                    sarif_path = tdir / "tamper.sarif.json"

                    rc, _, stderr, summary = run_runner(
                        [
                            "--adapter",
                            adapter,
                            "--verify-bundle",
                            str(fixture_path),
                            "--sarif-file",
                            str(sarif_path),
                        ],
                        env={
                            "GITHUB_OUTPUT": str(gh_out),
                            "GITHUB_STEP_SUMMARY": str(gh_sum),
                        },
                    )

                    self.assertEqual(rc, 2, msg=f"Expected fail-closed exit 2, got {rc}; stderr={stderr}")
                    self.assertEqual(stderr, "")
                    self.assertEqual(validate_json_summary_schema(summary), [])
                    self.assertFalse(summary["all_passed"])
                    self.assertEqual(summary["exit_code"], 2)
                    self.assertEqual(summary["verdict"], expected_verdict)
                    res = summary["results"][0]
                    self.assertFalse(res["passed"])
                    self.assertTrue(
                        res["verify_reason"].startswith(expected_reason_prefix),
                        msg=f"Expected reason starting with {expected_reason_prefix!r}, got {res['verify_reason']!r}",
                    )
                    self.assertGreaterEqual(len(res["blockers"]), 1)

                    outputs = parse_github_output(gh_out)
                    self.assertEqual(outputs["passed"], "false")
                    self.assertEqual(outputs["verdict"], expected_verdict)
                    self.assertIn("**BLOCK**", gh_sum.read_text(encoding="utf-8"))

                    sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
                    self.assertEqual(validate_sarif_schema(sarif_doc), [])
                    findings = sarif_doc["runs"][0]["results"]
                    self.assertGreaterEqual(len(findings), 1)
                    self.assertEqual(findings[0]["ruleId"], expected_rule_id)
                    self.assertEqual(findings[0]["level"], "error")
                    self.assertEqual(sarif_doc["runs"][0]["invocations"][0]["exitCode"], 2)

    def test_tampered_bundle_cannot_be_bypassed_by_fail_on_block_false(self) -> None:
        fixture_path = FIXTURES_DIR / "tampered_payload_eu_cra_bundle.json"
        rc, _, stderr, summary = run_runner(
            ["--adapter", "eu-cra", "--verify-bundle", str(fixture_path)],
            env={"SOV_FAIL_ON_BLOCK": "false"},
        )
        self.assertEqual(rc, 2, msg=f"Cryptographic tamper must stay fail-closed; stderr={stderr}")
        self.assertFalse(summary["all_passed"])
        self.assertEqual(summary["exit_code"], 2)

    def test_adversarial_bundle_mutations_all_fail_closed(self) -> None:
        base_cert = json.loads((FIXTURES_DIR / "valid_eu_cra_bundle.json").read_text(encoding="utf-8"))
        other_cert = json.loads((FIXTURES_DIR / "valid_eu_ai_act_bundle.json").read_text(encoding="utf-8"))

        mutations: list[tuple[str, dict, str]] = []

        # 1. Primary Ed25519 signature bit-flipped
        m1 = copy.deepcopy(base_cert)
        m1["primary"]["signature_b64"] = _flip_first_b64_byte(m1["primary"]["signature_b64"])
        mutations.append(("primary_sig_flipped", m1, "primary_ed25519_signature_invalid"))

        # 2. Primary public key swapped without updating fingerprint
        m2 = copy.deepcopy(base_cert)
        m2["primary"]["pub_key_pem"] = other_cert["primary"]["pub_key_pem"]
        mutations.append(("primary_pubkey_swapped", m2, "primary_key_fingerprint_mismatch"))

        # 3. Payload altered AND payload_sha256 recomputed (TSA imprint & envelope still reject!)
        m3 = copy.deepcopy(base_cert)
        m3["payload"]["support_period_months"] = 12
        m3["payload_sha256"] = sha256_hex(
            json.dumps(m3["payload"], ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        )
        mutations.append(("rehashed_payload_forgery", m3, "rfc3161_digest_mismatch"))

        # 4. Status downgraded from BILATERAL_COSIGNED
        m4 = copy.deepcopy(base_cert)
        m4["status"] = "PENDING_COUNTERSIGN"
        mutations.append(("downgraded_status", m4, "not_bilateral_cosigned"))

        # 5. Counterparty section stripped
        m5 = copy.deepcopy(base_cert)
        m5["counterparty"] = None
        mutations.append(("stripped_counterparty", m5, "counterparty_missing"))

        # 6. Malicious non-dict rfc3161_tsa (type confusion)
        m6 = copy.deepcopy(base_cert)
        m6["rfc3161_tsa"] = None
        mutations.append(("null_rfc3161_tsa", m6, "rfc3161_invalid_type"))

        # 7. Malicious non-dict payload (type confusion)
        m7 = copy.deepcopy(base_cert)
        m7["payload"] = "forged-string-payload"
        mutations.append(("string_payload_type_confusion", m7, "invalid_or_missing_payload"))

        # 8. Unsupported schema
        m8 = copy.deepcopy(base_cert)
        m8["schema"] = "sovereign.forged.v99"
        mutations.append(("unsupported_schema", m8, "unsupported_bundle_schema:"))

        # 9. Corrupted base64 signature
        m9 = copy.deepcopy(base_cert)
        m9["counterparty"]["signature_b64"] = "!!!NOT_VALID_BASE64!!!"
        mutations.append(("invalid_b64_sig", m9, "counterparty_invalid_signature_base64"))

        # 10. Non-hex payload_sha256 injection (summary schema must remain valid!)
        m10 = copy.deepcopy(base_cert)
        m10["payload_sha256"] = "not-a-hex-digest\ninjected=true"
        mutations.append(("injected_payload_sha", m10, "payload_sha256_mismatch"))

        # 11. Counterparty role mismatch against expected_counterparty_role
        m11 = copy.deepcopy(base_cert)
        m11["counterparty"]["role"] = "forged_internal_approver"
        mutations.append(("counterparty_role_tampered", m11, "counterparty_role_mismatch"))

        with tempfile.TemporaryDirectory(prefix="sov_mut_") as td:
            tdir = Path(td)
            for label, mutated, expected_reason_prefix in mutations:
                with self.subTest(mutation=label):
                    bpath = tdir / f"{label}.json"
                    bpath.write_text(json.dumps(mutated, indent=2), encoding="utf-8")
                    rc, _, stderr, summary = run_runner(
                        ["--adapter", "eu-cra", "--verify-bundle", str(bpath)]
                    )
                    self.assertEqual(rc, 2, msg=f"{label}: expected exit 2, got {rc}; stderr={stderr}")
                    self.assertEqual(stderr, "")
                    self.assertEqual(validate_json_summary_schema(summary), [])
                    self.assertFalse(summary["all_passed"])
                    self.assertTrue(
                        summary["results"][0]["verify_reason"].startswith(expected_reason_prefix),
                        msg=f"{label}: expected {expected_reason_prefix!r}, got {summary['results'][0]['verify_reason']!r}",
                    )

    def test_adapter_mismatch_and_incomplete_supramolecular_fail_closed(self) -> None:
        # Valid EU CRA bundle verified under mismatched --adapter eu-ai-act
        rc, _, stderr, summary = run_runner(
            [
                "--adapter",
                "eu-ai-act",
                "--verify-bundle",
                str(FIXTURES_DIR / "valid_eu_cra_bundle.json"),
            ]
        )
        self.assertEqual(rc, 2, msg=f"stderr={stderr}")
        self.assertFalse(summary["all_passed"])
        self.assertIn("adapter_mismatch", summary["results"][0]["verify_reason"])

        # Standalone supramolecular master certificate without constituent leaves must fail closed
        supra = json.loads((FIXTURES_DIR / "valid_supramolecular_bundle.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory(prefix="sov_supra_only_") as td:
            only_master = Path(td) / "master_only.json"
            only_master.write_text(json.dumps(supra["certificate"]), encoding="utf-8")
            rc2, _, stderr2, summary2 = run_runner(
                ["--adapter", "supramolecular", "--verify-bundle", str(only_master)]
            )
            self.assertEqual(rc2, 2, msg=f"stderr={stderr2}")
            self.assertFalse(summary2["all_passed"])
            self.assertEqual(
                summary2["results"][0]["verify_reason"],
                "supramolecular_requires_constituent_certificates",
            )

    def test_invalid_cli_and_file_inputs_fail_closed_cleanly(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sov_bad_cli_") as td:
            tdir = Path(td)
            array_file = tdir / "array.json"
            array_file.write_text("[1, 2, 3]", encoding="utf-8")
            corrupt_input = tdir / "corrupt_pkg.json"
            corrupt_input.write_text("{broken json", encoding="utf-8")

            cases = [
                (["--adapter", "unknown-gate"], "BLOCK_UNKNOWN_ADAPTER", "unknown_adapter:"),
                (["--verify-bundle", str(tdir / "missing.json")], "BLOCK_INPUT_ERROR", "input_error:bundle_file_not_found:"),
                (["--adapter", "eu-cra", "--input-file", str(tdir / "missing_pkg.json")], "BLOCK_INPUT_ERROR", "input_error:input_file_not_found:"),
                (["--adapter", "eu-cra", "--input-file", str(corrupt_input)], "BLOCK_INPUT_ERROR", "input_error:malformed_input_json:"),
                (["--adapter", "eu-cra", "--input-file", str(array_file)], "BLOCK_INPUT_ERROR", "input_error:input_json_must_be_object"),
                (["--verify-bundle", str(array_file)], "BLOCK_TAMPERED_OR_INVALID_BUNDLE", "bundle_not_json_object"),
                (
                    [
                        "--adapter",
                        "eu-cra",
                        "--input-file",
                        str(FIXTURES_DIR / "valid_eu_cra_package.json"),
                        "--verify-bundle",
                        str(FIXTURES_DIR / "valid_eu_cra_bundle.json"),
                    ],
                    "BLOCK_INPUT_ERROR",
                    "input_error:mutually_exclusive_input_file_and_verify_bundle",
                ),
            ]
            for cli_args, expected_verdict, expected_reason in cases:
                with self.subTest(args=cli_args):
                    rc, _, stderr, summary = run_runner(cli_args)
                    self.assertEqual(rc, 2, msg=f"args={cli_args}; stderr={stderr}")
                    self.assertEqual(stderr, "")
                    self.assertEqual(validate_json_summary_schema(summary), [])
                    self.assertFalse(summary["all_passed"])
                    self.assertEqual(summary["verdict"], expected_verdict)
                    self.assertTrue(summary["results"][0]["verify_reason"].startswith(expected_reason))

    def test_noncompliant_packages_fail_closed_across_all_8_statutory_adapters(self) -> None:
        fail_packages = [
            ("eu-cra", build_sample_cra_package(fail_mode="unpatched_kev")),
            ("eu-ai-act", build_sample_ai_act_package(fail_mode="art5_prohibited")),
            ("eu-dora", build_sample_dora_package(fail_mode="bad_lei_checksum")),
            ("eu-nis2", build_sample_nis2_package(fail_mode="early_warning_24h_breach")),
            ("sec-cyber-8k", build_sample_sec_8k_package(fail_mode="late_filing")),
            ("eu-cbam", build_sample_cbam_package(fail_mode="surrender_shortfall")),
            ("48e-macr", build_sample_macr_package(fail_mode="cliff_breach")),
            ("eu-ppwr", build_sample_ppwr_package(fail_mode="formulation_drift")),
        ]
        with tempfile.TemporaryDirectory(prefix="sov_noncomp_") as td:
            tdir = Path(td)
            for adapter, pkg in fail_packages:
                with self.subTest(adapter=adapter):
                    pkg_path = tdir / f"bad_{adapter}.json"
                    pkg_path.write_text(json.dumps(pkg, indent=2), encoding="utf-8")
                    sarif_path = tdir / f"bad_{adapter}.sarif.json"
                    rc, _, stderr, summary = run_runner(
                        [
                            "--adapter",
                            adapter,
                            "--input-file",
                            str(pkg_path),
                            "--sarif-file",
                            str(sarif_path),
                        ]
                    )
                    self.assertEqual(rc, 2, msg=f"{adapter}: expected exit 2; stderr={stderr}")
                    self.assertEqual(stderr, "")
                    self.assertEqual(validate_json_summary_schema(summary), [])
                    self.assertFalse(summary["all_passed"])
                    res = summary["results"][0]
                    self.assertFalse(res["passed"])
                    self.assertEqual(res["payload_sha256"], "")  # fail-closed: unsealed!
                    self.assertGreaterEqual(len(res["blockers"]), 1)

                    sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
                    self.assertEqual(validate_sarif_schema(sarif_doc), [])
                    self.assertEqual(len(sarif_doc["runs"][0]["results"]), len(res["blockers"]))

    def test_static_noncompliant_fixtures_and_advisory_fail_on_block_false(self) -> None:
        # Default fail-on-block=true exits 2 and emits multiple blockers in SARIF
        cra_bad = FIXTURES_DIR / "noncompliant_eu_cra_package.json"
        ai_bad = FIXTURES_DIR / "noncompliant_eu_ai_act_package.json"
        for adapter, path in [("eu-cra", cra_bad), ("eu-ai-act", ai_bad)]:
            with self.subTest(adapter=adapter, mode="blocking"):
                rc, _, stderr, summary = run_runner(["--adapter", adapter, "--input-file", str(path)])
                self.assertEqual(rc, 2, msg=f"stderr={stderr}")
                self.assertFalse(summary["all_passed"])
                self.assertGreaterEqual(len(summary["results"][0]["blockers"]), 2)

        # Advisory fail-on-block=false exits 0 for statutory blocker while still reporting passed=false
        with tempfile.TemporaryDirectory(prefix="sov_adv_") as td:
            sarif_path = Path(td) / "advisory.sarif.json"
            gh_out = Path(td) / "github_output.txt"
            rc, _, stderr, summary = run_runner(
                [
                    "--adapter",
                    "eu-cra",
                    "--input-file",
                    str(cra_bad),
                    "--sarif-file",
                    str(sarif_path),
                    "--fail-on-block",
                    "false",
                ],
                env={"GITHUB_OUTPUT": str(gh_out)},
            )
            self.assertEqual(rc, 0, msg=f"stderr={stderr}")
            self.assertFalse(summary["all_passed"])
            self.assertEqual(summary["exit_code"], 0)
            outputs = parse_github_output(gh_out)
            self.assertEqual(outputs["passed"], "false")
            sarif_doc = json.loads(sarif_path.read_text(encoding="utf-8"))
            self.assertEqual(validate_sarif_schema(sarif_doc), [])
            self.assertGreaterEqual(len(sarif_doc["runs"][0]["results"]), 2)


if __name__ == "__main__":
    unittest.main()
