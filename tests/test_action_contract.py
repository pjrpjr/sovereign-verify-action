"""Contract tests for action.yml inputs/outputs/composite step and .pre-commit-hooks.yaml."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile
import unittest

from sovereign_action_runner import SINGLE_ADAPTERS
from sovereign_core.sarif import validate_json_summary_schema, validate_sarif_schema
from tests._helpers import (
    ACTION_YML_PATH,
    FIXTURES_DIR,
    PRECOMMIT_YML_PATH,
    REPO_ROOT,
    RUNNER_PATH,
    parse_github_output,
    parse_simple_yaml,
)


class TestActionContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.action = parse_simple_yaml(ACTION_YML_PATH.read_text(encoding="utf-8"))
        cls.runner_src = RUNNER_PATH.read_text(encoding="utf-8")

    def test_action_metadata_and_branding(self) -> None:
        self.assertIsInstance(self.action["name"], str)
        self.assertTrue(self.action["name"].strip())
        self.assertIsInstance(self.action["description"], str)
        self.assertTrue(self.action["description"].strip())
        self.assertEqual(self.action["author"], "pjrpjr")
        self.assertEqual(self.action["branding"]["icon"], "shield")
        self.assertEqual(self.action["branding"]["color"], "blue")

    def test_action_inputs_contract_and_env_wiring(self) -> None:
        inputs = self.action["inputs"]
        expected_inputs = {
            "adapter": "all-demo",
            "input-file": "",
            "verify-bundle": "",
            "fail-on-block": "true",
            "write-summary": "true",
            "sarif-file": "",
            "summary-json-file": "",
        }
        self.assertEqual(set(inputs.keys()), set(expected_inputs.keys()))

        for name, expected_default in expected_inputs.items():
            spec = inputs[name]
            self.assertIsInstance(spec["description"], str)
            self.assertTrue(spec["description"].strip(), msg=f"empty description for input {name}")
            self.assertIs(spec["required"], False, msg=f"input {name} must default to optional")
            self.assertEqual(spec["default"], expected_default)

        # Adapter description must enumerate every adapter in SINGLE_ADAPTERS + all-demo
        adapter_desc = inputs["adapter"]["description"]
        declared_adapters = [tok.strip() for tok in adapter_desc.split(":", 1)[1].split("|")]
        self.assertEqual(declared_adapters, SINGLE_ADAPTERS + ["all-demo"])

        # Composite step env mapping must wire every input 1-to-1 to a runner-consumed SOV_* var
        runs = self.action["runs"]
        self.assertEqual(runs["using"], "composite")
        steps = runs["steps"]
        self.assertEqual(len(steps), 1)
        step = steps[0]
        self.assertEqual(step["id"], "run")
        self.assertEqual(step["shell"], "bash")
        self.assertIn("python3 -W error::ResourceWarning", step["run"])
        self.assertIn("${{ github.action_path }}/sovereign_action_runner.py", step["run"])

        env_map = step["env"]
        wired_inputs: set[str] = set()
        for env_key, env_expr in env_map.items():
            self.assertTrue(env_key.startswith("SOV_"), msg=f"Unexpected env var {env_key}")
            m = re.fullmatch(r"\$\{\{\s*inputs\.([a-z0-9-]+)\s*\}\}", env_expr)
            self.assertIsNotNone(m, msg=f"Invalid input expression for {env_key}: {env_expr}")
            wired_inputs.add(m.group(1))
            self.assertIn(
                f'"{env_key}"',
                self.runner_src,
                msg=f"action.yml sets {env_key}, which is not read in sovereign_action_runner.py",
            )
        self.assertEqual(wired_inputs, set(inputs.keys()))

    def test_action_outputs_contract_matches_step_outputs(self) -> None:
        outputs = self.action["outputs"]
        expected_outputs = {
            "passed",
            "verdict",
            "merkle_root",
            "payload_sha256",
            "sarif_file",
            "summary_json_file",
        }
        self.assertEqual(set(outputs.keys()), expected_outputs)
        for name in expected_outputs:
            spec = outputs[name]
            self.assertIsInstance(spec["description"], str)
            self.assertTrue(spec["description"].strip())
            self.assertEqual(spec["value"], f"${{{{ steps.run.outputs.{name} }}}}")

    def _run_composite_step(
        self,
        input_overrides: dict[str, str],
        *,
        gh_output: Path,
        gh_summary: Path,
    ) -> subprocess.CompletedProcess[str]:
        step = self.action["runs"]["steps"][0]
        effective_inputs = {k: str(v["default"]) for k, v in self.action["inputs"].items()}
        effective_inputs.update(input_overrides)

        env = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("SOV_") and k not in ("GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY")
        }
        for env_key, expr in step["env"].items():
            m = re.fullmatch(r"\$\{\{\s*inputs\.([a-z0-9-]+)\s*\}\}", expr)
            assert m is not None
            env[env_key] = effective_inputs[m.group(1)]
        env["GITHUB_OUTPUT"] = str(gh_output)
        env["GITHUB_STEP_SUMMARY"] = str(gh_summary)

        cmd = step["run"].replace("${{ github.action_path }}", str(REPO_ROOT))
        return subprocess.run(
            ["bash", "-euo", "pipefail", "-c", cmd],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_composite_step_execution_defaults_valid_and_tampered(self) -> None:
        declared_output_keys = set(self.action["outputs"].keys())

        with tempfile.TemporaryDirectory(prefix="sov_action_e2e_") as td:
            tdir = Path(td)

            # 1. Default inputs (`all-demo`)
            out1 = tdir / "out1.txt"
            sum1 = tdir / "sum1.md"
            p1 = self._run_composite_step({}, gh_output=out1, gh_summary=sum1)
            self.assertEqual(p1.returncode, 0, msg=f"stderr={p1.stderr}")
            self.assertEqual(p1.stderr, "")
            kv1 = parse_github_output(out1)
            self.assertEqual(set(kv1.keys()), declared_output_keys)
            self.assertEqual(kv1["passed"], "true")
            self.assertEqual(kv1["verdict"], "PASS_ALL_10_ADAPTERS")
            self.assertEqual(len(kv1["merkle_root"]), 64)
            self.assertEqual(len(kv1["payload_sha256"]), 64)
            self.assertEqual(kv1["sarif_file"], "")
            self.assertEqual(kv1["summary_json_file"], "")
            sum1_text = sum1.read_text(encoding="utf-8")
            for adapter in SINGLE_ADAPTERS:
                self.assertIn(f"`{adapter}`", sum1_text)

            # 2. Valid bundle + SARIF + JSON summary via action.yml env inputs
            out2 = tdir / "out2.txt"
            sum2 = tdir / "sum2.md"
            sarif2 = tdir / "valid.sarif.json"
            sjson2 = tdir / "valid.summary.json"
            p2 = self._run_composite_step(
                {
                    "adapter": "eu-cra",
                    "verify-bundle": str(FIXTURES_DIR / "valid_eu_cra_bundle.json"),
                    "sarif-file": str(sarif2),
                    "summary-json-file": str(sjson2),
                },
                gh_output=out2,
                gh_summary=sum2,
            )
            self.assertEqual(p2.returncode, 0, msg=f"stderr={p2.stderr}")
            kv2 = parse_github_output(out2)
            self.assertEqual(set(kv2.keys()), declared_output_keys)
            self.assertEqual(kv2["passed"], "true")
            self.assertEqual(kv2["sarif_file"], str(sarif2))
            self.assertEqual(kv2["summary_json_file"], str(sjson2))
            self.assertEqual(validate_sarif_schema(json.loads(sarif2.read_text(encoding="utf-8"))), [])
            self.assertEqual(validate_json_summary_schema(json.loads(sjson2.read_text(encoding="utf-8"))), [])

            # 3. Tampered bundle via action.yml composite step -> fail-closed exit 2 + outputs still emitted
            out3 = tdir / "out3.txt"
            sum3 = tdir / "sum3.md"
            sarif3 = tdir / "tampered.sarif.json"
            sjson3 = tdir / "tampered.summary.json"
            p3 = self._run_composite_step(
                {
                    "adapter": "eu-ai-act",
                    "verify-bundle": str(FIXTURES_DIR / "tampered_signature_eu_ai_act_bundle.json"),
                    "sarif-file": str(sarif3),
                    "summary-json-file": str(sjson3),
                },
                gh_output=out3,
                gh_summary=sum3,
            )
            self.assertEqual(p3.returncode, 2, msg=f"stderr={p3.stderr}")
            kv3 = parse_github_output(out3)
            self.assertEqual(set(kv3.keys()), declared_output_keys)
            self.assertEqual(kv3["passed"], "false")
            self.assertEqual(kv3["verdict"], "BLOCK_TAMPERED_OR_INVALID_BUNDLE")
            sarif3_doc = json.loads(sarif3.read_text(encoding="utf-8"))
            self.assertEqual(validate_sarif_schema(sarif3_doc), [])
            self.assertEqual(len(sarif3_doc["runs"][0]["results"]), 1)

            # 4. write-summary: "false" suppresses GITHUB_STEP_SUMMARY creation
            out4 = tdir / "out4.txt"
            sum4 = tdir / "sum4.md"
            p4 = self._run_composite_step(
                {"adapter": "eu-cra", "write-summary": "false"},
                gh_output=out4,
                gh_summary=sum4,
            )
            self.assertEqual(p4.returncode, 0, msg=f"stderr={p4.stderr}")
            self.assertFalse(sum4.exists())

    def test_pre_commit_hooks_contract_and_execution(self) -> None:
        hooks = parse_simple_yaml(PRECOMMIT_YML_PATH.read_text(encoding="utf-8"))
        self.assertIsInstance(hooks, list)
        self.assertGreaterEqual(len(hooks), 3)

        seen_ids: set[str] = set()
        for hook in hooks:
            hid = hook["id"]
            self.assertNotIn(hid, seen_ids)
            seen_ids.add(hid)
            self.assertEqual(hook["language"], "python")
            self.assertIs(hook["pass_filenames"], False)
            self.assertTrue(hook["name"].strip())
            self.assertTrue(hook["description"].strip())

            tokens = shlex.split(hook["entry"])
            self.assertEqual(tokens[0], "python3")
            self.assertEqual(tokens[1], "sovereign_action_runner.py")
            self.assertEqual(tokens[2], "--adapter")
            self.assertIn(tokens[3], SINGLE_ADAPTERS)

            proc = subprocess.run(
                tokens,
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"hook {hid} failed: {proc.stderr}")
            parsed = json.loads(proc.stdout)
            self.assertTrue(parsed["all_passed"])
            self.assertEqual(validate_json_summary_schema(parsed), [])


if __name__ == "__main__":
    unittest.main()
