#!/usr/bin/env python3
"""Zero-dependency CI/CD runner for pjrpjr/sovereign-verify-action & pre-commit."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
from typing import Any, Dict, List

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from adapters.datadog_deterrent import translate_monitors_and_dashboards, build_deterrent_dossier
from adapters.eu_ai_act_annex_iv import build_sample_ai_act_package, seal_ai_act_attestation, verify_ai_act_bundle
from adapters.eu_cbam_surrender_seal import build_sample_cbam_package, seal_cbam_attestation, verify_cbam_bundle
from adapters.eu_cra_sbom_seal import build_sample_cra_package, seal_cra_attestation, verify_cra_bundle
from adapters.eu_dora_ict_roi import build_sample_dora_package, seal_dora_attestation, verify_dora_bundle
from adapters.eu_nis2_incident_seal import build_sample_nis2_package, seal_nis2_attestation, verify_nis2_bundle
from adapters.eu_ppwr_pfas_doc import build_sample_ppwr_package, seal_ppwr_attestation, verify_ppwr_bundle
from adapters.nsa_idr_packer import audit_safe_harbor, build_demo_edi_bundle, build_rcm_audit_dossier, correlate_837_835, deidentify_edi_pair, pack_idr_batches, parse_x12_835, parse_x12_837p
from adapters.pfe_macr_48e_seal import build_sample_macr_package, seal_macr_attestation, verify_macr_bundle
from adapters.sec_cyber_8k_seal import build_sample_sec_8k_package, seal_sec_8k_attestation, verify_sec_8k_bundle

SINGLE_ADAPTERS = [
    "eu-ai-act", "eu-dora", "eu-cbam", "eu-cra", "eu-nis2",
    "sec-cyber-8k", "48e-macr", "eu-ppwr", "dd2vm", "nsa-idr",
]


def run_one(adapter: str, custom_pkg: Dict[str, Any] | None, kroot: Path) -> Dict[str, Any]:
    if adapter == "eu-ai-act":
        pkg = custom_pkg or build_sample_ai_act_package()
        r = seal_ai_act_attestation(pkg, provider_key_dir=kroot / "aia_p", assessor_key_dir=kroot / "aia_a", deterministic_tsq=True)
        ok = bool(r["ai_act_pass"]) and (r["certificate"] is not None) and verify_ai_act_bundle(r["certificate"])[0]
        return {"adapter": adapter, "passed": ok, "verdict": r["verdict"], "merkle_root": r["evaluation"]["payload"]["annex_iv_merkle_root"], "payload_sha256": (r["certificate"] or {}).get("payload_sha256", ""), "blockers": r["evaluation"]["blockers"]}
    if adapter == "eu-dora":
        pkg = custom_pkg or build_sample_dora_package()
        r = seal_dora_attestation(pkg, entity_key_dir=kroot / "dora_e", auditor_key_dir=kroot / "dora_a", deterministic_tsq=True)
        ok = bool(r["dora_pass"]) and (r["certificate"] is not None) and verify_dora_bundle(r["certificate"])[0]
        return {"adapter": adapter, "passed": ok, "verdict": r["verdict"], "merkle_root": r["evaluation"]["payload"]["roi_merkle_root"], "payload_sha256": (r["certificate"] or {}).get("payload_sha256", ""), "blockers": r["evaluation"]["blockers"]}
    if adapter == "eu-cbam":
        pkg = custom_pkg or build_sample_cbam_package()
        r = seal_cbam_attestation(pkg, operator_key_dir=kroot / "cbam_o", verifier_key_dir=kroot / "cbam_v", deterministic_tsq=True)
        ok = bool(r["cbam_pass"]) and (r["certificate"] is not None) and verify_cbam_bundle(r["certificate"])[0]
        return {"adapter": adapter, "passed": ok, "verdict": r["verdict"], "merkle_root": r["evaluation"]["payload"]["emissions_bom_merkle_root"], "payload_sha256": (r["certificate"] or {}).get("payload_sha256", ""), "blockers": r["evaluation"]["blockers"]}
    if adapter == "eu-cra":
        pkg = custom_pkg or build_sample_cra_package()
        r = seal_cra_attestation(pkg, manufacturer_key_dir=kroot / "cra_m", assessor_key_dir=kroot / "cra_a", deterministic_tsq=True)
        ok = bool(r["cra_pass"]) and (r["certificate"] is not None) and verify_cra_bundle(r["certificate"])[0]
        return {"adapter": adapter, "passed": ok, "verdict": r["verdict"], "merkle_root": r["evaluation"]["payload"]["sbom_merkle_root"], "payload_sha256": (r["certificate"] or {}).get("payload_sha256", ""), "blockers": r["evaluation"]["blockers"]}
    if adapter == "eu-nis2":
        pkg = custom_pkg or build_sample_nis2_package()
        r = seal_nis2_attestation(pkg, ciso_key_dir=kroot / "nis2_c", responder_key_dir=kroot / "nis2_r", deterministic_tsq=True)
        ok = bool(r["nis2_pass"]) and (r["certificate"] is not None) and verify_nis2_bundle(r["certificate"])[0]
        return {"adapter": adapter, "passed": ok, "verdict": r["verdict"], "merkle_root": r["evaluation"]["payload"]["ioc_merkle_root"], "payload_sha256": (r["certificate"] or {}).get("payload_sha256", ""), "blockers": r["evaluation"]["blockers"]}
    if adapter == "sec-cyber-8k":
        pkg = custom_pkg or build_sample_sec_8k_package()
        r = seal_sec_8k_attestation(pkg, committee_key_dir=kroot / "sec_c", counsel_key_dir=kroot / "sec_l", deterministic_tsq=True)
        ok = bool(r["sec_8k_pass"]) and (r["certificate"] is not None) and verify_sec_8k_bundle(r["certificate"])[0]
        return {"adapter": adapter, "passed": ok, "verdict": r["verdict"], "merkle_root": r["evaluation"]["payload"]["evidence_merkle_root"], "payload_sha256": (r["certificate"] or {}).get("payload_sha256", ""), "blockers": r["evaluation"]["blockers"]}
    if adapter == "48e-macr":
        pkg = custom_pkg or build_sample_macr_package()
        r = seal_macr_attestation(pkg, supplier_key_dir=kroot / "m48_s", ie_cpa_key_dir=kroot / "m48_i", deterministic_tsq=True)
        ok = bool(r["macr_pass"]) and (r["certificate"] is not None) and verify_macr_bundle(r["certificate"])[0]
        return {"adapter": adapter, "passed": ok, "verdict": r["verdict"], "merkle_root": r["evaluation"]["payload"]["external_cbp_and_invoice_merkle_root"], "payload_sha256": (r["certificate"] or {}).get("payload_sha256", ""), "blockers": r["evaluation"]["blockers"]}
    if adapter == "eu-ppwr":
        pkg = custom_pkg or build_sample_ppwr_package()
        r = seal_ppwr_attestation(pkg, lab_key_dir=kroot / "ppwr_l", manufacturer_key_dir=kroot / "ppwr_m", deterministic_tsq=True)
        ok = bool(r["ppwr_doc_gate_pass"]) and (r["certificate"] is not None) and verify_ppwr_bundle(r["certificate"])[0]
        return {"adapter": adapter, "passed": ok, "verdict": r["verdict"], "merkle_root": r["evaluation"]["payload"]["tested_bom_merkle_root"], "payload_sha256": (r["certificate"] or {}).get("payload_sha256", ""), "blockers": r["evaluation"]["blockers"]}
    if adapter == "dd2vm":
        monitors = (custom_pkg or {}).get("monitors") or [{"id": 1, "name": "Prod CPU", "query": "avg(last_5m):avg:system.cpu.user{env:prod} by {host} > 85"}]
        tr = translate_monitors_and_dashboards(monitors, [])
        d = build_deterrent_dossier("CI-Check", 300000.0, 0.65, tr, 100.0, key_dir=kroot / "dd")
        return {"adapter": adapter, "passed": bool(d["verified"]), "verdict": "PASS_DD2VM_COMPILED_SIGNED", "merkle_root": d["cert"]["payload_sha256"], "payload_sha256": d["cert"]["payload_sha256"], "blockers": []}
    if adapter == "nsa-idr":
        r837, r835, ov, unpaid = build_demo_edi_bundle()
        s837, s835 = deidentify_edi_pair(r837, r835)
        aud = audit_safe_harbor(s837.deidentified_edi + chr(10) + s835.deidentified_edi)
        corr = correlate_837_835(parse_x12_837p(s837.deidentified_edi), parse_x12_835(s835.deidentified_edi), plan_funding_overrides=ov)
        summ = pack_idr_batches(corr)
        d = build_rcm_audit_dossier(summ, safe_harbor_audit=aud, unpaid_awards=unpaid, key_dir=kroot / "nsa")
        return {"adapter": adapter, "passed": bool(d["verified"]) and aud.passed, "verdict": "PASS_NSA_IDR_SAFE_HARBOR_SIGNED", "merkle_root": d["cert"]["payload_sha256"], "payload_sha256": d["cert"]["payload_sha256"], "blockers": []}
    raise ValueError(f"Unknown adapter: {adapter}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--adapter", default=os.environ.get("SOV_ADAPTER", "all-demo"))
    parser.add_argument("--input-file", default=os.environ.get("SOV_INPUT_FILE", ""))
    args = parser.parse_args()

    adapter = args.adapter.strip().lower()
    fail_on_block = os.environ.get("SOV_FAIL_ON_BLOCK", "true").lower() != "false"
    write_summary = os.environ.get("SOV_WRITE_SUMMARY", "true").lower() != "false"
    custom_pkg = json.loads(Path(args.input_file).read_text(encoding="utf-8")) if args.input_file.strip() else None

    targets = SINGLE_ADAPTERS if adapter == "all-demo" else [adapter]
    results: List[Dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="sov_ci_") as td:
        kroot = Path(td)
        for t in targets:
            results.append(run_one(t, custom_pkg if len(targets) == 1 else None, kroot))

    all_passed = all(r["passed"] for r in results)
    verdict = results[0]["verdict"] if len(results) == 1 else (f"PASS_ALL_{len(results)}_ADAPTERS" if all_passed else "BLOCK_CI_COMPLIANCE_GATE")
    mroot = results[0]["merkle_root"] if len(results) == 1 else results[-1]["merkle_root"]
    psha = results[0]["payload_sha256"] if len(results) == 1 else results[-1]["payload_sha256"]

    gh_out = os.environ.get("GITHUB_OUTPUT", "").strip()
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as fh:
            fh.write(f"passed={'true' if all_passed else 'false'}\n")
            fh.write(f"verdict={verdict}\n")
            fh.write(f"merkle_root={mroot}\n")
            fh.write(f"payload_sha256={psha}\n")

    gh_sum = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if write_summary and gh_sum:
        lines = [
            "### Sovereign Compliance & FinOps Gate (`pjrpjr/sovereign-verify-action`)",
            "| Adapter | Status | Verdict | Merkle / Payload SHA-256 |",
            "| :--- | :---: | :--- | :--- |",
        ]
        for r in results:
            icon = "PASS" if r["passed"] else "BLOCK"
            lines.append(f"| `{r['adapter']}` | **{icon}** | `{r['verdict']}` | `{r['merkle_root'][:16]}...` |")
        lines.append("")
        lines.append("> Zero external `pip` dependencies · Bilateral Ed25519 + RFC 3161 TSA · [Interactive Verifier](https://pjrpjr.github.io/) · [14-Tool MCP Server](https://github.com/pjrpjr/sovereign-verify-mcp) · [Live Base USDC x402 API](https://store-v2.206.189.67.53.sslip.io/x402/info)")
        with open(gh_sum, "a", encoding="utf-8") as fh:
            fh.write(chr(10).join(lines) + chr(10))

    print(json.dumps({"all_passed": all_passed, "verdict": verdict, "results": results}, indent=2))
    return 0 if (all_passed or not fail_on_block) else 2


if __name__ == "__main__":
    sys.exit(main())
