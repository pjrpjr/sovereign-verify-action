#!/usr/bin/env python3
"""Zero-dependency CI/CD runner for pjrpjr/sovereign-verify-action & pre-commit."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any, Dict, List, Mapping, Sequence

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from adapters.datadog_deterrent import build_deterrent_dossier, translate_monitors_and_dashboards
from adapters.eu_ai_act_annex_iv import build_sample_ai_act_package, seal_ai_act_attestation, verify_ai_act_bundle
from adapters.eu_cbam_surrender_seal import build_sample_cbam_package, seal_cbam_attestation, verify_cbam_bundle
from adapters.eu_cra_sbom_seal import build_sample_cra_package, seal_cra_attestation, verify_cra_bundle
from adapters.eu_dora_ict_roi import build_sample_dora_package, seal_dora_attestation, verify_dora_bundle
from adapters.eu_nis2_incident_seal import build_sample_nis2_package, seal_nis2_attestation, verify_nis2_bundle
from adapters.eu_ppwr_pfas_doc import build_sample_ppwr_package, seal_ppwr_attestation, verify_ppwr_bundle
from adapters.nsa_idr_packer import (
    audit_safe_harbor,
    build_demo_edi_bundle,
    build_rcm_audit_dossier,
    correlate_837_835,
    deidentify_edi_pair,
    pack_idr_batches,
    parse_x12_835,
    parse_x12_837p,
)
from adapters.pfe_macr_48e_seal import build_sample_macr_package, seal_macr_attestation, verify_macr_bundle
from adapters.sec_cyber_8k_seal import build_sample_sec_8k_package, seal_sec_8k_attestation, verify_sec_8k_bundle
from sovereign_core.attest import verify_attestation
from sovereign_core.cosign import COSIGN_SCHEMA, verify_cosigned_attestation
from sovereign_core.sarif import build_json_summary, build_sarif_report
from sovereign_core.supramolecular import SUPRAMOLECULAR_SCHEMA, verify_supramolecular_chain

SINGLE_ADAPTERS = [
    "eu-ai-act", "eu-dora", "eu-cbam", "eu-cra", "eu-nis2",
    "sec-cyber-8k", "48e-macr", "eu-ppwr", "dd2vm", "nsa-idr",
]

INTERNAL_TO_CLI_ADAPTER: dict[str, str] = {
    "eu_ai_act_annex_iv": "eu-ai-act",
    "eu_dora_ict_roi": "eu-dora",
    "eu_cbam_surrender_seal": "eu-cbam",
    "eu_cra_sbom_seal": "eu-cra",
    "eu_nis2_incident_seal": "eu-nis2",
    "sec_cyber_8k_seal": "sec-cyber-8k",
    "pfe_macr_48e_seal": "48e-macr",
    "eu_ppwr_pfas_doc": "eu-ppwr",
    "datadog_deterrent": "dd2vm",
    "nsa_idr_packer": "nsa-idr",
    "supramolecular_proof_chain": "supramolecular",
}

CLI_TO_INTERNAL_ADAPTER: dict[str, str] = {v: k for k, v in INTERNAL_TO_CLI_ADAPTER.items()}

BILATERAL_VERIFIERS = {
    "eu_ai_act_annex_iv": (verify_ai_act_bundle, "annex_iv_merkle_root"),
    "eu_dora_ict_roi": (verify_dora_bundle, "roi_merkle_root"),
    "eu_cbam_surrender_seal": (verify_cbam_bundle, "emissions_bom_merkle_root"),
    "eu_cra_sbom_seal": (verify_cra_bundle, "sbom_merkle_root"),
    "eu_nis2_incident_seal": (verify_nis2_bundle, "ioc_merkle_root"),
    "sec_cyber_8k_seal": (verify_sec_8k_bundle, "evidence_merkle_root"),
    "pfe_macr_48e_seal": (verify_macr_bundle, "external_cbp_and_invoice_merkle_root"),
    "eu_ppwr_pfas_doc": (verify_ppwr_bundle, "tested_bom_merkle_root"),
}

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _safe_hex64(val: Any) -> str:
    text = str(val or "").strip().lower()
    return text if _HEX64_RE.match(text) else ""


def _sanitize_gh_output(val: Any) -> str:
    return str(val or "").replace("\r", " ").replace("\n", " ").strip()


def _parse_bool_flag(raw: str | None, default: bool = True) -> bool:
    if raw is None or not str(raw).strip():
        return default
    return str(raw).strip().lower() not in ("false", "0", "no", "off")


def _run_one_internal(adapter: str, custom_pkg: Dict[str, Any] | None, kroot: Path) -> tuple[Dict[str, Any], Dict[str, Any] | None]:
    if adapter == "eu-ai-act":
        pkg = custom_pkg if custom_pkg is not None else build_sample_ai_act_package()
        r = seal_ai_act_attestation(pkg, provider_key_dir=kroot / "aia_p", assessor_key_dir=kroot / "aia_a", deterministic_tsq=True)
        cert = r["certificate"]
        v_ok, v_reason = verify_ai_act_bundle(cert) if cert is not None else (False, "UNSEALED_BLOCKED")
        ok = bool(r["ai_act_pass"]) and (cert is not None) and v_ok
        return (
            {
                "adapter": adapter,
                "passed": ok,
                "verdict": r["verdict"],
                "merkle_root": _safe_hex64(r["evaluation"]["payload"].get("annex_iv_merkle_root")),
                "payload_sha256": _safe_hex64((cert or {}).get("payload_sha256")),
                "blockers": list(r["evaluation"]["blockers"]),
                "cert_id": str((cert or {}).get("cert_id", "")),
                "verify_reason": v_reason,
                "schema": str((cert or {}).get("schema", "")),
            },
            cert,
        )
    if adapter == "eu-dora":
        pkg = custom_pkg if custom_pkg is not None else build_sample_dora_package()
        r = seal_dora_attestation(pkg, entity_key_dir=kroot / "dora_e", auditor_key_dir=kroot / "dora_a", deterministic_tsq=True)
        cert = r["certificate"]
        v_ok, v_reason = verify_dora_bundle(cert) if cert is not None else (False, "UNSEALED_BLOCKED")
        ok = bool(r["dora_pass"]) and (cert is not None) and v_ok
        return (
            {
                "adapter": adapter,
                "passed": ok,
                "verdict": r["verdict"],
                "merkle_root": _safe_hex64(r["evaluation"]["payload"].get("roi_merkle_root")),
                "payload_sha256": _safe_hex64((cert or {}).get("payload_sha256")),
                "blockers": list(r["evaluation"]["blockers"]),
                "cert_id": str((cert or {}).get("cert_id", "")),
                "verify_reason": v_reason,
                "schema": str((cert or {}).get("schema", "")),
            },
            cert,
        )
    if adapter == "eu-cbam":
        pkg = custom_pkg if custom_pkg is not None else build_sample_cbam_package()
        r = seal_cbam_attestation(pkg, operator_key_dir=kroot / "cbam_o", verifier_key_dir=kroot / "cbam_v", deterministic_tsq=True)
        cert = r["certificate"]
        v_ok, v_reason = verify_cbam_bundle(cert) if cert is not None else (False, "UNSEALED_BLOCKED")
        ok = bool(r["cbam_pass"]) and (cert is not None) and v_ok
        return (
            {
                "adapter": adapter,
                "passed": ok,
                "verdict": r["verdict"],
                "merkle_root": _safe_hex64(r["evaluation"]["payload"].get("emissions_bom_merkle_root")),
                "payload_sha256": _safe_hex64((cert or {}).get("payload_sha256")),
                "blockers": list(r["evaluation"]["blockers"]),
                "cert_id": str((cert or {}).get("cert_id", "")),
                "verify_reason": v_reason,
                "schema": str((cert or {}).get("schema", "")),
            },
            cert,
        )
    if adapter == "eu-cra":
        pkg = custom_pkg if custom_pkg is not None else build_sample_cra_package()
        r = seal_cra_attestation(pkg, manufacturer_key_dir=kroot / "cra_m", assessor_key_dir=kroot / "cra_a", deterministic_tsq=True)
        cert = r["certificate"]
        v_ok, v_reason = verify_cra_bundle(cert) if cert is not None else (False, "UNSEALED_BLOCKED")
        ok = bool(r["cra_pass"]) and (cert is not None) and v_ok
        return (
            {
                "adapter": adapter,
                "passed": ok,
                "verdict": r["verdict"],
                "merkle_root": _safe_hex64(r["evaluation"]["payload"].get("sbom_merkle_root")),
                "payload_sha256": _safe_hex64((cert or {}).get("payload_sha256")),
                "blockers": list(r["evaluation"]["blockers"]),
                "cert_id": str((cert or {}).get("cert_id", "")),
                "verify_reason": v_reason,
                "schema": str((cert or {}).get("schema", "")),
            },
            cert,
        )
    if adapter == "eu-nis2":
        pkg = custom_pkg if custom_pkg is not None else build_sample_nis2_package()
        r = seal_nis2_attestation(pkg, ciso_key_dir=kroot / "nis2_c", responder_key_dir=kroot / "nis2_r", deterministic_tsq=True)
        cert = r["certificate"]
        v_ok, v_reason = verify_nis2_bundle(cert) if cert is not None else (False, "UNSEALED_BLOCKED")
        ok = bool(r["nis2_pass"]) and (cert is not None) and v_ok
        return (
            {
                "adapter": adapter,
                "passed": ok,
                "verdict": r["verdict"],
                "merkle_root": _safe_hex64(r["evaluation"]["payload"].get("ioc_merkle_root")),
                "payload_sha256": _safe_hex64((cert or {}).get("payload_sha256")),
                "blockers": list(r["evaluation"]["blockers"]),
                "cert_id": str((cert or {}).get("cert_id", "")),
                "verify_reason": v_reason,
                "schema": str((cert or {}).get("schema", "")),
            },
            cert,
        )
    if adapter == "sec-cyber-8k":
        pkg = custom_pkg if custom_pkg is not None else build_sample_sec_8k_package()
        r = seal_sec_8k_attestation(pkg, committee_key_dir=kroot / "sec_c", counsel_key_dir=kroot / "sec_l", deterministic_tsq=True)
        cert = r["certificate"]
        v_ok, v_reason = verify_sec_8k_bundle(cert) if cert is not None else (False, "UNSEALED_BLOCKED")
        ok = bool(r["sec_8k_pass"]) and (cert is not None) and v_ok
        return (
            {
                "adapter": adapter,
                "passed": ok,
                "verdict": r["verdict"],
                "merkle_root": _safe_hex64(r["evaluation"]["payload"].get("evidence_merkle_root")),
                "payload_sha256": _safe_hex64((cert or {}).get("payload_sha256")),
                "blockers": list(r["evaluation"]["blockers"]),
                "cert_id": str((cert or {}).get("cert_id", "")),
                "verify_reason": v_reason,
                "schema": str((cert or {}).get("schema", "")),
            },
            cert,
        )
    if adapter == "48e-macr":
        pkg = custom_pkg if custom_pkg is not None else build_sample_macr_package()
        r = seal_macr_attestation(pkg, supplier_key_dir=kroot / "m48_s", ie_cpa_key_dir=kroot / "m48_i", deterministic_tsq=True)
        cert = r["certificate"]
        v_ok, v_reason = verify_macr_bundle(cert) if cert is not None else (False, "UNSEALED_BLOCKED")
        ok = bool(r["macr_pass"]) and (cert is not None) and v_ok
        return (
            {
                "adapter": adapter,
                "passed": ok,
                "verdict": r["verdict"],
                "merkle_root": _safe_hex64(r["evaluation"]["payload"].get("external_cbp_and_invoice_merkle_root")),
                "payload_sha256": _safe_hex64((cert or {}).get("payload_sha256")),
                "blockers": list(r["evaluation"]["blockers"]),
                "cert_id": str((cert or {}).get("cert_id", "")),
                "verify_reason": v_reason,
                "schema": str((cert or {}).get("schema", "")),
            },
            cert,
        )
    if adapter == "eu-ppwr":
        pkg = custom_pkg if custom_pkg is not None else build_sample_ppwr_package()
        r = seal_ppwr_attestation(pkg, lab_key_dir=kroot / "ppwr_l", manufacturer_key_dir=kroot / "ppwr_m", deterministic_tsq=True)
        cert = r["certificate"]
        v_ok, v_reason = verify_ppwr_bundle(cert) if cert is not None else (False, "UNSEALED_BLOCKED")
        ok = bool(r["ppwr_doc_gate_pass"]) and (cert is not None) and v_ok
        return (
            {
                "adapter": adapter,
                "passed": ok,
                "verdict": r["verdict"],
                "merkle_root": _safe_hex64(r["evaluation"]["payload"].get("tested_bom_merkle_root")),
                "payload_sha256": _safe_hex64((cert or {}).get("payload_sha256")),
                "blockers": list(r["evaluation"]["blockers"]),
                "cert_id": str((cert or {}).get("cert_id", "")),
                "verify_reason": v_reason,
                "schema": str((cert or {}).get("schema", "")),
            },
            cert,
        )
    if adapter == "dd2vm":
        monitors = (custom_pkg or {}).get("monitors") or [{"id": 1, "name": "Prod CPU", "query": "avg(last_5m):avg:system.cpu.user{env:prod} by {host} > 85"}]
        tr = translate_monitors_and_dashboards(monitors, [])
        d = build_deterrent_dossier("CI-Check", 300000.0, 0.65, tr, 100.0, key_dir=kroot / "dd")
        cert = d["cert"]
        return (
            {
                "adapter": adapter,
                "passed": bool(d["verified"]),
                "verdict": "PASS_DD2VM_COMPILED_SIGNED" if d["verified"] else "BLOCK_DD2VM_VERIFY_FAILED",
                "merkle_root": _safe_hex64(cert.get("payload_sha256")),
                "payload_sha256": _safe_hex64(cert.get("payload_sha256")),
                "blockers": [] if d["verified"] else [f"DD2VM_VERIFY_FAILED:{d.get('verify_reason', 'unknown')}"],
                "cert_id": str(cert.get("cert_id", "")),
                "verify_reason": str(d.get("verify_reason", "")),
                "schema": str(cert.get("schema", "")),
            },
            cert,
        )
    if adapter == "nsa-idr":
        r837, r835, ov, unpaid = build_demo_edi_bundle()
        s837, s835 = deidentify_edi_pair(r837, r835)
        aud = audit_safe_harbor(s837.deidentified_edi + "\n" + s835.deidentified_edi)
        corr = correlate_837_835(parse_x12_837p(s837.deidentified_edi), parse_x12_835(s835.deidentified_edi), plan_funding_overrides=ov)
        summ = pack_idr_batches(corr)
        d = build_rcm_audit_dossier(summ, safe_harbor_audit=aud, unpaid_awards=unpaid, key_dir=kroot / "nsa")
        cert = d["cert"]
        passed = bool(d["verified"]) and bool(aud.passed)
        blockers: list[str] = []
        if not d["verified"]:
            blockers.append("NSA_IDR_VERIFY_FAILED")
        if not aud.passed:
            blockers.append("NSA_IDR_SAFE_HARBOR_PHI_LEAK")
        return (
            {
                "adapter": adapter,
                "passed": passed,
                "verdict": "PASS_NSA_IDR_SAFE_HARBOR_SIGNED" if passed else "BLOCK_NSA_IDR_FAILED",
                "merkle_root": _safe_hex64(cert.get("payload_sha256")),
                "payload_sha256": _safe_hex64(cert.get("payload_sha256")),
                "blockers": blockers,
                "cert_id": str(cert.get("cert_id", "")),
                "verify_reason": "VERIFIED_ED25519" if passed else "NSA_IDR_GATE_FAILED",
                "schema": str(cert.get("schema", "")),
            },
            cert,
        )
    raise ValueError(f"Unknown adapter: {adapter}")


def run_one(adapter: str, custom_pkg: Dict[str, Any] | None, kroot: Path) -> Dict[str, Any]:
    """Run one compliance adapter and return its normalized result dictionary."""
    result, _ = _run_one_internal(adapter, custom_pkg, kroot)
    return result


def verify_bundle_dict(bundle: Any, *, expected_adapter: str = "") -> Dict[str, Any]:
    """Offline fail-closed verification for signed attestation bundles.

    Supports:
      - `sovereign.cosign.v1` (8 bilateral statutory adapters + generic cosign)
      - `sovereign.attest.v1` (single-key Ed25519 adapters such as dd2vm / nsa-idr)
      - `sovereign.supramolecular.v1` container (`{"certificate": ..., "constituent_certificates": [...]}`)
    """
    exp = expected_adapter.strip().lower()
    enforce_adapter = exp not in ("", "all-demo", "auto")

    if not isinstance(bundle, Mapping):
        return {
            "adapter": exp if enforce_adapter else "bundle-verify",
            "passed": False,
            "verdict": "BLOCK_TAMPERED_OR_INVALID_BUNDLE",
            "merkle_root": "",
            "payload_sha256": "",
            "blockers": ["BUNDLE_VERIFY_FAILED:bundle_not_json_object"],
            "cert_id": "",
            "verify_reason": "bundle_not_json_object",
            "schema": "",
        }

    # Case 1: Supramolecular proof graph bundle container
    if "certificate" in bundle and "constituent_certificates" in bundle:
        master = bundle.get("certificate")
        children = bundle.get("constituent_certificates")
        cli_slug = "supramolecular"
        if enforce_adapter and exp not in (cli_slug, "supramolecular_proof_chain"):
            return {
                "adapter": cli_slug,
                "passed": False,
                "verdict": "BLOCK_TAMPERED_OR_INVALID_BUNDLE",
                "merkle_root": "",
                "payload_sha256": "",
                "blockers": [f"BUNDLE_VERIFY_FAILED:adapter_mismatch:expected={exp}:actual={cli_slug}"],
                "cert_id": str((master or {}).get("cert_id", "")) if isinstance(master, Mapping) else "",
                "verify_reason": f"adapter_mismatch:expected={exp}:actual={cli_slug}",
                "schema": SUPRAMOLECULAR_SCHEMA,
            }
        if not isinstance(master, Mapping) or not isinstance(children, list):
            return {
                "adapter": cli_slug,
                "passed": False,
                "verdict": "BLOCK_TAMPERED_OR_INVALID_BUNDLE",
                "merkle_root": "",
                "payload_sha256": "",
                "blockers": ["BUNDLE_VERIFY_FAILED:invalid_supramolecular_container"],
                "cert_id": "",
                "verify_reason": "invalid_supramolecular_container",
                "schema": SUPRAMOLECULAR_SCHEMA,
            }
        ok, reason = verify_supramolecular_chain(master, children)
        payload = master.get("payload") if isinstance(master.get("payload"), Mapping) else {}
        mroot = _safe_hex64(payload.get("graph_merkle_root"))
        psha = _safe_hex64(master.get("payload_sha256"))
        return {
            "adapter": cli_slug,
            "passed": bool(ok),
            "verdict": "PASS_BUNDLE_VERIFIED_SUPRAMOLECULAR" if ok else "BLOCK_TAMPERED_OR_INVALID_BUNDLE",
            "merkle_root": mroot,
            "payload_sha256": psha,
            "blockers": [] if ok else [f"BUNDLE_VERIFY_FAILED:{reason}"],
            "cert_id": str(master.get("cert_id", "")),
            "verify_reason": str(reason),
            "schema": SUPRAMOLECULAR_SCHEMA,
        }

    # Case 2: Direct certificate (`sovereign.cosign.v1` or `sovereign.attest.v1`)
    cert = dict(bundle)
    schema = str(cert.get("schema") or "")
    raw_adapter = str(cert.get("adapter") or "").strip()
    cli_slug = INTERNAL_TO_CLI_ADAPTER.get(raw_adapter, raw_adapter or (exp if enforce_adapter else "bundle-verify"))
    cert_id = str(cert.get("cert_id") or "")
    psha = _safe_hex64(cert.get("payload_sha256"))
    payload = cert.get("payload") if isinstance(cert.get("payload"), Mapping) else None

    if enforce_adapter:
        expected_internal = CLI_TO_INTERNAL_ADAPTER.get(exp, exp)
        if raw_adapter not in (exp, expected_internal) and cli_slug != exp:
            reason = f"adapter_mismatch:expected={exp}:actual={cli_slug}"
            return {
                "adapter": cli_slug,
                "passed": False,
                "verdict": "BLOCK_TAMPERED_OR_INVALID_BUNDLE",
                "merkle_root": "",
                "payload_sha256": psha,
                "blockers": [f"BUNDLE_VERIFY_FAILED:{reason}"],
                "cert_id": cert_id,
                "verify_reason": reason,
                "schema": schema,
            }

    if payload is None:
        reason = "invalid_or_missing_payload"
        return {
            "adapter": cli_slug,
            "passed": False,
            "verdict": "BLOCK_TAMPERED_OR_INVALID_BUNDLE",
            "merkle_root": "",
            "payload_sha256": psha,
            "blockers": [f"BUNDLE_VERIFY_FAILED:{reason}"],
            "cert_id": cert_id,
            "verify_reason": reason,
            "schema": schema,
        }

    if schema == COSIGN_SCHEMA:
        if raw_adapter == "supramolecular_proof_chain":
            ok, reason = False, "supramolecular_requires_constituent_certificates"
            mroot = _safe_hex64(payload.get("graph_merkle_root"))
        elif raw_adapter in BILATERAL_VERIFIERS:
            verifier_fn, merkle_field = BILATERAL_VERIFIERS[raw_adapter]
            ok, reason = verifier_fn(cert)
            mroot = _safe_hex64(payload.get(merkle_field))
        else:
            ok, reason = verify_cosigned_attestation(cert, require_distinct_keys=True)
            mroot = psha
    elif schema == "sovereign.attest.v1":
        ok, reason = verify_attestation(cert)
        mroot = psha
    else:
        ok, reason = False, f"unsupported_bundle_schema:{schema or 'missing'}"
        mroot = ""

    slug_token = re.sub(r"[^A-Z0-9]+", "_", cli_slug.upper()).strip("_") or "ATTESTATION"
    return {
        "adapter": cli_slug,
        "passed": bool(ok),
        "verdict": f"PASS_BUNDLE_VERIFIED_{slug_token}" if ok else "BLOCK_TAMPERED_OR_INVALID_BUNDLE",
        "merkle_root": mroot,
        "payload_sha256": psha,
        "blockers": [] if ok else [f"BUNDLE_VERIFY_FAILED:{reason}"],
        "cert_id": cert_id,
        "verify_reason": str(reason),
        "schema": schema,
    }


def _make_input_error_result(adapter: str, reason: str, verdict: str = "BLOCK_INPUT_ERROR") -> Dict[str, Any]:
    return {
        "adapter": adapter or "runner",
        "passed": False,
        "verdict": verdict,
        "merkle_root": "",
        "payload_sha256": "",
        "blockers": [f"{verdict}:{reason}"],
        "cert_id": "",
        "verify_reason": reason,
        "schema": "",
    }


def _write_json_file(path_str: str, data: Mapping[str, Any]) -> str:
    p = Path(path_str)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return str(p)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Zero-dependency CI/CD runner for pjrpjr/sovereign-verify-action & pre-commit."
    )
    parser.add_argument("--adapter", default=os.environ.get("SOV_ADAPTER", "all-demo"))
    parser.add_argument("--input-file", default=os.environ.get("SOV_INPUT_FILE", ""))
    parser.add_argument("--verify-bundle", default=os.environ.get("SOV_VERIFY_BUNDLE", ""))
    parser.add_argument("--sarif-file", default=os.environ.get("SOV_SARIF_FILE", ""))
    parser.add_argument("--summary-json-file", default=os.environ.get("SOV_SUMMARY_JSON_FILE", ""))
    parser.add_argument("--bundle-out", default="")
    parser.add_argument("--fail-on-block", default=os.environ.get("SOV_FAIL_ON_BLOCK", "true"))
    parser.add_argument("--write-summary", default=os.environ.get("SOV_WRITE_SUMMARY", "true"))
    args = parser.parse_args(argv)

    adapter = (args.adapter or "all-demo").strip().lower()
    input_file = (args.input_file or "").strip()
    verify_bundle_path = (args.verify_bundle or "").strip()
    sarif_file = (args.sarif_file or "").strip()
    summary_json_file = (args.summary_json_file or "").strip()
    bundle_out = (args.bundle_out or "").strip()
    fail_on_block = _parse_bool_flag(args.fail_on_block, default=True)
    write_summary = _parse_bool_flag(args.write_summary, default=True)

    mode = "verify-bundle" if verify_bundle_path else "seal"
    results: List[Dict[str, Any]] = []
    sealed_cert: Dict[str, Any] | None = None
    force_fail_closed = False
    artifact_uri = verify_bundle_path or input_file

    if verify_bundle_path and input_file:
        force_fail_closed = True
        results.append(
            _make_input_error_result(
                adapter,
                "input_error:mutually_exclusive_input_file_and_verify_bundle",
            )
        )
    elif verify_bundle_path:
        force_fail_closed = True
        bpath = Path(verify_bundle_path)
        if not bpath.is_file():
            results.append(
                _make_input_error_result(
                    adapter if adapter != "all-demo" else "bundle-verify",
                    f"input_error:bundle_file_not_found:{verify_bundle_path}",
                )
            )
        else:
            try:
                bundle_obj = json.loads(bpath.read_text(encoding="utf-8"))
            except Exception as exc:
                results.append(
                    _make_input_error_result(
                        adapter if adapter != "all-demo" else "bundle-verify",
                        f"input_error:malformed_bundle_json:{type(exc).__name__}",
                    )
                )
            else:
                results.append(verify_bundle_dict(bundle_obj, expected_adapter=adapter))
    else:
        custom_pkg: Dict[str, Any] | None = None
        if input_file:
            ipath = Path(input_file)
            if not ipath.is_file():
                force_fail_closed = True
                results.append(
                    _make_input_error_result(
                        adapter,
                        f"input_error:input_file_not_found:{input_file}",
                    )
                )
            else:
                try:
                    loaded = json.loads(ipath.read_text(encoding="utf-8"))
                except Exception as exc:
                    force_fail_closed = True
                    results.append(
                        _make_input_error_result(
                            adapter,
                            f"input_error:malformed_input_json:{type(exc).__name__}",
                        )
                    )
                else:
                    if not isinstance(loaded, dict):
                        force_fail_closed = True
                        results.append(
                            _make_input_error_result(
                                adapter,
                                "input_error:input_json_must_be_object",
                            )
                        )
                    else:
                        custom_pkg = loaded

        if not results:
            targets = SINGLE_ADAPTERS if adapter == "all-demo" else [adapter]
            unknown = [t for t in targets if t not in SINGLE_ADAPTERS]
            if unknown:
                force_fail_closed = True
                results.append(
                    _make_input_error_result(
                        adapter,
                        f"unknown_adapter:{unknown[0]}",
                        verdict="BLOCK_UNKNOWN_ADAPTER",
                    )
                )
            else:
                with tempfile.TemporaryDirectory(prefix="sov_ci_") as td:
                    kroot = Path(td)
                    for t in targets:
                        res, cert = _run_one_internal(t, custom_pkg if len(targets) == 1 else None, kroot)
                        results.append(res)
                        if len(targets) == 1:
                            sealed_cert = cert

    all_passed = all(bool(r["passed"]) for r in results)
    verdict = (
        results[0]["verdict"]
        if len(results) == 1
        else (f"PASS_ALL_{len(results)}_ADAPTERS" if all_passed else "BLOCK_CI_COMPLIANCE_GATE")
    )
    mroot = results[0]["merkle_root"] if len(results) == 1 else results[-1]["merkle_root"]
    psha = results[0]["payload_sha256"] if len(results) == 1 else results[-1]["payload_sha256"]
    exit_code = 0 if (all_passed or (not fail_on_block and not force_fail_closed)) else 2

    summary = build_json_summary(
        mode=mode,
        requested_adapter=adapter,
        results=results,
        all_passed=all_passed,
        verdict=verdict,
        exit_code=exit_code,
        merkle_root=mroot,
        payload_sha256=psha,
    )

    written_summary_path = ""
    if summary_json_file:
        written_summary_path = _write_json_file(summary_json_file, summary)

    written_sarif_path = ""
    if sarif_file:
        sarif_doc = build_sarif_report(summary, artifact_uri=artifact_uri)
        written_sarif_path = _write_json_file(sarif_file, sarif_doc)

    if bundle_out and sealed_cert is not None:
        _write_json_file(bundle_out, sealed_cert)

    gh_out = os.environ.get("GITHUB_OUTPUT", "").strip()
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as fh:
            fh.write(f"passed={'true' if all_passed else 'false'}\n")
            fh.write(f"verdict={_sanitize_gh_output(verdict)}\n")
            fh.write(f"merkle_root={_sanitize_gh_output(mroot)}\n")
            fh.write(f"payload_sha256={_sanitize_gh_output(psha)}\n")
            fh.write(f"sarif_file={_sanitize_gh_output(written_sarif_path)}\n")
            fh.write(f"summary_json_file={_sanitize_gh_output(written_summary_path)}\n")

    gh_sum = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if write_summary and gh_sum:
        lines = [
            "### Sovereign Compliance & FinOps Gate (`pjrpjr/sovereign-verify-action`)",
            "| Adapter | Status | Verdict | Merkle / Payload SHA-256 |",
            "| :--- | :---: | :--- | :--- |",
        ]
        for r in results:
            icon = "PASS" if r["passed"] else "BLOCK"
            digest_preview = f"{r['merkle_root'][:16]}..." if r["merkle_root"] else "N/A"
            lines.append(f"| `{r['adapter']}` | **{icon}** | `{r['verdict']}` | `{digest_preview}` |")
        lines.append("")
        lines.append(
            "> Zero external `pip` dependencies · Bilateral Ed25519 + RFC 3161 TSA · "
            "[Interactive Verifier](https://pjrpjr.github.io/) · "
            "[14-Tool MCP Server](https://github.com/pjrpjr/sovereign-verify-mcp) · "
            "[Live Base USDC x402 API](https://store-v2.206.189.67.53.sslip.io/x402/info)"
        )
        with open(gh_sum, "a", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")

    print(json.dumps(summary, indent=2))
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
