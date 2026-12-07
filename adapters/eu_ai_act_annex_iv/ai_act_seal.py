"""Adapter #14 (Gen-8): EU AI Act (EU) 2024/1689 Annex IV Technical Docs & Art. 12 Log Sealer.

Zero external Python dependencies: Python 3 stdlib + OpenSSL Ed25519 / RFC 3161 TSA.
Covers:
  - Article 5 prohibited AI practice hard blocker (up to EUR 35M or 7% turnover)
  - All 9 mandatory Annex IV technical documentation sections + deterministic Merkle root
  - Article 12 automatic event log SHA-256 hash-chain & monotonic timestamp verifier
  - Article 19(1) >= 6 months (180 days) automatic log retention check
  - Article 14 human oversight & Article 15 accuracy/robustness/cybersecurity gate
  - Annex V EU Declaration of Conformity + Provider QMS & Conformity Assessor dual-key seal.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sys
from typing import Any, Mapping, Sequence

from sovereign_core.attest import canonical_json, sha256_hex, utc_now_iso
from sovereign_core.cosign import (
    DEFAULT_KEY_DIR,
    append_chained_ledger,
    cosign_attestation,
    merkle_root_hex,
    render_cosigned_dossier,
    verify_cosigned_attestation,
)

ADAPTER_NAME = "eu_ai_act_annex_iv"
SCHEMA_VERSION = "eu.ai_act.2024_1689.annex_iv_art12.v1"
PRIMARY_ROLE = "ai_provider_qms_officer"
COUNTERPARTY_ROLE = "independent_conformity_assessor"

MIN_ART12_LOG_RETENTION_DAYS = 180
HIGH_RISK_FINE_CAP_EUR = 15_000_000
HIGH_RISK_TURNOVER_PCT = 3.0
ART5_FINE_CAP_EUR = 35_000_000
ART5_TURNOVER_PCT = 7.0

ART5_PROHIBITED_PRACTICES = frozenset({
    "subliminal_manipulation",
    "vulnerability_exploitation",
    "social_scoring",
    "predictive_policing_profiling_only",
    "untargeted_facial_scraping",
    "workplace_education_emotion_inference",
    "biometric_categorisation_sensitive",
    "realtime_remote_biometric_public_unexempt",
})

ANNEX_IV_REQUIRED_SECTIONS = (
    "1_general_description",
    "2_design_and_development",
    "3_monitoring_functioning_control",
    "4_performance_metrics",
    "5_risk_management_art9",
    "6_lifecycle_changes",
    "7_harmonised_standards",
    "8_eu_doc_copy_annex_v",
    "9_post_market_monitoring_art72",
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def _parse_iso(ts: str) -> datetime | None:
    s = str(ts or "").strip()
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _hash_log_entry(entry: Mapping[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "entry_sha256"}
    return sha256_hex(canonical_json(body))


def verify_art12_log_chain(logs: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Verify Article 12 tamper-evident SHA-256 hash chain & monotonic timestamps."""
    errors: list[str] = []
    if not logs:
        return {"valid": False, "count": 0, "head_sha256": "", "errors": ["EMPTY_ART12_LOG_CHAIN"]}

    prev_hash = "0" * 64
    prev_dt: datetime | None = None
    required_fields = ("event_id", "timestamp_utc", "model_version_sha256", "input_ref_sha256", "decision_outcome")

    for idx, entry in enumerate(logs):
        if not isinstance(entry, Mapping):
            errors.append(f"LOG_{idx}_NOT_OBJECT")
            continue
        for rf in required_fields:
            if not str(entry.get(rf) or "").strip():
                errors.append(f"LOG_{idx}_MISSING_{rf}")
        if str(entry.get("prev_hash") or "").lower() != prev_hash:
            errors.append(f"LOG_{idx}_PREV_HASH_BROKEN")
        expected_sha = _hash_log_entry(entry)
        claimed_sha = str(entry.get("entry_sha256") or "").lower()
        if claimed_sha != expected_sha:
            errors.append(f"LOG_{idx}_ENTRY_SHA256_TAMPERED")
        cur_dt = _parse_iso(str(entry.get("timestamp_utc") or ""))
        if cur_dt is None:
            errors.append(f"LOG_{idx}_INVALID_TIMESTAMP")
        elif prev_dt is not None and cur_dt < prev_dt:
            errors.append(f"LOG_{idx}_NON_MONOTONIC_TIMESTAMP")
        else:
            prev_dt = cur_dt
        prev_hash = expected_sha

    return {
        "valid": len(errors) == 0,
        "count": len(logs),
        "head_sha256": prev_hash,
        "errors": errors,
    }


def build_ai_act_doc_annex_v(package: Mapping[str, Any], *, payload: Mapping[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Build Regulation (EU) 2024/1689 Annex V EU Declaration of Conformity."""
    doc = {
        "schema": "eu.ai_act.2024_1689.annex_v.doc.v1",
        "regulation": "Regulation (EU) 2024/1689 (EU AI Act) Article 47 & Annex V",
        "generated_at_utc": utc_now_iso(),
        "annex_v_fields": {
            "ai_system_name_and_type": str(package.get("system_name") or "").strip(),
            "system_version": str(package.get("system_version") or "").strip(),
            "provider_name_and_address": str(package.get("provider_name_and_address") or "").strip(),
            "sole_responsibility_statement": "This EU Declaration of Conformity is issued under the sole responsibility of the provider.",
            "conformity_statement": "The high-risk AI system complies with Regulation (EU) 2024/1689 Chapter III Section 2 (Articles 8-15) and GDPR/EU data protection law.",
            "harmonised_standards_referenced": str(package.get("harmonised_standards") or "").strip(),
            "notified_body_reference": str(package.get("notified_body_reference") or "Annex VI Internal Control (Module A)").strip(),
            "signatory_identity": str(package.get("signatory_identity") or "").strip(),
        },
        "technical_evidence": {
            "high_risk_category": payload["high_risk_category"],
            "annex_iv_merkle_root": payload["annex_iv_merkle_root"],
            "art12_log_chain_head_sha256": payload["art12_log_chain_head_sha256"],
            "art12_log_retention_days": payload["art12_log_retention_days"],
        },
    }
    required = ("ai_system_name_and_type", "system_version", "provider_name_and_address", "signatory_identity")
    missing = [k for k in required if not doc["annex_v_fields"].get(k)]
    return doc, missing


def evaluate_ai_act_package(package: Mapping[str, Any]) -> dict[str, Any]:
    """Deterministically evaluate EU AI Act High-Risk Annex IV + Art. 12 logging package."""
    blockers: list[str] = []
    warnings: list[str] = []

    system_id = str(package.get("system_id") or "AI-SYS").strip()
    system_version = str(package.get("system_version") or "").strip()
    high_risk_cat = str(package.get("high_risk_category") or "ANNEX_III_CRITICAL_INFRASTRUCTURE").strip().upper()
    retention_days = int(package.get("art12_log_retention_days") or 0)

    # 1. Article 5 Prohibited AI Practice Hard Gate (EUR 35M / 7%)
    declared_caps = {str(c).strip().lower() for c in (package.get("capability_flags") or [])}
    prohibited_hits = sorted(declared_caps & ART5_PROHIBITED_PRACTICES)
    for hit in prohibited_hits:
        blockers.append(f"ART5_PROHIBITED_AI_PRACTICE:{hit}:MAX_FINE_EUR_35M_OR_7PCT")

    # 2. Annex IV all 9 mandatory technical documentation sections
    annex_iv = package.get("annex_iv_sections") or {}
    annex_iv_leaves: list[tuple[str, str]] = []
    missing_sections: list[str] = []
    if not isinstance(annex_iv, Mapping):
        blockers.append("ANNEX_IV_SECTIONS_NOT_MAPPING")
    else:
        for sec in ANNEX_IV_REQUIRED_SECTIONS:
            item = annex_iv.get(sec)
            if not isinstance(item, Mapping):
                missing_sections.append(sec)
                continue
            doc_sha = str(item.get("sha256") or "").strip().lower()
            summary = str(item.get("summary") or "").strip()
            if not _HEX64_RE.match(doc_sha) or not summary:
                missing_sections.append(sec)
                continue
            annex_iv_leaves.append((f"annex_iv:{sec}", doc_sha))
    for ms in missing_sections:
        blockers.append(f"ANNEX_IV_MISSING_OR_INVALID_SECTION:{ms}")
    annex_iv_merkle_root = merkle_root_hex(annex_iv_leaves)

    # 3. Article 12 automatic event log chain & Article 19 retention >= 180 days
    log_check = verify_art12_log_chain(package.get("art12_event_logs") or [])
    if not log_check["valid"]:
        for err in log_check["errors"]:
            blockers.append(f"ART12_LOG_CHAIN_FAILED:{err}")
    if retention_days < MIN_ART12_LOG_RETENTION_DAYS:
        blockers.append(f"ART19_LOG_RETENTION_TOO_SHORT:{retention_days}d<180d")

    # 4. Article 14 Human Oversight & Article 15 Accuracy/Robustness/Cybersecurity
    oversight = package.get("art14_human_oversight") or {}
    if not bool(oversight.get("stop_button_verified")) or not bool(oversight.get("human_override_enabled")):
        blockers.append("ART14_HUMAN_OVERSIGHT_CONTROLS_INCOMPLETE")

    metrics = package.get("art15_metrics") or {}
    acc = float(metrics.get("accuracy_score", 0.0) or 0.0)
    min_acc = float(metrics.get("min_required_accuracy", 0.90) or 0.90)
    robustness_tested = bool(metrics.get("adversarial_robustness_tested", False))
    cyber_tested = bool(metrics.get("cybersecurity_resilience_tested", False))
    if acc < min_acc:
        blockers.append(f"ART15_ACCURACY_BELOW_THRESHOLD:{acc:.4f}<{min_acc:.4f}")
    if not robustness_tested:
        blockers.append("ART15_MISSING_ADVERSARIAL_ROBUSTNESS_TEST")
    if not cyber_tested:
        blockers.append("ART15_MISSING_CYBERSECURITY_RESILIENCE_TEST")

    pre_payload = {
        "schema_version": SCHEMA_VERSION,
        "regulation": "Regulation (EU) 2024/1689 (EU AI Act)",
        "system_id": system_id,
        "system_version": system_version,
        "high_risk_category": high_risk_cat,
        "art5_prohibited_hits_cnt": len(prohibited_hits),
        "annex_iv_sections_verified_cnt": len(annex_iv_leaves),
        "annex_iv_sections_required_cnt": len(ANNEX_IV_REQUIRED_SECTIONS),
        "annex_iv_merkle_root": annex_iv_merkle_root,
        "art12_log_entries_verified": log_check["count"] if log_check["valid"] else 0,
        "art12_log_chain_valid": log_check["valid"],
        "art12_log_chain_head_sha256": log_check["head_sha256"],
        "art12_log_retention_days": retention_days,
        "art15_accuracy_score": round(acc, 4),
        "max_fine_exposure_eur": ART5_FINE_CAP_EUR if prohibited_hits else HIGH_RISK_FINE_CAP_EUR,
        "retention_years": 10,
    }
    eu_doc, missing_doc_fields = build_ai_act_doc_annex_v(package, payload=pre_payload)
    for mf in missing_doc_fields:
        blockers.append(f"ANNEX_V_DOC_MISSING_FIELD:{mf}")

    ai_act_pass = len(blockers) == 0
    payload = {
        **pre_payload,
        "annex_v_doc_sha256": sha256_hex(canonical_json(eu_doc)),
        "ai_act_pass": ai_act_pass,
    }

    return {
        "adapter": ADAPTER_NAME,
        "subject": f"aisys:{system_id}|ver:{system_version}|cat:{high_risk_cat}",
        "ai_act_pass": ai_act_pass,
        "verdict": "PASS_EU_AI_ACT_ANNEX_IV_SEALED" if ai_act_pass else "BLOCK_EU_AI_ACT_NONCOMPLIANT",
        "exit_code": 0 if ai_act_pass else 2,
        "blockers": blockers,
        "warnings": warnings,
        "eu_doc_annex_v": eu_doc,
        "payload": payload,
    }


def seal_ai_act_attestation(
    package: Mapping[str, Any],
    *,
    provider_key_dir: Path = DEFAULT_KEY_DIR / "ai_act_provider",
    assessor_key_dir: Path = DEFAULT_KEY_DIR / "ai_act_assessor",
    ledger_path: Path | None = None,
    nonce: str = "",
    deterministic_tsq: bool = False,
) -> dict[str, Any]:
    """Evaluate EU AI Act Annex IV + Art. 12 package and bilaterally dual-sign on strict PASS."""
    ev = evaluate_ai_act_package(package)
    cert: dict[str, Any] | None = None
    ledger_record: dict[str, Any] | None = None

    if ev["ai_act_pass"]:
        cert = cosign_attestation(
            ADAPTER_NAME,
            ev["subject"],
            ev["payload"],
            primary_role=PRIMARY_ROLE,
            primary_key_dir=provider_key_dir,
            counterparty_role=COUNTERPARTY_ROLE,
            counterparty_key_dir=assessor_key_dir,
            nonce=nonce or f"AIA-{ev['payload']['system_id']}-{ev['payload']['system_version']}",
            deterministic_tsq=deterministic_tsq,
        )
        if ledger_path is not None:
            ledger_record = append_chained_ledger(
                {
                    "adapter": ADAPTER_NAME,
                    "cert_id": cert["cert_id"],
                    "subject": ev["subject"],
                    "annex_iv_merkle_root": ev["payload"]["annex_iv_merkle_root"],
                    "payload_sha256": cert["payload_sha256"],
                },
                ledger_path=ledger_path,
            )

    p = ev["payload"]
    md, html_doc = render_cosigned_dossier(
        cert,
        title="EU AI Act (EU) 2024/1689 High-Risk Annex IV & Art. 12 Seal",
        subject=ev["subject"],
        headline_metrics=[
            ("Verdict", ev["verdict"]),
            ("Annex IV", f"{p['annex_iv_sections_verified_cnt']}/9"),
            ("Art. 12 Logs", f"{p['art12_log_entries_verified']} chained"),
            ("Accuracy", f"{p['art15_accuracy_score']*100:.2f}%"),
            ("Fine Shield", f"EUR {p['max_fine_exposure_eur']:,}"),
        ],
        sections=[
            (
                "Cryptographic Bindings",
                f"- Annex IV Merkle Root: `{p['annex_iv_merkle_root']}`\n"
                f"- Art. 12 Log Chain Head: `{p['art12_log_chain_head_sha256']}`\n"
                f"- Annex V EU DoC SHA-256: `{p['annex_v_doc_sha256']}`",
            ),
            (
                "Blockers",
                "\n".join(f"- BLOCKER: `{b}`" for b in ev["blockers"])
                if ev["blockers"]
                else "None — High-Risk AI system passes Art. 5, Annex IV, Art. 12, Art. 14 & Art. 15.",
            ),
        ],
        badge_text="EU AI ACT (EU) 2024/1689 · ANNEX IV + ART. 12 DUAL-KEY ED25519",
        status_tone="ok" if ev["ai_act_pass"] else "fail",
    )
    return {
        "ai_act_pass": ev["ai_act_pass"],
        "verdict": ev["verdict"],
        "exit_code": ev["exit_code"],
        "evaluation": ev,
        "eu_doc_annex_v": ev["eu_doc_annex_v"],
        "certificate": cert,
        "ledger_record": ledger_record,
        "dossier_md": md,
        "dossier_html": html_doc,
    }


def verify_ai_act_bundle(cert: Mapping[str, Any], *, ca_file: Path | None = None) -> tuple[bool, str]:
    """Verify bilateral Provider QMS + Conformity Assessor Ed25519 + RFC 3161 bundle."""
    ok, reason = verify_cosigned_attestation(
        dict(cert),
        require_distinct_keys=True,
        expected_roles=(PRIMARY_ROLE, COUNTERPARTY_ROLE),
        ca_file=ca_file,
    )
    if not ok:
        return False, reason
    payload = cert.get("payload") or {}
    if payload.get("schema_version") != SCHEMA_VERSION or not payload.get("ai_act_pass"):
        return False, "invalid_ai_act_payload_state"
    return True, reason


def build_sample_ai_act_package(*, fail_mode: str | None = None) -> dict[str, Any]:
    """Build realistic EU AI Act High-Risk credit/grid-dispatch AI compliance package."""
    model_sha = sha256_hex(b"eu-credit-risk-v3.2.1-onnx-weights")
    logs: list[dict[str, Any]] = []
    prev = "0" * 64
    for i, ts in enumerate(["2026-11-20T09:00:00Z", "2026-11-20T09:15:00Z", "2026-11-20T09:30:00Z"], start=1):
        entry = {
            "event_id": f"EVT-2026-{i:04d}",
            "timestamp_utc": ts,
            "model_version_sha256": model_sha,
            "input_ref_sha256": sha256_hex(f"synthetic-case-{i}".encode()),
            "decision_outcome": "APPROVED" if i != 2 else "HUMAN_ESCALATED",
            "human_oversight_actor": "RISK-OFFICER-DE-04",
            "prev_hash": prev,
        }
        entry["entry_sha256"] = _hash_log_entry(entry)
        prev = entry["entry_sha256"]
        logs.append(entry)

    sections = {
        sec: {"summary": f"Verified {sec} technical dossier v3.2.1", "sha256": sha256_hex(f"annex_iv:{sec}:v3.2.1".encode())}
        for sec in ANNEX_IV_REQUIRED_SECTIONS
    }

    pkg: dict[str, Any] = {
        "system_id": "EU-CREDIT-GATE-321",
        "system_name": "EuroCredit High-Risk Underwriting Decision Engine",
        "system_version": "3.2.1-eu",
        "high_risk_category": "ANNEX_III_5B_CREDITWORTHINESS",
        "provider_name_and_address": "RheinFinanz AI GmbH, Taunusanlage 18, 60325 Frankfurt am Main, Germany",
        "harmonised_standards": "ISO/IEC 42001, ISO/IEC 23894, CEN-CENELEC JTC 21 prEN AI-RM",
        "signatory_identity": "Dr. Clara Lindner, Chief AI Compliance Officer, Frankfurt, 2026-12-06",
        "capability_flags": ["tabular_credit_scoring", "human_in_the_loop_override"],
        "art12_log_retention_days": 365,
        "annex_iv_sections": sections,
        "art12_event_logs": logs,
        "art14_human_oversight": {"stop_button_verified": True, "human_override_enabled": True},
        "art15_metrics": {
            "accuracy_score": 0.948,
            "min_required_accuracy": 0.90,
            "adversarial_robustness_tested": True,
            "cybersecurity_resilience_tested": True,
        },
    }

    if fail_mode == "art5_prohibited":
        pkg["capability_flags"].append("social_scoring")
    elif fail_mode == "log_chain_tampered":
        pkg["art12_event_logs"][1]["decision_outcome"] = "SILENTLY_ALTERED"
    elif fail_mode == "missing_annex_iv":
        del pkg["annex_iv_sections"]["5_risk_management_art9"]
    elif fail_mode == "short_retention":
        pkg["art12_log_retention_days"] = 90
    return pkg


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="EU AI Act (EU) 2024/1689 Annex IV & Art. 12 Sealer")
    parser.add_argument("--input", type=Path, help="Path to AI Act JSON package (omit for built-in demo)")
    parser.add_argument("--fail-mode", default=None)
    args = parser.parse_args(argv)
    pkg = json.loads(args.input.read_text(encoding="utf-8")) if args.input else build_sample_ai_act_package(fail_mode=args.fail_mode)
    res = seal_ai_act_attestation(pkg, deterministic_tsq=True)
    print(json.dumps({"verdict": res["verdict"], "ai_act_pass": res["ai_act_pass"], "payload": res["evaluation"]["payload"]}, indent=2))
    return int(res["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
