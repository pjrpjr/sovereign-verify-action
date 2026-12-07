"""Zero-dependency SARIF 2.1.0 & Canonical JSON Summary Generator + Schema Validators.

Produces OASIS SARIF v2.1.0 output compatible with GitHub Code Scanning
(`github/codeql-action/upload-sarif@v3`) and canonical `sovereign.summary.v1`
JSON audit summaries, plus strict pure-stdlib schema validators for both.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

from sovereign_core.attest import sha256_hex, utc_now_iso

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
SUMMARY_SCHEMA_VERSION = "sovereign.summary.v1"

TOOL_NAME = "sovereign-verify-action"
TOOL_VERSION = "1.1.0"
TOOL_INFO_URI = "https://github.com/pjrpjr/sovereign-verify-action"

VALID_MODES = frozenset({"seal", "verify-bundle"})
VALID_SARIF_LEVELS = frozenset({"error", "warning", "note", "none"})
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_UTC_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_RULE_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")

ADAPTER_RULE_CATALOG: dict[str, dict[str, Any]] = {
    "eu-ai-act": {
        "id": "SOV/eu-ai-act/compliance-blocker",
        "name": "SovereignEuAiActComplianceGate",
        "short": "EU AI Act (EU) 2024/1689 Art. 5 / Annex IV / Art. 12 compliance blocker",
        "full": "Fail-closed statutory gate for EU AI Act prohibited practices, Annex IV technical documentation Merkle integrity, and Art. 12 hash-chained event logs.",
        "tags": ["security", "compliance", "eu-ai-act", "sovereign"],
    },
    "eu-dora": {
        "id": "SOV/eu-dora/compliance-blocker",
        "name": "SovereignEuDoraComplianceGate",
        "short": "EU DORA (EU) 2022/2554 & ITS 2024/2956 Register of Information blocker",
        "full": "Fail-closed statutory gate for ISO 17442 Mod-97 LEI validation, B_01-B_07 referential integrity, and Art. 30(2)/(3) CIF clauses.",
        "tags": ["security", "compliance", "eu-dora", "sovereign"],
    },
    "eu-cbam": {
        "id": "SOV/eu-cbam/compliance-blocker",
        "name": "SovereignEuCbamComplianceGate",
        "short": "EU CBAM (EU) 2023/956 + Omnibus 2025/2083 surrender compliance blocker",
        "full": "Fail-closed statutory gate for EU CBAM embedded emissions verification, quarterly certificate holdings, and surrender readiness.",
        "tags": ["security", "compliance", "eu-cbam", "sovereign"],
    },
    "eu-cra": {
        "id": "SOV/eu-cra/compliance-blocker",
        "name": "SovereignEuCraComplianceGate",
        "short": "EU Cyber Resilience Act (EU) 2024/2847 SBOM & Art. 14 blocker",
        "full": "Fail-closed statutory gate for CycloneDX/SPDX SBOM Merkle integrity, unpatched KEV blocking, and Art. 14 24h/72h/14d reporting SLAs.",
        "tags": ["security", "compliance", "eu-cra", "sbom", "sovereign"],
    },
    "eu-nis2": {
        "id": "SOV/eu-nis2/compliance-blocker",
        "name": "SovereignEuNis2ComplianceGate",
        "short": "EU NIS2 (EU) 2022/2555 Art. 20 / Art. 21 / Art. 23 incident blocker",
        "full": "Fail-closed statutory gate for NIS2 24h/72h/1-month CSIRT notification SLAs, Art. 21 security controls, and Art. 20 management body sign-off.",
        "tags": ["security", "compliance", "eu-nis2", "sovereign"],
    },
    "sec-cyber-8k": {
        "id": "SOV/sec-cyber-8k/compliance-blocker",
        "name": "SovereignSecCyber8kComplianceGate",
        "short": "US SEC Form 8-K Item 1.05 & 17 CFR 229.106 disclosure blocker",
        "full": "Fail-closed statutory gate for US federal-holiday-aware 4-business-day Form 8-K Item 1.05 deadline, written AG delay proof, and insider trading blackout.",
        "tags": ["security", "compliance", "sec-8k", "sovereign"],
    },
    "48e-macr": {
        "id": "SOV/48e-macr/compliance-blocker",
        "name": "Sovereign48eMacrComplianceGate",
        "short": "US OBBBA §48E / IRS Notice 2026-15 MACR & PFE safe harbor blocker",
        "full": "Fail-closed statutory gate for MACR threshold cliffs, Notice 2025-08 assigned cost tables, and prohibited foreign entity control checks.",
        "tags": ["security", "compliance", "48e-macr", "sovereign"],
    },
    "eu-ppwr": {
        "id": "SOV/eu-ppwr/compliance-blocker",
        "name": "SovereignEuPpwrComplianceGate",
        "short": "EU PPWR (EU) 2025/40 PFAS, formulation drift & Art. 24 void blocker",
        "full": "Fail-closed statutory gate for food-contact PFAS thresholds, anti-drift tested-vs-shipped BOM Merkle parity, heavy metals, and Art. 24 void ratio.",
        "tags": ["security", "compliance", "eu-ppwr", "sovereign"],
    },
    "dd2vm": {
        "id": "SOV/dd2vm/compliance-blocker",
        "name": "SovereignDd2vmComplianceGate",
        "short": "Datadog-to-VictoriaMetrics AST & non-blocking safety gate blocker",
        "full": "Fail-closed verification gate for MetricsQL AST compilation and Ed25519 attestation integrity.",
        "tags": ["security", "finops", "dd2vm", "sovereign"],
    },
    "nsa-idr": {
        "id": "SOV/nsa-idr/compliance-blocker",
        "name": "SovereignNsaIdrComplianceGate",
        "short": "US HIPAA Safe Harbor & Post-June-2026 NSA IDR gate blocker",
        "full": "Fail-closed verification gate for 45 CFR 164.514(b)(2) PHI de-identification and Ed25519 RCM dossier signing.",
        "tags": ["security", "compliance", "hipaa", "nsa-idr", "sovereign"],
    },
    "supramolecular": {
        "id": "SOV/supramolecular/chain-blocker",
        "name": "SovereignSupramolecularChainGate",
        "short": "Cross-regulation supramolecular Merkle proof graph verification failure",
        "full": "Fail-closed verification gate for recursive dual-key Ed25519 child certificates, signer independence, and cross-cliff Merkle root parity.",
        "tags": ["security", "cryptography", "merkle", "sovereign"],
    },
}

CRYPTO_TAMPER_RULE: dict[str, Any] = {
    "id": "SOV/crypto/bundle-tampered",
    "name": "SovereignAttestationTamperDetected",
    "short": "Cryptographic attestation bundle failed fail-closed offline verification",
    "full": "Detected payload hash mismatch, invalid Ed25519 signature, RFC 3161 TSQ imprint mismatch, self-cosigning key reuse, missing required envelope fields, or schema/adapter mismatch.",
    "tags": ["security", "cryptography", "ed25519", "rfc3161", "tamper-detection", "sovereign"],
}

RUNNER_INPUT_ERROR_RULE: dict[str, Any] = {
    "id": "SOV/runner/input-error",
    "name": "SovereignRunnerInputError",
    "short": "Fail-closed input or configuration error in sovereign-verify-action",
    "full": "Input file missing, malformed JSON, invalid bundle container, or unknown statutory adapter requested.",
    "tags": ["security", "configuration", "fail-closed", "sovereign"],
}


def normalize_sarif_uri(raw_path: str | Path | None) -> str:
    """Convert a file path into a GitHub Code Scanning safe relative POSIX URI."""
    text = str(raw_path or "").strip()
    if not text:
        return "sovereign_action_runner.py"
    p = Path(text)
    if p.is_absolute():
        try:
            rel = p.resolve().relative_to(Path.cwd().resolve())
            candidate = rel.as_posix()
        except Exception:
            candidate = p.name or "input.json"
    else:
        candidate = p.as_posix()

    # Normalize POSIX path segments and prevent leading "/" or ".." traversal.
    norm = os.path.normpath(candidate).replace("\\", "/")
    parts = [seg for seg in norm.split("/") if seg not in ("", ".", "..")]
    return "/".join(parts) if parts else "input.json"


def _rule_descriptor(spec: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "id": str(spec["id"]),
        "name": str(spec["name"]),
        "shortDescription": {"text": str(spec["short"])},
        "fullDescription": {"text": str(spec["full"])},
        "helpUri": TOOL_INFO_URI,
        "defaultConfiguration": {"level": "error"},
        "properties": {
            "tags": list(spec.get("tags") or ["security", "sovereign"]),
            "precision": "very-high",
        },
    }


def _select_rule_spec(mode: str, adapter: str, verify_reason: str) -> dict[str, Any]:
    if verify_reason.startswith("input_error:") or verify_reason.startswith("unknown_adapter:"):
        return RUNNER_INPUT_ERROR_RULE
    if mode == "verify-bundle":
        return CRYPTO_TAMPER_RULE
    return ADAPTER_RULE_CATALOG.get(adapter, RUNNER_INPUT_ERROR_RULE)


def build_json_summary(
    *,
    mode: str,
    requested_adapter: str,
    results: Sequence[Mapping[str, Any]],
    all_passed: bool,
    verdict: str,
    exit_code: int,
    merkle_root: str,
    payload_sha256: str,
    generated_at_utc: str | None = None,
) -> dict[str, Any]:
    """Construct the canonical `sovereign.summary.v1` JSON verification summary."""
    normalized_results: list[dict[str, Any]] = []
    for item in results:
        normalized_results.append(
            {
                "adapter": str(item.get("adapter", "")),
                "passed": bool(item.get("passed", False)),
                "verdict": str(item.get("verdict", "")),
                "merkle_root": str(item.get("merkle_root", "")),
                "payload_sha256": str(item.get("payload_sha256", "")),
                "blockers": [str(b) for b in (item.get("blockers") or [])],
                "cert_id": str(item.get("cert_id", "")),
                "verify_reason": str(item.get("verify_reason", "")),
                "schema": str(item.get("schema", "")),
            }
        )

    return {
        "schema_version": SUMMARY_SCHEMA_VERSION,
        "mode": mode,
        "adapter": requested_adapter,
        "all_passed": bool(all_passed),
        "verdict": str(verdict),
        "exit_code": int(exit_code),
        "merkle_root": str(merkle_root),
        "payload_sha256": str(payload_sha256),
        "generated_at_utc": generated_at_utc or utc_now_iso(),
        "results": normalized_results,
    }


def build_sarif_report(
    summary: Mapping[str, Any],
    *,
    artifact_uri: str | Path | None = None,
) -> dict[str, Any]:
    """Construct an OASIS SARIF v2.1.0 report from a canonical JSON summary."""
    mode = str(summary.get("mode") or "seal")
    uri = normalize_sarif_uri(artifact_uri)
    raw_results = summary.get("results") or []

    rules: list[dict[str, Any]] = []
    rule_index_by_id: dict[str, int] = {}

    def _ensure_rule(spec: Mapping[str, Any]) -> tuple[str, int]:
        rid = str(spec["id"])
        if rid not in rule_index_by_id:
            rule_index_by_id[rid] = len(rules)
            rules.append(_rule_descriptor(spec))
        return rid, rule_index_by_id[rid]

    # Register rules for all evaluated adapters so tool.driver.rules always describes evaluated checks.
    for item in raw_results:
        adapter = str(item.get("adapter") or "")
        verify_reason = str(item.get("verify_reason") or "")
        _ensure_rule(_select_rule_spec(mode, adapter, verify_reason))
    if not rules:
        _ensure_rule(RUNNER_INPUT_ERROR_RULE)

    sarif_results: list[dict[str, Any]] = []
    for item in raw_results:
        if item.get("passed"):
            continue
        adapter = str(item.get("adapter") or "unknown")
        verdict = str(item.get("verdict") or "BLOCK_VERIFICATION_FAILED")
        verify_reason = str(item.get("verify_reason") or "")
        merkle_root = str(item.get("merkle_root") or "")
        payload_sha256 = str(item.get("payload_sha256") or "")
        cert_id = str(item.get("cert_id") or "")
        blockers = [str(b) for b in (item.get("blockers") or [])]
        if not blockers:
            blockers = [verify_reason or verdict]

        spec = _select_rule_spec(mode, adapter, verify_reason)
        rule_id, rule_idx = _ensure_rule(spec)

        for blocker in blockers:
            fp = sha256_hex(f"{rule_id}|{adapter}|{uri}|{blocker}".encode("utf-8"))[:32]
            sarif_results.append(
                {
                    "ruleId": rule_id,
                    "ruleIndex": rule_idx,
                    "level": "error",
                    "message": {
                        "text": f"[{adapter}] {verdict}: {blocker}",
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": uri},
                                "region": {"startLine": 1},
                            }
                        }
                    ],
                    "partialFingerprints": {
                        "primaryLocationLineHash": fp,
                    },
                    "properties": {
                        "adapter": adapter,
                        "verdict": verdict,
                        "blocker": blocker,
                        "verify_reason": verify_reason,
                        "merkle_root": merkle_root,
                        "payload_sha256": payload_sha256,
                        "cert_id": cert_id,
                    },
                }
            )

    adapters_checked = len(raw_results)
    adapters_passed = sum(1 for r in raw_results if r.get("passed"))
    adapters_failed = adapters_checked - adapters_passed
    end_time = str(summary.get("generated_at_utc") or utc_now_iso())

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": TOOL_VERSION,
                        "informationUri": TOOL_INFO_URI,
                        "rules": rules,
                    }
                },
                "results": sarif_results,
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "exitCode": int(summary.get("exit_code", 0)),
                        "endTimeUtc": end_time,
                        "properties": {
                            "mode": mode,
                            "all_passed": bool(summary.get("all_passed", False)),
                            "verdict": str(summary.get("verdict") or ""),
                            "adapters_checked": adapters_checked,
                            "adapters_passed": adapters_passed,
                            "adapters_failed": adapters_failed,
                        },
                    }
                ],
                "properties": {
                    "summarySchemaVersion": SUMMARY_SCHEMA_VERSION,
                    "mode": mode,
                    "allPassed": bool(summary.get("all_passed", False)),
                    "verdict": str(summary.get("verdict") or ""),
                    "merkleRoot": str(summary.get("merkle_root") or ""),
                    "payloadSha256": str(summary.get("payload_sha256") or ""),
                },
            }
        ],
    }


def _is_bool(val: Any) -> bool:
    return isinstance(val, bool)


def _is_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_hex64_or_empty(val: Any) -> bool:
    return isinstance(val, str) and (val == "" or bool(_HEX64_RE.match(val)))


def validate_json_summary_schema(summary: Any) -> list[str]:
    """Validate a `sovereign.summary.v1` JSON summary object; returns list of errors (empty == valid)."""
    errors: list[str] = []
    if not isinstance(summary, Mapping):
        return ["summary must be a JSON object"]

    required_fields = (
        "schema_version",
        "mode",
        "adapter",
        "all_passed",
        "verdict",
        "exit_code",
        "merkle_root",
        "payload_sha256",
        "generated_at_utc",
        "results",
    )
    for field in required_fields:
        if field not in summary:
            errors.append(f"missing required field: {field}")

    if summary.get("schema_version") != SUMMARY_SCHEMA_VERSION:
        errors.append(f"schema_version must equal {SUMMARY_SCHEMA_VERSION!r}")
    if summary.get("mode") not in VALID_MODES:
        errors.append(f"mode must be one of {sorted(VALID_MODES)}")
    if not isinstance(summary.get("adapter"), str) or not summary["adapter"].strip():
        errors.append("adapter must be a non-empty string")
    if not _is_bool(summary.get("all_passed")):
        errors.append("all_passed must be a boolean")
    if not isinstance(summary.get("verdict"), str) or not summary["verdict"].strip():
        errors.append("verdict must be a non-empty string")
    if not _is_int(summary.get("exit_code")) or summary["exit_code"] < 0:
        errors.append("exit_code must be a non-negative integer")
    if not _is_hex64_or_empty(summary.get("merkle_root")):
        errors.append("merkle_root must be 64-char lowercase hex or empty string")
    if not _is_hex64_or_empty(summary.get("payload_sha256")):
        errors.append("payload_sha256 must be 64-char lowercase hex or empty string")
    ts = summary.get("generated_at_utc")
    if not isinstance(ts, str) or not _UTC_ISO_RE.match(ts):
        errors.append("generated_at_utc must be ISO-8601 UTC timestamp (YYYY-MM-DDTHH:MM:SSZ)")

    results = summary.get("results")
    if not isinstance(results, list) or len(results) == 0:
        errors.append("results must be a non-empty list")
        return errors

    result_required = (
        "adapter",
        "passed",
        "verdict",
        "merkle_root",
        "payload_sha256",
        "blockers",
        "cert_id",
        "verify_reason",
        "schema",
    )
    computed_all_passed = True
    for idx, item in enumerate(results):
        prefix = f"results[{idx}]"
        if not isinstance(item, Mapping):
            errors.append(f"{prefix} must be an object")
            computed_all_passed = False
            continue
        for field in result_required:
            if field not in item:
                errors.append(f"{prefix} missing required field: {field}")
        if not isinstance(item.get("adapter"), str) or not item["adapter"].strip():
            errors.append(f"{prefix}.adapter must be a non-empty string")
        if not _is_bool(item.get("passed")):
            errors.append(f"{prefix}.passed must be a boolean")
        else:
            if not item["passed"]:
                computed_all_passed = False
        if not isinstance(item.get("verdict"), str) or not item["verdict"].strip():
            errors.append(f"{prefix}.verdict must be a non-empty string")
        if not _is_hex64_or_empty(item.get("merkle_root")):
            errors.append(f"{prefix}.merkle_root must be 64-char lowercase hex or empty string")
        if not _is_hex64_or_empty(item.get("payload_sha256")):
            errors.append(f"{prefix}.payload_sha256 must be 64-char lowercase hex or empty string")
        blockers = item.get("blockers")
        if not isinstance(blockers, list) or not all(isinstance(b, str) and b.strip() for b in blockers):
            errors.append(f"{prefix}.blockers must be a list of non-empty strings")
        for sfield in ("cert_id", "verify_reason", "schema"):
            if not isinstance(item.get(sfield), str):
                errors.append(f"{prefix}.{sfield} must be a string")

        # Strict semantic invariants: passing items must carry non-empty 64-hex digests and zero blockers.
        if item.get("passed") is True:
            if not _HEX64_RE.match(str(item.get("merkle_root") or "")):
                errors.append(f"{prefix}.merkle_root must be 64-char hex when passed is true")
            if not _HEX64_RE.match(str(item.get("payload_sha256") or "")):
                errors.append(f"{prefix}.payload_sha256 must be 64-char hex when passed is true")
            if isinstance(blockers, list) and len(blockers) != 0:
                errors.append(f"{prefix}.blockers must be empty when passed is true")

    if _is_bool(summary.get("all_passed")) and summary["all_passed"] != computed_all_passed:
        errors.append("all_passed must equal logical AND of results[*].passed")

    return errors


def validate_sarif_schema(sarif: Any) -> list[str]:
    """Validate an OASIS SARIF v2.1.0 report object; returns list of errors (empty == valid)."""
    errors: list[str] = []
    if not isinstance(sarif, Mapping):
        return ["sarif document must be a JSON object"]

    if sarif.get("$schema") != SARIF_SCHEMA_URI:
        errors.append(f"$schema must equal {SARIF_SCHEMA_URI!r}")
    if sarif.get("version") != SARIF_VERSION:
        errors.append(f"version must equal {SARIF_VERSION!r}")

    runs = sarif.get("runs")
    if not isinstance(runs, list) or len(runs) == 0:
        errors.append("runs must be a non-empty array")
        return errors

    for run_idx, run in enumerate(runs):
        rprefix = f"runs[{run_idx}]"
        if not isinstance(run, Mapping):
            errors.append(f"{rprefix} must be an object")
            continue

        tool = run.get("tool")
        driver = tool.get("driver") if isinstance(tool, Mapping) else None
        if not isinstance(driver, Mapping):
            errors.append(f"{rprefix}.tool.driver must be an object")
            rule_ids: list[str] = []
        else:
            if not isinstance(driver.get("name"), str) or not driver["name"].strip():
                errors.append(f"{rprefix}.tool.driver.name must be a non-empty string")
            if not isinstance(driver.get("version"), str) or not driver["version"].strip():
                errors.append(f"{rprefix}.tool.driver.version must be a non-empty string")
            info_uri = driver.get("informationUri")
            if not isinstance(info_uri, str) or not info_uri.startswith("https://"):
                errors.append(f"{rprefix}.tool.driver.informationUri must be an https URI")

            rules = driver.get("rules")
            rule_ids = []
            seen_rule_ids: set[str] = set()
            if not isinstance(rules, list) or len(rules) == 0:
                errors.append(f"{rprefix}.tool.driver.rules must be a non-empty array")
            else:
                for idx, rule in enumerate(rules):
                    rp = f"{rprefix}.tool.driver.rules[{idx}]"
                    if not isinstance(rule, Mapping):
                        errors.append(f"{rp} must be an object")
                        rule_ids.append("")
                        continue
                    rid = rule.get("id")
                    if not isinstance(rid, str) or not rid.strip():
                        errors.append(f"{rp}.id must be a non-empty string")
                        rule_ids.append("")
                    else:
                        if rid in seen_rule_ids:
                            errors.append(f"{rp}.id duplicate rule id: {rid}")
                        seen_rule_ids.add(rid)
                        rule_ids.append(rid)
                    rname = rule.get("name")
                    if not isinstance(rname, str) or not _RULE_NAME_RE.match(rname):
                        errors.append(f"{rp}.name must be a valid identifier")
                    sd = rule.get("shortDescription")
                    if not isinstance(sd, Mapping) or not isinstance(sd.get("text"), str) or not sd["text"].strip():
                        errors.append(f"{rp}.shortDescription.text must be a non-empty string")
                    fd = rule.get("fullDescription")
                    if not isinstance(fd, Mapping) or not isinstance(fd.get("text"), str) or not fd["text"].strip():
                        errors.append(f"{rp}.fullDescription.text must be a non-empty string")
                    dc = rule.get("defaultConfiguration")
                    if not isinstance(dc, Mapping) or dc.get("level") not in VALID_SARIF_LEVELS:
                        errors.append(f"{rp}.defaultConfiguration.level must be in {sorted(VALID_SARIF_LEVELS)}")

        results = run.get("results")
        if not isinstance(results, list):
            errors.append(f"{rprefix}.results must be an array")
        else:
            for idx, res in enumerate(results):
                res_p = f"{rprefix}.results[{idx}]"
                if not isinstance(res, Mapping):
                    errors.append(f"{res_p} must be an object")
                    continue
                rid = res.get("ruleId")
                ridx = res.get("ruleIndex")
                if not isinstance(rid, str) or rid not in rule_ids:
                    errors.append(f"{res_p}.ruleId must reference a declared rule in tool.driver.rules")
                if not _is_int(ridx) or ridx < 0 or ridx >= len(rule_ids):
                    errors.append(f"{res_p}.ruleIndex must be a valid index into tool.driver.rules")
                elif isinstance(rid, str) and rule_ids[ridx] != rid:
                    errors.append(f"{res_p}.ruleIndex does not match ruleId {rid!r}")
                if res.get("level") not in VALID_SARIF_LEVELS:
                    errors.append(f"{res_p}.level must be in {sorted(VALID_SARIF_LEVELS)}")
                msg = res.get("message")
                if not isinstance(msg, Mapping) or not isinstance(msg.get("text"), str) or not msg["text"].strip():
                    errors.append(f"{res_p}.message.text must be a non-empty string")
                locs = res.get("locations")
                if not isinstance(locs, list) or len(locs) == 0:
                    errors.append(f"{res_p}.locations must be a non-empty array")
                else:
                    for lidx, loc in enumerate(locs):
                        lp = f"{res_p}.locations[{lidx}]"
                        phys = loc.get("physicalLocation") if isinstance(loc, Mapping) else None
                        aloc = phys.get("artifactLocation") if isinstance(phys, Mapping) else None
                        uri = aloc.get("uri") if isinstance(aloc, Mapping) else None
                        if not isinstance(uri, str) or not uri.strip():
                            errors.append(f"{lp}.physicalLocation.artifactLocation.uri must be a non-empty string")
                        elif uri.startswith("/") or ".." in uri.split("/") or "\\" in uri:
                            errors.append(f"{lp}.physicalLocation.artifactLocation.uri must be a safe relative POSIX URI")
                        reg = phys.get("region") if isinstance(phys, Mapping) else None
                        if not isinstance(reg, Mapping) or not _is_int(reg.get("startLine")) or reg["startLine"] < 1:
                            errors.append(f"{lp}.physicalLocation.region.startLine must be integer >= 1")
                pfp = res.get("partialFingerprints")
                if not isinstance(pfp, Mapping) or not pfp or not all(
                    isinstance(k, str) and isinstance(v, str) and v.strip() for k, v in pfp.items()
                ):
                    errors.append(f"{res_p}.partialFingerprints must be a non-empty string map")

        invocations = run.get("invocations")
        if not isinstance(invocations, list) or len(invocations) == 0:
            errors.append(f"{rprefix}.invocations must be a non-empty array")
        else:
            for idx, inv in enumerate(invocations):
                ip = f"{rprefix}.invocations[{idx}]"
                if not isinstance(inv, Mapping):
                    errors.append(f"{ip} must be an object")
                    continue
                if not _is_bool(inv.get("executionSuccessful")):
                    errors.append(f"{ip}.executionSuccessful must be a boolean")
                if not _is_int(inv.get("exitCode")) or inv["exitCode"] < 0:
                    errors.append(f"{ip}.exitCode must be a non-negative integer")
                end_t = inv.get("endTimeUtc")
                if not isinstance(end_t, str) or not _UTC_ISO_RE.match(end_t):
                    errors.append(f"{ip}.endTimeUtc must be an ISO-8601 UTC timestamp")

    return errors
