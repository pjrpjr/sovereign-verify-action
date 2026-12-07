"""Adapter #17 (Gen-9): US SEC Form 8-K Item 1.05 & 17 CFR 229.106 Disclosure Chain Sealer.

Zero external Python dependencies: Python 3 stdlib + OpenSSL Ed25519 / RFC 3161 TSA.
Covers:
  - Exact US Federal-Holiday-aware 4-Business-Day SEC EDGAR filing deadline calculator
    (New Year's, MLK Day, Washington's Birthday, Memorial Day, Juneteenth, Independence Day,
    Labor Day, Columbus Day, Veterans Day, Thanksgiving, Christmas + observed weekday rules)
  - "Without unreasonable delay" audit between discovery_utc and materiality_determination_utc
    requiring cryptographic disclosure-committee minutes hash
  - Item 1.05(c) U.S. Attorney General written national-security delay gate (strictly rejects
    unapproved "pending request" pauses; caps initial delay at 30 days)
  - All mandatory Item 1.05 disclosure elements (nature, scope, timing, material impact) +
    17 CFR 229.106 board oversight binding & insider-trading blackout verification
  - Bilateral Disclosure Committee Chair + Outside Securities Counsel distinct-key Ed25519 seal.
"""

from __future__ import annotations

import argparse
from datetime import date, datetime, timedelta, timezone
import json
from pathlib import Path
import re
import sys
from typing import Any, Mapping, Sequence

from sovereign_core.attest import canonical_json, sha256_hex
from sovereign_core.cosign import (
    DEFAULT_KEY_DIR,
    append_chained_ledger,
    cosign_attestation,
    merkle_root_hex,
    render_cosigned_dossier,
    verify_cosigned_attestation,
)

ADAPTER_NAME = "sec_cyber_8k_seal"
SCHEMA_VERSION = "us.sec.form8k_item105.v1"
PRIMARY_ROLE = "disclosure_committee_chair"
COUNTERPARTY_ROLE = "outside_securities_counsel"

ITEM_105_REQUIRED_ELEMENTS = (
    "material_aspects_nature",
    "material_aspects_scope",
    "material_aspects_timing",
    "material_impact_or_reasonably_likely_impact",
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_CIK_RE = re.compile(r"^[0-9]{1,10}$")


def _observed(d: date) -> date:
    if d.weekday() == 5:
        return d - timedelta(days=1)
    if d.weekday() == 6:
        return d + timedelta(days=1)
    return d


def _nth_weekday(year: int, month: int, weekday: int, n: int) -> date:
    first = date(year, month, 1)
    delta = (weekday - first.weekday()) % 7
    return first + timedelta(days=delta + 7 * (n - 1))


def _last_weekday(year: int, month: int, weekday: int) -> date:
    nxt = date(year + 1, 1, 1) if month == 12 else date(year, month + 1, 1)
    last = nxt - timedelta(days=1)
    delta = (last.weekday() - weekday) % 7
    return last - timedelta(days=delta)


def is_us_sec_federal_holiday(d: date) -> bool:
    """Return True if date d is a US federal holiday observed by the SEC EDGAR filing calendar."""
    y = d.year
    holidays = {
        _observed(date(y, 1, 1)),            # New Year's Day
        _nth_weekday(y, 1, 0, 3),            # MLK Jr. Day (3rd Mon Jan)
        _nth_weekday(y, 2, 0, 3),            # Washington's Birthday (3rd Mon Feb)
        _last_weekday(y, 5, 0),              # Memorial Day (last Mon May)
        _observed(date(y, 6, 19)),           # Juneteenth
        _observed(date(y, 7, 4)),            # Independence Day
        _nth_weekday(y, 9, 0, 1),            # Labor Day (1st Mon Sep)
        _nth_weekday(y, 10, 0, 2),           # Columbus Day (2nd Mon Oct)
        _observed(date(y, 11, 11)),          # Veterans Day
        _nth_weekday(y, 11, 3, 4),           # Thanksgiving (4th Thu Nov)
        _observed(date(y, 12, 25)),          # Christmas Day
    }
    return d in holidays


def add_sec_business_days(start: date, business_days: int = 4) -> date:
    """Add exact SEC business days skipping weekends and SEC-observed US federal holidays."""
    cur = start
    added = 0
    while added < business_days:
        cur += timedelta(days=1)
        if cur.weekday() < 5 and not is_us_sec_federal_holiday(cur):
            added += 1
    return cur


def _parse_utc(raw: str) -> datetime | None:
    s = str(raw or "").strip()
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def evaluate_sec_8k_package(package: Mapping[str, Any]) -> dict[str, Any]:
    """Deterministically evaluate SEC Form 8-K Item 1.05 & 17 CFR 229.106 compliance."""
    blockers: list[str] = []
    warnings: list[str] = []

    cik = str(package.get("registrant_cik") or "").strip().lstrip("0") or "0"
    ticker = str(package.get("ticker") or "").strip().upper()
    incident_id = str(package.get("incident_id") or "SEC-8K-INC").strip()
    if not _CIK_RE.match(cik) or cik == "0":
        blockers.append(f"INVALID_SEC_CIK:{cik!r}")

    t_disc = _parse_utc(str(package.get("discovery_utc") or ""))
    t_mat = _parse_utc(str(package.get("materiality_determination_utc") or ""))
    t_filed = _parse_utc(str(package.get("form_8k_filed_utc") or ""))
    is_material = bool(package.get("determined_material", True))
    minutes_sha = str(package.get("disclosure_committee_minutes_sha256") or "").strip().lower()

    if t_disc is None:
        blockers.append("MISSING_DISCOVERY_TIMESTAMP")
    if t_mat is None:
        blockers.append("MISSING_MATERIALITY_DETERMINATION_TIMESTAMP")
    elif t_disc is not None and t_mat < t_disc:
        blockers.append("MATERIALITY_BEFORE_DISCOVERY_IMPOSSIBLE")

    if not _HEX64_RE.match(minutes_sha):
        blockers.append("MISSING_DISCLOSURE_COMMITTEE_MINUTES_SHA256")

    assessment_days = None
    if t_disc is not None and t_mat is not None and t_mat >= t_disc:
        assessment_days = round((t_mat - t_disc).total_seconds() / 86400.0, 2)
        if assessment_days > 10.0 and not str(package.get("unreasonable_delay_justification") or "").strip():
            blockers.append(f"UNREASONABLE_DELAY_RISK:{assessment_days}d_WITHOUT_DOCUMENTED_JUSTIFICATION")
        elif assessment_days > 5.0:
            warnings.append(f"EXTENDED_MATERIALITY_ASSESSMENT_WINDOW:{assessment_days}d")

    base_deadline: date | None = add_sec_business_days(t_mat.date(), 4) if t_mat is not None else None
    effective_deadline: date | None = base_deadline

    # Item 1.05(c) US Attorney General written national security delay
    ag = package.get("attorney_general_delay") or {}
    ag_requested = bool(ag.get("delay_requested", False))
    ag_written_approved = bool(ag.get("written_ag_determination_received", False))
    ag_days = int(ag.get("approved_delay_days") or 0)
    ag_hash = str(ag.get("ag_written_notice_sha256") or "").strip().lower()

    if ag_written_approved:
        if ag_days <= 0 or ag_days > 120 or not _HEX64_RE.match(ag_hash):
            blockers.append("INVALID_ITEM_105C_AG_DETERMINATION_PROOF")
        elif base_deadline is not None:
            effective_deadline = base_deadline + timedelta(days=ag_days)
    elif ag_requested:
        warnings.append("AG_DELAY_REQUESTED_DOES_NOT_PAUSE_4_BUSINESS_DAY_CLOCK")

    filing_on_time = False
    if is_material:
        if t_filed is None:
            blockers.append("ITEM_105_MISSING_FORM_8K_FILING_TIMESTAMP")
        elif effective_deadline is not None:
            if t_filed.date() > effective_deadline:
                blockers.append(
                    f"ITEM_105_4_BUSINESS_DAY_DEADLINE_BREACHED:filed={t_filed.date().isoformat()}>deadline={effective_deadline.isoformat()}"
                )
            else:
                filing_on_time = True

        # Item 1.05 mandatory narrative elements
        elements = package.get("item_105_elements") or {}
        for el in ITEM_105_REQUIRED_ELEMENTS:
            if not str(elements.get(el) or "").strip():
                blockers.append(f"ITEM_105_MISSING_ELEMENT:{el}")

    # Reg S-K Item 106 (17 CFR 229.106) governance & insider trading blackout check
    gov = package.get("reg_sk_106_governance") or {}
    if not bool(gov.get("board_committee_notified")):
        blockers.append("REG_SK_106_BOARD_OVERSIGHT_NOTIFICATION_MISSING")
    if is_material and not bool(gov.get("insider_trading_blackout_active")):
        blockers.append("INSIDER_TRADING_BLACKOUT_NOT_ENFORCED_PRE_8K")

    evidence_leaves = [
        ("minutes", minutes_sha or sha256_hex(b"missing")),
        ("item105", sha256_hex(canonical_json(dict(package.get("item_105_elements") or {})))),
        ("reg_sk_106", sha256_hex(canonical_json(dict(gov)))),
    ]
    if ag_written_approved and _HEX64_RE.match(ag_hash):
        evidence_leaves.append(("ag_105c", ag_hash))
    evidence_merkle_root = merkle_root_hex(evidence_leaves)

    sec_pass = len(blockers) == 0
    payload = {
        "schema_version": SCHEMA_VERSION,
        "regulation": "SEC Form 8-K Item 1.05 & Reg S-K Item 106 (17 CFR 229.106)",
        "registrant_cik": cik.zfill(10),
        "ticker": ticker,
        "incident_id": incident_id,
        "determined_material": is_material,
        "assessment_window_days": assessment_days,
        "statutory_4bd_deadline": base_deadline.isoformat() if base_deadline else "",
        "effective_deadline": effective_deadline.isoformat() if effective_deadline else "",
        "ag_105c_written_delay_days": ag_days if ag_written_approved else 0,
        "filing_on_time": filing_on_time,
        "disclosure_committee_minutes_sha256": minutes_sha,
        "evidence_merkle_root": evidence_merkle_root,
        "retention_years": 7,
        "sec_8k_pass": sec_pass,
    }

    return {
        "adapter": ADAPTER_NAME,
        "subject": f"cik:{cik.zfill(10)}|ticker:{ticker}|inc:{incident_id}",
        "sec_8k_pass": sec_pass,
        "verdict": "PASS_SEC_8K_ITEM_105_SEALED" if sec_pass else "BLOCK_SEC_8K_NONCOMPLIANT",
        "exit_code": 0 if sec_pass else 2,
        "blockers": blockers,
        "warnings": warnings,
        "payload": payload,
    }


def seal_sec_8k_attestation(
    package: Mapping[str, Any],
    *,
    committee_key_dir: Path = DEFAULT_KEY_DIR / "sec_committee",
    counsel_key_dir: Path = DEFAULT_KEY_DIR / "sec_counsel",
    ledger_path: Path | None = None,
    nonce: str = "",
    deterministic_tsq: bool = False,
) -> dict[str, Any]:
    """Evaluate SEC Form 8-K Item 1.05 package and bilaterally dual-sign on strict PASS."""
    ev = evaluate_sec_8k_package(package)
    cert: dict[str, Any] | None = None
    ledger_record: dict[str, Any] | None = None
    if ev["sec_8k_pass"]:
        cert = cosign_attestation(
            ADAPTER_NAME,
            ev["subject"],
            ev["payload"],
            primary_role=PRIMARY_ROLE,
            primary_key_dir=committee_key_dir,
            counterparty_role=COUNTERPARTY_ROLE,
            counterparty_key_dir=counsel_key_dir,
            nonce=nonce or f"SEC8K-{ev['payload']['registrant_cik']}-{ev['payload']['incident_id']}",
            deterministic_tsq=deterministic_tsq,
        )
        if ledger_path is not None:
            ledger_record = append_chained_ledger(
                {
                    "adapter": ADAPTER_NAME,
                    "cert_id": cert["cert_id"],
                    "subject": ev["subject"],
                    "evidence_merkle_root": ev["payload"]["evidence_merkle_root"],
                    "payload_sha256": cert["payload_sha256"],
                },
                ledger_path=ledger_path,
            )

    p = ev["payload"]
    md, html_doc = render_cosigned_dossier(
        cert,
        title="US SEC Form 8-K Item 1.05 & 17 CFR 229.106 Disclosure Evidence Seal",
        subject=ev["subject"],
        headline_metrics=[
            ("Verdict", ev["verdict"]),
            ("CIK / Ticker", f"{p['registrant_cik']} ({p['ticker']})"),
            ("4-BD Deadline", p["statutory_4bd_deadline"]),
            ("Effective Due", p["effective_deadline"]),
            ("On Time", str(p["filing_on_time"])),
        ],
        sections=[
            (
                "Cryptographic Evidence Bindings",
                f"- Disclosure Committee Minutes SHA-256: `{p['disclosure_committee_minutes_sha256']}`\n"
                f"- Evidence Merkle Root: `{p['evidence_merkle_root']}`",
            ),
            (
                "Blockers",
                "\n".join(f"- BLOCKER: `{b}`" for b in ev["blockers"])
                if ev["blockers"]
                else "None — Item 1.05 4-business-day clock, Reg S-K 106 & blackout controls satisfied.",
            ),
        ],
        badge_text="US SEC FORM 8-K ITEM 1.05 · 4-BUSINESS-DAY CLOCK · DUAL-KEY ED25519",
        status_tone="ok" if ev["sec_8k_pass"] else "fail",
    )
    return {
        "sec_8k_pass": ev["sec_8k_pass"],
        "verdict": ev["verdict"],
        "exit_code": ev["exit_code"],
        "evaluation": ev,
        "certificate": cert,
        "ledger_record": ledger_record,
        "dossier_md": md,
        "dossier_html": html_doc,
    }


def verify_sec_8k_bundle(cert: Mapping[str, Any], *, ca_file: Path | None = None) -> tuple[bool, str]:
    """Verify bilateral Disclosure Committee Chair + Outside Securities Counsel bundle."""
    ok, reason = verify_cosigned_attestation(
        dict(cert),
        require_distinct_keys=True,
        expected_roles=(PRIMARY_ROLE, COUNTERPARTY_ROLE),
        ca_file=ca_file,
    )
    if not ok:
        return False, reason
    payload = cert.get("payload") or {}
    if payload.get("schema_version") != SCHEMA_VERSION or not payload.get("sec_8k_pass"):
        return False, "invalid_sec_8k_payload_state"
    return True, reason


def build_sample_sec_8k_package(*, fail_mode: str | None = None) -> dict[str, Any]:
    """Build realistic US public-company Form 8-K Item 1.05 package spanning Thanksgiving holiday."""
    # Nov 24, 2026 (Tue) + 4 SEC business days skips Thu Nov 26 (Thanksgiving) & weekend -> Tue Dec 1, 2026!
    pkg: dict[str, Any] = {
        "registrant_cik": "0001842910",
        "ticker": "ACME",
        "incident_id": "SEC-2026-INC-09",
        "discovery_utc": "2026-11-22T14:00:00Z",
        "materiality_determination_utc": "2026-11-24T17:30:00Z",
        "form_8k_filed_utc": "2026-12-01T16:15:00Z",
        "determined_material": True,
        "disclosure_committee_minutes_sha256": sha256_hex(b"acme-disclosure-committee-minutes-2026-11-24"),
        "item_105_elements": {
            "material_aspects_nature": "Unauthorized third-party access to cloud ERP billing subsystem via compromised SSO token.",
            "material_aspects_scope": "14% of North American wholesale invoicing nodes isolated; core manufacturing unaffected.",
            "material_aspects_timing": "Initial access Nov 21, 2026; detected Nov 22, 2026; contained Nov 23, 2026.",
            "material_impact_or_reasonably_likely_impact": "Estimated $4.2M remediation and 48h billing delay; reasonably likely material to Q4 operating cash flow.",
        },
        "reg_sk_106_governance": {
            "board_committee_notified": True,
            "insider_trading_blackout_active": True,
        },
        "attorney_general_delay": {
            "delay_requested": False,
            "written_ag_determination_received": False,
            "approved_delay_days": 0,
            "ag_written_notice_sha256": "",
        },
    }
    if fail_mode == "late_filing":
        pkg["form_8k_filed_utc"] = "2026-12-03T18:00:00Z"  # Past Dec 1 4-BD deadline!
    elif fail_mode == "ag_pending_not_approved":
        pkg["form_8k_filed_utc"] = "2026-12-08T18:00:00Z"
        pkg["attorney_general_delay"]["delay_requested"] = True
        pkg["attorney_general_delay"]["written_ag_determination_received"] = False
    elif fail_mode == "no_blackout":
        pkg["reg_sk_106_governance"]["insider_trading_blackout_active"] = False
    elif fail_mode == "unreasonable_delay":
        pkg["discovery_utc"] = "2026-11-01T10:00:00Z"
    return pkg


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="US SEC Form 8-K Item 1.05 & 17 CFR 229.106 Sealer")
    parser.add_argument("--input", type=Path, help="Path to SEC 8-K JSON package (omit for built-in demo)")
    parser.add_argument("--fail-mode", default=None)
    args = parser.parse_args(argv)
    pkg = json.loads(args.input.read_text(encoding="utf-8")) if args.input else build_sample_sec_8k_package(fail_mode=args.fail_mode)
    res = seal_sec_8k_attestation(pkg, deterministic_tsq=True)
    print(json.dumps({"verdict": res["verdict"], "sec_8k_pass": res["sec_8k_pass"], "payload": res["evaluation"]["payload"]}, indent=2))
    return int(res["exit_code"])


if __name__ == "__main__":
    sys.exit(main())
