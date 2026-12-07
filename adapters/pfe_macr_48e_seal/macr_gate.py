#!/usr/bin/env python3
"""Adapter #9: MACR-Gate-48E — OBBBA & IRS Notice 2026-15 PFE MACR Safe Harbor & Dual-Key Sealer.

Statutory anchors:
  - OBBBA (P.L. 119-21) §7701(a)(51) Prohibited Foreign Entity (PFE / SFE / FIE)
    Material Assistance Disqualifier across IRC §48E, §45Y, and §45X
  - IRS Notice 2026-15 (2026-02-12) Material Assistance Cost Ratio (MACR) Interim Safe Harbors:
    1. Identification Safe Harbor & Assigned Cost Percentage Safe Harbor (IRS Notice 2025-08)
    2. Direct Cost MACR Path (material + labor for §48E/§45Y; direct materials ONLY for §45X)
    3. Direct Supplier Written Certification under Penalties of Perjury + 6-Year Retention
  - Hard statutory cliff: 2027-01-01 (+5% across all technologies), stepping again 2028-01-01:
      * EST (§48E/§45Y):              55% (2026) -> 60% (2027) -> 65% (2028)
      * Solar/Wind (§48E/§45Y):       40% (2026) -> 45% (2027) -> 50% (2028)
      * Solar/Wind/Inverter (§45X):   50% (2026) -> 55% (2027) -> 60% (2028)
      * Battery/Crit. Mineral (§45X): 60% (2026) -> 65% (2027) -> 70% (2028)

Anti-GIGO Hard Patches:
  1. SHA-256 locked IRS Notice 2025-08 / 2026-15 Assigned Cost Percentage tables — rejects
     custom weight inflation or unlisted component manipulation.
  2. Deterministic OBBBA §7701(a)(51) SFE/FIE ownership & control blocker (single SFE >=25%,
     aggregate SFE >=40%, SFE debt >=15%, effective IP/governance control, sanctions hits).
  3. CBP Form 7501 + Bill of Lading + Commercial Invoice + CBP MID origin & anti-transshipment
     cross-check (detects covered-nation MID mismatch or unruled upstream cell/wafer laundering).
  4. Strict fail-closed gate + bilateral dual-key Ed25519 co-signing (`supplier_perjury_officer`
     x `independent_ie_or_cpa`) + native OpenSSL RFC 3161 TSA + 6-year retention anchor.

Zero external Python dependencies (pure Python 3 stdlib + native openssl).
"""

from __future__ import annotations

import argparse
import csv
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
import json
from pathlib import Path
import re
import sys
from typing import Any, Mapping, Sequence

WORKSPACE_ROOT = Path(__file__).resolve().parents[2]
if str(WORKSPACE_ROOT) not in sys.path:
    sys.path.insert(0, str(WORKSPACE_ROOT))

from sovereign_core.attest import canonical_json, sha256_hex, utc_now_iso
from sovereign_core.cosign import (
    DEFAULT_KEY_DIR,
    append_chained_ledger,
    cosign_attestation,
    merkle_root_hex,
    render_cosigned_dossier,
    verify_cosigned_attestation,
)

ADAPTER_NAME = "pfe_macr_48e_seal"
SCHEMA_VERSION = "irs.2026_15.macr.v1"
PRIMARY_ROLE = "supplier_perjury_officer"
COUNTERPARTY_ROLE = "independent_ie_or_cpa"
CLIFF_DATE_2027 = "2027-01-01"
MANDATORY_RETENTION_YEARS = 6

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_US_EIN_RE = re.compile(r"^\d{2}-\d{7}$")
_FOREIGN_TIN_RE = re.compile(r"^[A-Z0-9][A-Z0-9\-/]{5,24}$")
_CBP_MID_RE = re.compile(r"^[A-Z]{2}[A-Z0-9]{4,13}$")
_US_STATES = frozenset(
    {
        "AL", "AK", "AZ", "AR", "CA", "CO", "CT", "DE", "FL", "GA",
        "HI", "ID", "IL", "IN", "IA", "KS", "KY", "LA", "ME", "MD",
        "MA", "MI", "MN", "MS", "MO", "MT", "NE", "NV", "NH", "NJ",
        "NM", "NY", "NC", "ND", "OH", "OK", "OR", "PA", "RI", "SC",
        "SD", "TN", "TX", "UT", "VT", "VA", "WA", "WV", "WI", "WY", "DC",
    }
)

COVERED_NATIONS = frozenset({"CN", "RU", "KP", "IR"})
TRANSSHIPMENT_WATCH_COUNTRIES = frozenset({"VN", "MY", "TH", "KH", "ID", "LA", "MX"})

# IRS Notice 2026-15 statutory minimum MACR percentages by (credit_section, tech_class, year).
STATUTORY_MACR_THRESHOLDS: dict[tuple[str, str], dict[int, Decimal]] = {
    ("48E", "EST"): {
        2026: Decimal("55.00"),
        2027: Decimal("60.00"),
        2028: Decimal("65.00"),
        2029: Decimal("70.00"),
        2030: Decimal("75.00"),
    },
    ("45Y", "EST"): {
        2026: Decimal("55.00"),
        2027: Decimal("60.00"),
        2028: Decimal("65.00"),
        2029: Decimal("70.00"),
        2030: Decimal("75.00"),
    },
    ("48E", "SOLAR"): {
        2026: Decimal("40.00"),
        2027: Decimal("45.00"),
        2028: Decimal("50.00"),
        2029: Decimal("55.00"),
        2030: Decimal("60.00"),
    },
    ("45Y", "SOLAR"): {
        2026: Decimal("40.00"),
        2027: Decimal("45.00"),
        2028: Decimal("50.00"),
        2029: Decimal("55.00"),
        2030: Decimal("60.00"),
    },
    ("48E", "WIND"): {
        2026: Decimal("40.00"),
        2027: Decimal("45.00"),
        2028: Decimal("50.00"),
        2029: Decimal("55.00"),
        2030: Decimal("60.00"),
    },
    ("45Y", "WIND"): {
        2026: Decimal("40.00"),
        2027: Decimal("45.00"),
        2028: Decimal("50.00"),
        2029: Decimal("55.00"),
        2030: Decimal("60.00"),
    },
    ("45X", "SOLAR"): {
        2026: Decimal("50.00"),
        2027: Decimal("55.00"),
        2028: Decimal("60.00"),
        2029: Decimal("65.00"),
        2030: Decimal("70.00"),
    },
    ("45X", "WIND"): {
        2026: Decimal("50.00"),
        2027: Decimal("55.00"),
        2028: Decimal("60.00"),
        2029: Decimal("65.00"),
        2030: Decimal("70.00"),
    },
    ("45X", "INVERTER"): {
        2026: Decimal("50.00"),
        2027: Decimal("55.00"),
        2028: Decimal("60.00"),
        2029: Decimal("65.00"),
        2030: Decimal("70.00"),
    },
    ("45X", "BATTERY"): {
        2026: Decimal("60.00"),
        2027: Decimal("65.00"),
        2028: Decimal("70.00"),
        2029: Decimal("75.00"),
        2030: Decimal("80.00"),
    },
    ("45X", "CRITICAL_MINERAL"): {
        2026: Decimal("60.00"),
        2027: Decimal("65.00"),
        2028: Decimal("70.00"),
        2029: Decimal("75.00"),
        2030: Decimal("80.00"),
    },
}

# Locked IRS Notice 2025-08 / Notice 2026-15 Assigned Cost Percentage Safe Harbor tables.
# Each table sums strictly to 100.00%.
NOTICE_2025_08_ASSIGNED_COST_TABLES: dict[str, dict[str, str]] = {
    "EST_GRID_SCALE": {
        "BESS_CELLS": "52.00",
        "BESS_PACK_HOUSING": "13.00",
        "BESS_THERMAL_MGMT": "6.00",
        "BESS_BMS": "4.00",
        "BESS_ENCLOSURE": "8.00",
        "BESS_INVERTER_PCS": "11.00",
        "BESS_TRANSFORMER_STRUCT": "6.00",
    },
    "SOLAR_UTILITY_TRACKER": {
        "PV_CELLS": "36.90",
        "PV_FRAME": "6.40",
        "PV_FRONT_GLASS": "5.90",
        "PV_ENCAPSULANT": "2.90",
        "PV_BACKSHEET": "2.80",
        "PV_JUNCTION_BOX": "3.20",
        "PV_INVERTER": "9.60",
        "PV_TRACKER_TORQUE_TUBE": "14.50",
        "PV_STRUCTURAL_PILES": "11.80",
        "PV_MODULE_ASSEMBLY": "6.00",
    },
    "WIND_LAND_BASED": {
        "WIND_BLADES": "23.40",
        "WIND_NACELLE_DRIVETRAIN": "47.50",
        "WIND_TOWER": "19.60",
        "WIND_FOUNDATION_FLANGE": "9.50",
    },
    "SEC45X_BATTERY_MODULE": {
        "BAT_CATHODE_ACTIVE": "38.00",
        "BAT_ANODE_GRAPHITE": "16.00",
        "BAT_ELECTROLYTE": "12.00",
        "BAT_SEPARATOR": "10.00",
        "BAT_CELL_CAN_TABS": "11.00",
        "BAT_MODULE_BMS_HARNESS": "13.00",
    },
    "SEC45X_SOLAR_INVERTER": {
        "INV_POWER_SEMIS": "34.00",
        "INV_MAGNETICS": "19.00",
        "INV_BUSBAR_CAPS": "17.00",
        "INV_CONTROL_PCB": "15.00",
        "INV_ENCLOSURE_COOLING": "15.00",
    },
}

NOTICE_2025_08_TABLE_SHA256 = sha256_hex(canonical_json(NOTICE_2025_08_ASSIGNED_COST_TABLES))

# OBBBA §7701(a)(51) Foreign-Influenced Entity (FIE) statutory hard thresholds.
SFE_SINGLE_EQUITY_LIMIT_PCT = Decimal("25.00")
SFE_AGG_EQUITY_LIMIT_PCT = Decimal("40.00")
SFE_DEBT_LIMIT_PCT = Decimal("15.00")


def _d(val: Any, field_name: str = "value") -> Decimal:
    if isinstance(val, bool):
        raise ValueError(f"Boolean is not a valid Decimal for {field_name}")
    try:
        d = Decimal(str(val).strip())
    except (InvalidOperation, ValueError, AttributeError) as exc:
        raise ValueError(f"Invalid Decimal for {field_name}: {val!r}") from exc
    if not d.is_finite():
        raise ValueError(f"Non-finite Decimal for {field_name}: {val!r}")
    return d


def _q2(val: Decimal) -> Decimal:
    return val.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def _is_hex64(val: Any) -> bool:
    return isinstance(val, str) and bool(_HEX64_RE.match(val.strip()))


def _valid_tax_id(tax_id: str, country: str) -> bool:
    tid = tax_id.strip().upper()
    if not tid:
        return False
    if country.upper() == "US":
        return bool(_US_EIN_RE.match(tid))
    return bool(_US_EIN_RE.match(tid) or _FOREIGN_TIN_RE.match(tid))


def get_statutory_min_macr_pct(
    credit_section: str,
    technology_class: str,
    applicable_year: int,
) -> Decimal:
    """Return exact IRS Notice 2026-15 minimum MACR percentage for (section, tech, year)."""
    sec = credit_section.strip().upper().lstrip("§")
    tech = technology_class.strip().upper()
    year_map = STATUTORY_MACR_THRESHOLDS.get((sec, tech))
    if year_map is None:
        raise ValueError(
            f"Unsupported (credit_section, technology_class): ({sec!r}, {tech!r})"
        )
    if applicable_year not in year_map:
        raise ValueError(
            f"Unsupported applicable_year {applicable_year} for ({sec}, {tech}); "
            f"supported years: {sorted(year_map)}"
        )
    return year_map[applicable_year]


def load_mpc_items_from_csv(csv_path: Path | str) -> list[dict[str, Any]]:
    """Parse Manufactured Product Component (MPC) line items from a BOM CSV file."""
    items: list[dict[str, Any]] = []
    with open(csv_path, "r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames:
            raise ValueError("Empty MPC BOM CSV file")
        for idx, row in enumerate(reader, start=1):
            norm = {k.strip().lower(): (v.strip() if v is not None else "") for k, v in row.items() if k}
            if not any(norm.values()):
                continue

            def _bool(key: str, default: bool = False) -> bool:
                raw = norm.get(key, "")
                if not raw:
                    return default
                return raw.lower() in {"1", "true", "yes", "y"}

            items.append(
                {
                    "mpc_code": norm.get("mpc_code") or f"MPC_{idx}",
                    "description": norm.get("description") or norm.get("mpc_code") or f"Item {idx}",
                    "assigned_cost_pct": norm.get("assigned_cost_pct") or "0",
                    "direct_material_usd": norm.get("direct_material_usd") or "0",
                    "direct_labor_usd": norm.get("direct_labor_usd") or "0",
                    "is_pfe_claimed": _bool("is_pfe_claimed", False),
                    "supplier_name": norm.get("supplier_name", ""),
                    "supplier_country": norm.get("supplier_country", "").upper(),
                    "supplier_tax_id": norm.get("supplier_tax_id", ""),
                    "origin_country": norm.get("origin_country", "").upper(),
                    "upstream_subcomponent_origin": norm.get("upstream_subcomponent_origin", "").upper(),
                    "is_imported": _bool("is_imported", norm.get("origin_country", "").upper() != "US"),
                    "sfe_single_equity_pct": norm.get("sfe_single_equity_pct") or "0",
                    "sfe_agg_equity_pct": norm.get("sfe_agg_equity_pct") or "0",
                    "sfe_debt_pct": norm.get("sfe_debt_pct") or "0",
                    "effective_control_ip_flag": _bool("effective_control_ip_flag", False),
                    "sanctions_hit_cnt": int(norm.get("sanctions_hit_cnt") or "0"),
                    "cbp_7501_sha256": norm.get("cbp_7501_sha256", ""),
                    "bol_sha256": norm.get("bol_sha256", ""),
                    "commercial_invoice_sha256": norm.get("commercial_invoice_sha256", ""),
                    "cbp_mid": norm.get("cbp_mid", "").upper(),
                    "cbp_hq_ruling_id": norm.get("cbp_hq_ruling_id", ""),
                    "factory_state": norm.get("factory_state", "").upper(),
                }
            )
    return items


def evaluate_macr_package(
    package: Mapping[str, Any],
    *,
    mpc_items_override: Sequence[Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Deterministically evaluate IRS Notice 2026-15 MACR, OBBBA PFE/FIE control, and CBP origin."""
    blockers: list[str] = []
    warnings: list[str] = []

    project_id = str(package.get("project_id", "")).strip()
    if not project_id:
        blockers.append("MISSING_PROJECT_OR_SKU_ID")
        project_id = "UNKNOWN"

    credit_section = str(package.get("credit_section", "")).strip().upper().lstrip("§")
    tech_class = str(package.get("technology_class", "")).strip().upper()
    try:
        applicable_year = int(package.get("applicable_year", 0))
    except (TypeError, ValueError):
        applicable_year = 0

    try:
        min_macr_pct = get_statutory_min_macr_pct(credit_section, tech_class, applicable_year)
    except ValueError as exc:
        blockers.append(f"INVALID_STATUTORY_CLASSIFICATION:{exc}")
        min_macr_pct = Decimal("100.00")

    calc_method = str(package.get("calc_method", "ASSIGNED_COST_SAFE_HARBOR")).strip().upper()
    if calc_method not in {"ASSIGNED_COST_SAFE_HARBOR", "DIRECT_COST_PATH"}:
        blockers.append(f"UNSUPPORTED_CALC_METHOD:{calc_method}")

    safe_harbor_table_id = str(package.get("safe_harbor_table_id", "")).strip().upper()
    locked_table: dict[str, str] | None = None
    if calc_method == "ASSIGNED_COST_SAFE_HARBOR":
        locked_table = NOTICE_2025_08_ASSIGNED_COST_TABLES.get(safe_harbor_table_id)
        if locked_table is None:
            blockers.append(f"UNKNOWN_NOTICE_2025_08_TABLE:{safe_harbor_table_id}")
        supplied_table_hash = str(package.get("notice_2025_08_table_sha256", "")).strip().lower()
        if supplied_table_hash and supplied_table_hash != NOTICE_2025_08_TABLE_SHA256:
            blockers.append("NOTICE_2025_08_TABLE_HASH_MISMATCH")

    sanctions_snapshot_sha256 = str(package.get("sanctions_lists_snapshot_sha256", "")).strip().lower()
    if not _is_hex64(sanctions_snapshot_sha256):
        blockers.append("MISSING_OR_INVALID_SANCTIONS_SNAPSHOT_SHA256")

    # Supplier Perjury Certification (IRS Notice 2026-15 mandatory written statement under penalties of perjury)
    supplier_cert = package.get("supplier_certification") or {}
    if not isinstance(supplier_cert, Mapping):
        supplier_cert = {}
    perjury_text = str(supplier_cert.get("perjury_declaration_text", "")).strip()
    perjury_officer = str(supplier_cert.get("officer_name", "")).strip()
    supplier_ein = str(supplier_cert.get("supplier_ein_or_tin", "")).strip()
    supplier_country = str(supplier_cert.get("supplier_country", "US")).strip().upper()
    if "under penalties of perjury" not in perjury_text.lower() or len(perjury_text) < 40:
        blockers.append("MISSING_STATUTORY_PENALTIES_OF_PERJURY_CLAUSE")
    if not perjury_officer:
        blockers.append("MISSING_SUPPLIER_PERJURY_OFFICER_NAME")
    if not _valid_tax_id(supplier_ein, supplier_country):
        blockers.append("INVALID_OR_MISSING_PRIMARY_SUPPLIER_TAX_ID")

    perjury_text_sha256 = sha256_hex(perjury_text.encode("utf-8")) if perjury_text else ""
    salt = f"{project_id}|{credit_section}|{applicable_year}"
    supplier_ein_salted_hash = sha256_hex(f"{salt}|{supplier_ein.upper()}".encode("utf-8"))

    # Retention check (mandatory >= 6 years per Notice 2026-15 & OBBBA)
    try:
        retention_years = int(package.get("retention_years", MANDATORY_RETENTION_YEARS))
    except (TypeError, ValueError):
        retention_years = 0
    if retention_years < MANDATORY_RETENTION_YEARS:
        blockers.append(
            f"RETENTION_BELOW_6YR_STATUTORY_FLOOR:got={retention_years}<{MANDATORY_RETENTION_YEARS}"
        )
    retention_until_utc = (
        f"{applicable_year + retention_years + 1}-04-15T23:59:59Z"
        if applicable_year >= 2025 and retention_years >= 6
        else "INVALID"
    )

    raw_items = mpc_items_override if mpc_items_override is not None else package.get("mpc_items", [])
    if not isinstance(raw_items, Sequence) or isinstance(raw_items, (str, bytes)) or len(raw_items) == 0:
        blockers.append("EMPTY_MPC_BOM_LINE_ITEMS")
        raw_items = []

    seen_codes: set[str] = set()
    total_assigned = Decimal("0")
    non_pfe_assigned = Decimal("0")
    total_direct_cost = Decimal("0")
    pfe_direct_cost = Decimal("0")
    non_pfe_certified_cnt = 0
    sfe_fie_red_flags_cnt = 0
    transshipment_mid_red_flags_cnt = 0
    evidence_leaves: list[tuple[str, str]] = []
    evaluated_items: list[dict[str, Any]] = []

    for idx, item in enumerate(raw_items, start=1):
        if not isinstance(item, Mapping):
            blockers.append(f"MALFORMED_MPC_ITEM_INDEX_{idx}")
            continue
        mpc_code = str(item.get("mpc_code", "")).strip().upper()
        if not mpc_code:
            blockers.append(f"MISSING_MPC_CODE_INDEX_{idx}")
            mpc_code = f"ITEM_{idx}"
        if mpc_code in seen_codes:
            blockers.append(f"DUPLICATE_MPC_CODE:{mpc_code}")
        seen_codes.add(mpc_code)

        is_pfe = bool(item.get("is_pfe_claimed", False))
        item_supplier_country = str(item.get("supplier_country", "")).strip().upper()
        item_supplier_tin = str(item.get("supplier_tax_id", "")).strip()
        origin_country = str(item.get("origin_country", "")).strip().upper()
        upstream_origin = str(item.get("upstream_subcomponent_origin", "")).strip().upper()
        is_imported = bool(item.get("is_imported", origin_country != "US"))
        cbp_mid = str(item.get("cbp_mid", "")).strip().upper()
        cbp_7501_sha = str(item.get("cbp_7501_sha256", "")).strip().lower()
        bol_sha = str(item.get("bol_sha256", "")).strip().lower()
        inv_sha = str(item.get("commercial_invoice_sha256", "")).strip().lower()
        cbp_ruling = str(item.get("cbp_hq_ruling_id", "")).strip()
        factory_state = str(item.get("factory_state", "")).strip().upper()

        item_flags: list[str] = []

        # Cost validation
        assigned_pct = Decimal("0")
        direct_mat = Decimal("0")
        direct_lab = Decimal("0")
        if calc_method == "ASSIGNED_COST_SAFE_HARBOR":
            try:
                assigned_pct = _d(item.get("assigned_cost_pct", "0"), f"{mpc_code}.assigned_cost_pct")
            except ValueError as exc:
                blockers.append(str(exc))
                assigned_pct = Decimal("0")
            if locked_table is not None:
                if mpc_code not in locked_table:
                    blockers.append(f"UNLISTED_NOTICE_2025_08_MPC_CODE:{mpc_code}")
                else:
                    expected_pct = Decimal(locked_table[mpc_code])
                    if assigned_pct != expected_pct:
                        blockers.append(
                            f"ASSIGNED_COST_TABLE_TAMPER_DETECTED:{mpc_code}:"
                            f"supplied={assigned_pct}!=statutory={expected_pct}"
                        )
            total_assigned += assigned_pct
        else:
            try:
                direct_mat = _d(item.get("direct_material_usd", "0"), f"{mpc_code}.direct_material_usd")
                direct_lab = _d(item.get("direct_labor_usd", "0"), f"{mpc_code}.direct_labor_usd")
            except ValueError as exc:
                blockers.append(str(exc))
                direct_mat = Decimal("0")
                direct_lab = Decimal("0")
            if direct_mat < 0 or direct_lab < 0:
                blockers.append(f"NEGATIVE_DIRECT_COST:{mpc_code}")
            if credit_section == "45X":
                if bool(item.get("claim_labor_in_45x_macr", False)) and direct_lab > 0:
                    blockers.append(f"SECTION_45X_DIRECT_LABOR_FORBIDDEN_IN_MACR:{mpc_code}")
                elif direct_lab > 0:
                    warnings.append(
                        f"SECTION_45X_LABOR_EXCLUDED_FROM_MACR:{mpc_code}:ignored_labor_usd={_q2(direct_lab)}"
                    )
                eligible_cost = direct_mat
            else:
                eligible_cost = direct_mat + direct_lab
            total_direct_cost += eligible_cost

        # OBBBA §7701(a)(51) SFE/FIE + CBP origin checks on every non-PFE claimed component
        if not is_pfe:
            try:
                single_eq = _d(item.get("sfe_single_equity_pct", "0"), f"{mpc_code}.sfe_single_equity_pct")
                agg_eq = _d(item.get("sfe_agg_equity_pct", "0"), f"{mpc_code}.sfe_agg_equity_pct")
                debt_pct = _d(item.get("sfe_debt_pct", "0"), f"{mpc_code}.sfe_debt_pct")
            except ValueError as exc:
                blockers.append(str(exc))
                single_eq = Decimal("100")
                agg_eq = Decimal("100")
                debt_pct = Decimal("100")

            eff_ctrl = bool(item.get("effective_control_ip_flag", False)) or bool(
                item.get("sfe_board_appointment_right", False)
            )
            try:
                sanctions_hits = int(item.get("sanctions_hit_cnt", 0))
            except (TypeError, ValueError):
                sanctions_hits = 1

            if not _valid_tax_id(item_supplier_tin, item_supplier_country or origin_country):
                flag = f"MISSING_OR_INVALID_SUPPLIER_TAX_ID:{mpc_code}"
                item_flags.append(flag)
                blockers.append(flag)

            if item_supplier_country in COVERED_NATIONS or origin_country in COVERED_NATIONS:
                flag = f"COVERED_NATION_OR_SFE_CLAIMED_NON_PFE:{mpc_code}"
                item_flags.append(flag)
                blockers.append(flag)
                sfe_fie_red_flags_cnt += 1

            if single_eq >= SFE_SINGLE_EQUITY_LIMIT_PCT:
                flag = f"OBBBA_FIE_SINGLE_SFE_EQUITY_GE_25PCT:{mpc_code}:{single_eq}%"
                item_flags.append(flag)
                blockers.append(flag)
                sfe_fie_red_flags_cnt += 1

            if agg_eq >= SFE_AGG_EQUITY_LIMIT_PCT:
                flag = f"OBBBA_FIE_AGGREGATE_SFE_EQUITY_GE_40PCT:{mpc_code}:{agg_eq}%"
                item_flags.append(flag)
                blockers.append(flag)
                sfe_fie_red_flags_cnt += 1

            if debt_pct >= SFE_DEBT_LIMIT_PCT:
                flag = f"OBBBA_FIE_SFE_DEBT_GE_15PCT:{mpc_code}:{debt_pct}%"
                item_flags.append(flag)
                blockers.append(flag)
                sfe_fie_red_flags_cnt += 1

            if eff_ctrl:
                flag = f"OBBBA_FIE_EFFECTIVE_CONTROL_IP_OR_GOVERNANCE:{mpc_code}"
                item_flags.append(flag)
                blockers.append(flag)
                sfe_fie_red_flags_cnt += 1

            if sanctions_hits > 0:
                flag = f"SANCTIONS_OR_UFLPA_ENTITY_HIT:{mpc_code}:hits={sanctions_hits}"
                item_flags.append(flag)
                blockers.append(flag)
                sfe_fie_red_flags_cnt += 1

            # CBP 7501 / BOL / MID origin & anti-transshipment verification
            if not _is_hex64(inv_sha):
                flag = f"MISSING_COMMERCIAL_INVOICE_SHA256:{mpc_code}"
                item_flags.append(flag)
                blockers.append(flag)

            if is_imported:
                if not _is_hex64(cbp_7501_sha):
                    flag = f"MISSING_CBP_7501_SHA256:{mpc_code}"
                    item_flags.append(flag)
                    blockers.append(flag)
                if not _is_hex64(bol_sha):
                    flag = f"MISSING_BOL_SHA256:{mpc_code}"
                    item_flags.append(flag)
                    blockers.append(flag)
                if not _CBP_MID_RE.match(cbp_mid):
                    flag = f"INVALID_OR_MISSING_CBP_MID:{mpc_code}"
                    item_flags.append(flag)
                    blockers.append(flag)
                    transshipment_mid_red_flags_cnt += 1
                else:
                    mid_prefix = cbp_mid[:2]
                    if mid_prefix != origin_country:
                        flag = (
                            f"CBP_MID_COUNTRY_MISMATCH_TRANSSHIPMENT_FLAG:{mpc_code}:"
                            f"mid={mid_prefix}!=origin={origin_country}"
                        )
                        item_flags.append(flag)
                        blockers.append(flag)
                        transshipment_mid_red_flags_cnt += 1
                    if mid_prefix in COVERED_NATIONS:
                        flag = f"CBP_MID_COVERED_NATION_ORIGIN:{mpc_code}:mid={cbp_mid}"
                        item_flags.append(flag)
                        blockers.append(flag)
                        transshipment_mid_red_flags_cnt += 1

                if (
                    origin_country in TRANSSHIPMENT_WATCH_COUNTRIES
                    and upstream_origin in COVERED_NATIONS
                    and not cbp_ruling
                ):
                    flag = (
                        f"TRANSSHIPMENT_COVERED_NATION_UPSTREAM_FLAG:{mpc_code}:"
                        f"{upstream_origin}->{origin_country}_no_cbp_ruling"
                    )
                    item_flags.append(flag)
                    blockers.append(flag)
                    transshipment_mid_red_flags_cnt += 1
            else:
                if origin_country != "US" or factory_state not in _US_STATES:
                    flag = f"INVALID_US_DOMESTIC_FACTORY_LOCATION:{mpc_code}"
                    item_flags.append(flag)
                    blockers.append(flag)

            if not item_flags:
                non_pfe_certified_cnt += 1
                if calc_method == "ASSIGNED_COST_SAFE_HARBOR":
                    non_pfe_assigned += assigned_pct
            else:
                if calc_method == "DIRECT_COST_PATH":
                    pfe_direct_cost += eligible_cost
        else:
            if calc_method == "DIRECT_COST_PATH":
                pfe_direct_cost += eligible_cost

        evidence_digest = sha256_hex(
            f"{mpc_code}|{origin_country}|{cbp_mid}|{cbp_7501_sha}|{bol_sha}|{inv_sha}".encode("utf-8")
        )
        evidence_leaves.append((mpc_code, evidence_digest))
        evaluated_items.append(
            {
                "mpc_code": mpc_code,
                "is_pfe_claimed": is_pfe,
                "origin_country": origin_country,
                "cbp_mid": cbp_mid or "US-DOMESTIC",
                "assigned_cost_pct": str(_q2(assigned_pct)),
                "direct_material_usd": str(_q2(direct_mat)),
                "direct_labor_usd": str(_q2(direct_lab)),
                "flags": item_flags,
            }
        )

    # Verify table completeness in ASSIGNED_COST_SAFE_HARBOR
    if calc_method == "ASSIGNED_COST_SAFE_HARBOR" and locked_table is not None:
        missing_mpcs = sorted(set(locked_table.keys()) - seen_codes)
        if missing_mpcs:
            blockers.append(f"INCOMPLETE_NOTICE_2025_08_BOM_MISSING_MPCS:{','.join(missing_mpcs)}")
        if total_assigned != Decimal("100.00"):
            blockers.append(f"ASSIGNED_COST_TOTAL_NOT_100PCT:sum={_q2(total_assigned)}")

    # Compute exact Decimal MACR %
    if calc_method == "ASSIGNED_COST_SAFE_HARBOR":
        if total_assigned > 0:
            computed_macr_pct = _q2((non_pfe_assigned / total_assigned) * Decimal("100"))
        else:
            computed_macr_pct = Decimal("0.00")
            blockers.append("ZERO_TOTAL_ASSIGNED_COST_WEIGHT")
    else:
        if total_direct_cost > 0:
            non_pfe_direct = total_direct_cost - pfe_direct_cost
            computed_macr_pct = _q2((non_pfe_direct / total_direct_cost) * Decimal("100"))
        else:
            computed_macr_pct = Decimal("0.00")
            blockers.append("ZERO_TOTAL_DIRECT_COST")

    margin_above_cliff = _q2(computed_macr_pct - min_macr_pct)
    if computed_macr_pct < min_macr_pct:
        blockers.append(
            f"MACR_BELOW_STATUTORY_THRESHOLD:{computed_macr_pct}%<{min_macr_pct}%"
            f"_for_{credit_section}_{tech_class}_{applicable_year}"
        )

    macr_pass = len(blockers) == 0 and computed_macr_pct >= min_macr_pct
    merkle_root = merkle_root_hex(evidence_leaves)

    payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "credit_section": credit_section,
        "technology_class": tech_class,
        "applicable_year": applicable_year,
        "statutory_min_macr_pct": str(_q2(min_macr_pct)),
        "calc_method": calc_method,
        "safe_harbor_table_id": safe_harbor_table_id or "DIRECT_COST",
        "notice_2025_08_table_sha256": NOTICE_2025_08_TABLE_SHA256,
        "sanctions_lists_snapshot_sha256": sanctions_snapshot_sha256,
        "computed_macr_pct": str(computed_macr_pct),
        "margin_above_cliff_pct": str(margin_above_cliff),
        "macr_pass": macr_pass,
        "mpc_line_items_cnt": len(evaluated_items),
        "non_pfe_certified_cnt": non_pfe_certified_cnt,
        "sfe_fie_control_red_flags_cnt": sfe_fie_red_flags_cnt,
        "transshipment_mid_red_flags_cnt": transshipment_mid_red_flags_cnt,
        "supplier_ein_salted_hash": supplier_ein_salted_hash,
        "perjury_declaration_text_sha256": perjury_text_sha256,
        "external_cbp_and_invoice_merkle_root": merkle_root,
        "retention_years": retention_years,
        "retention_until_utc": retention_until_utc,
    }

    return {
        "adapter": ADAPTER_NAME,
        "project_id": project_id,
        "subject": f"proj:{project_id}|sec:{credit_section}|tech:{tech_class}|yr:{applicable_year}",
        "macr_pass": macr_pass,
        "verdict": "PASS_MACR_SAFE_HARBOR_SEALED" if macr_pass else "HOLD_MACR_FAIL_CLOSED",
        "exit_code": 0 if macr_pass else 2,
        "blockers": blockers,
        "warnings": warnings,
        "evaluated_items": evaluated_items,
        "payload": payload,
    }


def render_macr_dossier(
    evaluation: Mapping[str, Any],
    cert: dict[str, Any] | None,
) -> tuple[str, str]:
    """Render 1-page zero-CDN dark-mode HTML & Markdown IRS Notice 2026-15 MACR dossier."""
    p = evaluation["payload"]
    passed = bool(evaluation["macr_pass"]) and cert is not None
    headline_metrics = [
        (
            "Notice 2026-15 MACR Margin",
            f"{p['computed_macr_pct']}% vs {p['statutory_min_macr_pct']}% ({p['margin_above_cliff_pct']}%)",
        ),
        (
            "OBBBA §7701(a)(51) SFE/FIE Gate",
            f"{p['sfe_fie_control_red_flags_cnt']} Red Flags | {p['non_pfe_certified_cnt']}/{p['mpc_line_items_cnt']} Non-PFE",
        ),
        (
            "CBP 7501 / MID Origin Merkle Lock",
            f"{p['transshipment_mid_red_flags_cnt']} Flags | {p['external_cbp_and_invoice_merkle_root'][:14]}...",
        ),
        (
            "6-Year Dual-Key & TSA Anchor",
            f"Retain -> {p['retention_until_utc'][:10]}" if passed else "BLOCKED (UNSEALED)",
        ),
    ]

    bom_lines = [
        f"{it['mpc_code']:<24} | PFE={str(it['is_pfe_claimed']):<5} | Orig={it['origin_country']:<2} | "
        f"MID={it['cbp_mid']:<15} | Wt={it['assigned_cost_pct']:>6}% | "
        f"Flags={','.join(it['flags']) if it['flags'] else 'CLEAN'}"
        for it in evaluation["evaluated_items"]
    ]
    sections = [
        (
            "Statutory Classification & Safe Harbor Computation",
            json.dumps(
                {
                    "credit_section": p["credit_section"],
                    "technology_class": p["technology_class"],
                    "applicable_year": p["applicable_year"],
                    "calc_method": p["calc_method"],
                    "safe_harbor_table_id": p["safe_harbor_table_id"],
                    "notice_2025_08_table_sha256": p["notice_2025_08_table_sha256"],
                    "computed_macr_pct": p["computed_macr_pct"],
                    "statutory_min_macr_pct": p["statutory_min_macr_pct"],
                    "margin_above_cliff_pct": p["margin_above_cliff_pct"],
                    "retention_until_utc": p["retention_until_utc"],
                },
                indent=2,
            ),
        ),
        (
            "MPC BOM Origin, OBBBA SFE/FIE & CBP MID Verification",
            "\n".join(bom_lines) or "(no MPC items)",
        ),
        (
            "Fail-Closed Blockers & Advisories",
            (
                "BLOCKERS:\n- " + "\n- ".join(evaluation["blockers"])
                if evaluation["blockers"]
                else "NONE — 100% IRS Notice 2026-15 & OBBBA §7701(a)(51) Gate Cleared."
            )
            + (
                "\n\nWARNINGS:\n- " + "\n- ".join(evaluation["warnings"])
                if evaluation["warnings"]
                else ""
            ),
        ),
    ]
    return render_cosigned_dossier(
        cert,
        title=f"MACR-Gate-48E — IRS Notice 2026-15 PFE Safe Harbor ({p['credit_section']} {p['technology_class']} {p['applicable_year']})",
        subject=evaluation["subject"],
        headline_metrics=headline_metrics,
        sections=sections,
        badge_text=(
            "MACR PASS · BILATERAL ED25519 + RFC 3161 TSA (6-YR)"
            if passed
            else "HOLD · FAIL-CLOSED (UNSEALED)"
        ),
        status_tone="ok" if passed else "fail",
    )


def seal_macr_attestation(
    package: Mapping[str, Any],
    *,
    mpc_items_override: Sequence[Mapping[str, Any]] | None = None,
    supplier_key_dir: Path = DEFAULT_KEY_DIR / "supplier",
    ie_cpa_key_dir: Path = DEFAULT_KEY_DIR / "ie_cpa",
    ledger_path: Path | None = None,
    nonce: str = "",
    deterministic_tsq: bool = False,
) -> dict[str, Any]:
    """Evaluate and (only on 100% PASS) bilaterally co-sign an IRS Notice 2026-15 MACR bundle."""
    evaluation = evaluate_macr_package(package, mpc_items_override=mpc_items_override)
    cert: dict[str, Any] | None = None
    ledger_record: dict[str, Any] | None = None

    if evaluation["macr_pass"]:
        deal_nonce = nonce or str(package.get("deal_ref", evaluation["project_id"]))
        cert = cosign_attestation(
            ADAPTER_NAME,
            evaluation["subject"],
            evaluation["payload"],
            primary_role=PRIMARY_ROLE,
            primary_key_dir=Path(supplier_key_dir),
            counterparty_role=COUNTERPARTY_ROLE,
            counterparty_key_dir=Path(ie_cpa_key_dir),
            nonce=deal_nonce,
            deterministic_tsq=deterministic_tsq,
        )
        if ledger_path is not None:
            p = evaluation["payload"]
            ledger_record = append_chained_ledger(
                {
                    "adapter": ADAPTER_NAME,
                    "subject": evaluation["subject"],
                    "cert_id": cert["cert_id"],
                    "payload_sha256": cert["payload_sha256"],
                    "credit_section": p["credit_section"],
                    "technology_class": p["technology_class"],
                    "applicable_year": p["applicable_year"],
                    "computed_macr_pct": p["computed_macr_pct"],
                    "statutory_min_macr_pct": p["statutory_min_macr_pct"],
                    "primary_fp": cert["primary"]["key_fingerprint"],
                    "counterparty_fp": cert["counterparty"]["key_fingerprint"],
                    "tsq_sha256": cert["rfc3161_tsa"]["tsq_sha256"],
                },
                ledger_path=Path(ledger_path),
            )

    md_text, html_text = render_macr_dossier(evaluation, cert)
    return {
        "macr_pass": evaluation["macr_pass"],
        "verdict": evaluation["verdict"],
        "exit_code": evaluation["exit_code"],
        "evaluation": evaluation,
        "certificate": cert,
        "ledger_record": ledger_record,
        "dossier_md": md_text,
        "dossier_html": html_text,
    }


def verify_macr_bundle(
    cert: dict[str, Any],
    *,
    ca_file: Path | None = None,
) -> tuple[bool, str]:
    """Independently verify a MACR-Gate-48E bilateral Ed25519 + RFC 3161 TSA certificate offline."""
    ok, reason = verify_cosigned_attestation(
        cert,
        require_distinct_keys=True,
        expected_roles=(PRIMARY_ROLE, COUNTERPARTY_ROLE),
        ca_file=ca_file,
    )
    if not ok:
        return False, reason
    if cert.get("adapter") != ADAPTER_NAME:
        return False, "unexpected_adapter"
    payload = cert.get("payload") or {}
    if payload.get("schema_version") != SCHEMA_VERSION:
        return False, "unexpected_payload_schema"
    if payload.get("notice_2025_08_table_sha256") != NOTICE_2025_08_TABLE_SHA256:
        return False, "notice_2025_08_table_sha256_mismatch"
    if payload.get("macr_pass") is not True:
        return False, "payload_macr_pass_not_true"
    if int(payload.get("retention_years", 0)) < MANDATORY_RETENTION_YEARS:
        return False, "retention_years_below_6"
    return True, "VERIFIED_BILATERAL_ED25519_RFC3161"


def build_sample_macr_package(
    *,
    credit_section: str = "48E",
    technology_class: str = "EST",
    applicable_year: int = 2027,
    calc_method: str = "ASSIGNED_COST_SAFE_HARBOR",
    fail_mode: str | None = None,
) -> dict[str, Any]:
    """Generate realistic IRS Notice 2026-15 test packages (pass or adversarial fail modes)."""
    def _h(tag: str) -> str:
        return sha256_hex(f"macr-sample:{tag}".encode("utf-8"))

    if calc_method == "DIRECT_COST_PATH" and credit_section == "45X":
        items = [
            {
                "mpc_code": "BAT_CATHODE_ACTIVE",
                "description": "LFP Cathode Active Material (US Refined)",
                "direct_material_usd": "420000.00",
                "direct_labor_usd": "35000.00",
                "is_pfe_claimed": False,
                "supplier_name": "Midwest Cathode Materials LLC",
                "supplier_country": "US",
                "supplier_tax_id": "84-3920145",
                "origin_country": "US",
                "is_imported": False,
                "factory_state": "OH",
                "sfe_single_equity_pct": "0.00",
                "sfe_agg_equity_pct": "0.00",
                "sfe_debt_pct": "0.00",
                "effective_control_ip_flag": False,
                "sanctions_hit_cnt": 0,
                "commercial_invoice_sha256": _h("inv-cathode"),
            },
            {
                "mpc_code": "BAT_SEPARATOR",
                "description": "Polyolefin Separator Film (Korea)",
                "direct_material_usd": "260000.00",
                "direct_labor_usd": "12000.00",
                "is_pfe_claimed": False,
                "supplier_name": "HanSol Energy Films Co Ltd",
                "supplier_country": "KR",
                "supplier_tax_id": "KR-124-81-55210",
                "origin_country": "KR",
                "is_imported": True,
                "cbp_mid": "KRHANSOL124SEO",
                "cbp_7501_sha256": _h("7501-sep"),
                "bol_sha256": _h("bol-sep"),
                "commercial_invoice_sha256": _h("inv-sep"),
                "sfe_single_equity_pct": "5.00",
                "sfe_agg_equity_pct": "8.00",
                "sfe_debt_pct": "0.00",
                "effective_control_ip_flag": False,
                "sanctions_hit_cnt": 0,
            },
            {
                "mpc_code": "BAT_ANODE_GRAPHITE",
                "description": "Synthetic Graphite Anode (PFE Disclosed)",
                "direct_material_usd": "320000.00",
                "direct_labor_usd": "0.00",
                "is_pfe_claimed": True,
                "supplier_name": "Disclosed Foreign Anode Co",
                "supplier_country": "CN",
                "supplier_tax_id": "CN-9131000000001",
                "origin_country": "CN",
                "is_imported": True,
                "cbp_mid": "CNDISCANO123SH",
                "cbp_7501_sha256": _h("7501-anode"),
                "bol_sha256": _h("bol-anode"),
                "commercial_invoice_sha256": _h("inv-anode"),
            },
        ]
        table_id = ""
    else:
        # EST_GRID_SCALE Notice 2025-08 Assigned Cost %:
        # Non-PFE = CELLS (52) + BMS (4) + ENCLOSURE (8) + PCS (11) = 75% (>=60% 2027, >=65% 2028)
        # Or make cells non-PFE Korean/US (52%) + PCS US (11%) + BMS US (4%) = 67.00%
        table_id = "EST_GRID_SCALE"
        items = [
            {
                "mpc_code": "BESS_CELLS",
                "description": "LFP Prismatic Cells (South Korea Fab)",
                "assigned_cost_pct": "52.00",
                "is_pfe_claimed": False,
                "supplier_name": "K-Volt Storage Cell Corp",
                "supplier_country": "KR",
                "supplier_tax_id": "KR-208-81-99412",
                "origin_country": "KR",
                "upstream_subcomponent_origin": "KR",
                "is_imported": True,
                "cbp_mid": "KRKVOLT208CHEO",
                "cbp_7501_sha256": _h("7501-cells"),
                "bol_sha256": _h("bol-cells"),
                "commercial_invoice_sha256": _h("inv-cells"),
                "sfe_single_equity_pct": "4.50",
                "sfe_agg_equity_pct": "9.00",
                "sfe_debt_pct": "3.00",
                "effective_control_ip_flag": False,
                "sanctions_hit_cnt": 0,
            },
            {
                "mpc_code": "BESS_PACK_HOUSING",
                "description": "Aluminum Pack Modules (PFE Disclosed)",
                "assigned_cost_pct": "13.00",
                "is_pfe_claimed": True,
                "supplier_name": "Eastern Pack Metal Ltd",
                "supplier_country": "CN",
                "supplier_tax_id": "CN-9144030011223",
                "origin_country": "CN",
                "is_imported": True,
                "cbp_mid": "CNEASTPK440SZ",
                "cbp_7501_sha256": _h("7501-pack"),
                "bol_sha256": _h("bol-pack"),
                "commercial_invoice_sha256": _h("inv-pack"),
            },
            {
                "mpc_code": "BESS_THERMAL_MGMT",
                "description": "Liquid Chiller Loop (PFE Disclosed)",
                "assigned_cost_pct": "6.00",
                "is_pfe_claimed": True,
                "supplier_name": "Pacific Thermal Assemblies",
                "supplier_country": "CN",
                "supplier_tax_id": "CN-9132050099881",
                "origin_country": "CN",
                "is_imported": True,
                "cbp_mid": "CNPACTHM320SU",
                "cbp_7501_sha256": _h("7501-thm"),
                "bol_sha256": _h("bol-thm"),
                "commercial_invoice_sha256": _h("inv-thm"),
            },
            {
                "mpc_code": "BESS_BMS",
                "description": "US Battery Management Controller",
                "assigned_cost_pct": "4.00",
                "is_pfe_claimed": False,
                "supplier_name": "LoneStar Grid Controls Inc",
                "supplier_country": "US",
                "supplier_tax_id": "75-2849103",
                "origin_country": "US",
                "is_imported": False,
                "factory_state": "TX",
                "sfe_single_equity_pct": "0.00",
                "sfe_agg_equity_pct": "0.00",
                "sfe_debt_pct": "0.00",
                "effective_control_ip_flag": False,
                "sanctions_hit_cnt": 0,
                "commercial_invoice_sha256": _h("inv-bms"),
            },
            {
                "mpc_code": "BESS_ENCLOSURE",
                "description": "Steel 20ft Enclosure (PFE Disclosed)",
                "assigned_cost_pct": "8.00",
                "is_pfe_claimed": True,
                "supplier_name": "Harbor Box Fabrication Ltd",
                "supplier_country": "CN",
                "supplier_tax_id": "CN-9137020066112",
                "origin_country": "CN",
                "is_imported": True,
                "cbp_mid": "CNHARBOX370QD",
                "cbp_7501_sha256": _h("7501-enc"),
                "bol_sha256": _h("bol-enc"),
                "commercial_invoice_sha256": _h("inv-enc"),
            },
            {
                "mpc_code": "BESS_INVERTER_PCS",
                "description": "Grid-Forming Power Conversion System (US)",
                "assigned_cost_pct": "11.00",
                "is_pfe_claimed": False,
                "supplier_name": "Heartland Power Electronics Inc",
                "supplier_country": "US",
                "supplier_tax_id": "36-4918204",
                "origin_country": "US",
                "is_imported": False,
                "factory_state": "IL",
                "sfe_single_equity_pct": "0.00",
                "sfe_agg_equity_pct": "0.00",
                "sfe_debt_pct": "0.00",
                "effective_control_ip_flag": False,
                "sanctions_hit_cnt": 0,
                "commercial_invoice_sha256": _h("inv-pcs"),
            },
            {
                "mpc_code": "BESS_TRANSFORMER_STRUCT",
                "description": "Pad-Mount Step-Up Transformer (PFE Disclosed)",
                "assigned_cost_pct": "6.00",
                "is_pfe_claimed": True,
                "supplier_name": "Delta Magnetics Ltd",
                "supplier_country": "CN",
                "supplier_tax_id": "CN-9144010055442",
                "origin_country": "CN",
                "is_imported": True,
                "cbp_mid": "CNDELMAG440GZ",
                "cbp_7501_sha256": _h("7501-xfmr"),
                "bol_sha256": _h("bol-xfmr"),
                "commercial_invoice_sha256": _h("inv-xfmr"),
            },
        ]

    if fail_mode == "cliff_breach":
        # Flip BESS_INVERTER_PCS (11%) to PFE -> non-PFE drops from 67% to 56% (< 60% 2027 EST cliff!)
        for it in items:
            if it["mpc_code"] == "BESS_INVERTER_PCS":
                it["is_pfe_claimed"] = True
    elif fail_mode == "fie_control":
        # Inject OBBBA §7701(a)(51) SFE equity/debt/IP control violation on cells
        items[0]["sfe_single_equity_pct"] = "26.00"
        items[0]["sfe_debt_pct"] = "18.00"
        items[0]["effective_control_ip_flag"] = True
    elif fail_mode == "transshipment":
        # Inject Vietnam transshipment with CN MID & CN upstream cell origin without CBP HQ ruling
        items[0]["origin_country"] = "VN"
        items[0]["supplier_country"] = "VN"
        items[0]["cbp_mid"] = "CNFAKECELL99SZ"
        items[0]["upstream_subcomponent_origin"] = "CN"

    return {
        "project_id": f"TX-CI-{technology_class}-{applicable_year}-01",
        "deal_ref": f"TCI-6418-{applicable_year}-9001",
        "credit_section": credit_section,
        "technology_class": technology_class,
        "applicable_year": applicable_year,
        "calc_method": calc_method,
        "safe_harbor_table_id": table_id,
        "notice_2025_08_table_sha256": NOTICE_2025_08_TABLE_SHA256,
        "sanctions_lists_snapshot_sha256": _h("ofac-bis-uflpa-2026-12-06"),
        "retention_years": 6,
        "supplier_certification": {
            "officer_name": "Elena Vasquez, VP Supply Chain Compliance",
            "supplier_ein_or_tin": "75-2849103",
            "supplier_country": "US",
            "perjury_declaration_text": (
                "Under penalties of perjury, I declare that I have examined this Material "
                "Assistance Cost Ratio certification and accompanying CBP 7501/MID records, "
                "and to the best of my knowledge and belief they are true, correct, and complete "
                "pursuant to IRS Notice 2026-15 and IRC §7701(a)(51)."
            ),
        },
        "mpc_items": items,
    }


def _cli(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="MACR-Gate-48E: IRS Notice 2026-15 PFE MACR Safe Harbor & Bilateral Ed25519 Sealer"
    )
    parser.add_argument("--package", type=Path, help="Input MACR JSON package path")
    parser.add_argument("--bom-csv", type=Path, help="Optional MPC BOM CSV overriding package.mpc_items")
    parser.add_argument("--verify", type=Path, help="Offline verify an existing bilateral certificate.json")
    parser.add_argument("--supplier-keys", type=Path, default=DEFAULT_KEY_DIR / "supplier")
    parser.add_argument("--ie-cpa-keys", type=Path, default=DEFAULT_KEY_DIR / "ie_cpa")
    parser.add_argument("--ledger", type=Path, help="Optional hash-chained JSONL ledger path")
    parser.add_argument("--out-dir", type=Path, help="Directory to write certificate.json, dossier.html, dossier.md")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)

    if args.verify is not None:
        try:
            cert = json.loads(args.verify.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"ERROR: failed to read certificate JSON: {exc}", file=sys.stderr)
            return 3
        ok, reason = verify_macr_bundle(cert)
        if args.format == "json":
            print(json.dumps({"verified": ok, "reason": reason, "cert_id": cert.get("cert_id")}, indent=2))
        else:
            print(f"VERIFY={'PASS' if ok else 'FAIL'} reason={reason} cert_id={cert.get('cert_id')}")
        return 0 if ok else 2

    if args.package is None:
        parser.error("Provide --package <file.json> or --verify <certificate.json>")

    try:
        pkg = json.loads(args.package.read_text(encoding="utf-8"))
        mpc_override = load_mpc_items_from_csv(args.bom_csv) if args.bom_csv else None
    except Exception as exc:
        print(f"ERROR: malformed input: {exc}", file=sys.stderr)
        return 3

    res = seal_macr_attestation(
        pkg,
        mpc_items_override=mpc_override,
        supplier_key_dir=args.supplier_keys,
        ie_cpa_key_dir=args.ie_cpa_keys,
        ledger_path=args.ledger,
    )

    if args.out_dir is not None:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        (args.out_dir / "dossier.md").write_text(res["dossier_md"], encoding="utf-8")
        (args.out_dir / "dossier.html").write_text(res["dossier_html"], encoding="utf-8")
        (args.out_dir / "evaluation.json").write_text(
            json.dumps(res["evaluation"], indent=2), encoding="utf-8"
        )
        if res["certificate"] is not None:
            (args.out_dir / "certificate.json").write_text(
                json.dumps(res["certificate"], indent=2), encoding="utf-8"
            )

    if args.format == "json":
        summary = {
            "macr_pass": res["macr_pass"],
            "verdict": res["verdict"],
            "exit_code": res["exit_code"],
            "payload": res["evaluation"]["payload"],
            "blockers": res["evaluation"]["blockers"],
            "cert_id": res["certificate"]["cert_id"] if res["certificate"] else None,
        }
        print(json.dumps(summary, indent=2))
    else:
        p = res["evaluation"]["payload"]
        print(
            f"[{res['verdict']}] {p['credit_section']} {p['technology_class']} {p['applicable_year']} | "
            f"MACR={p['computed_macr_pct']}% (min {p['statutory_min_macr_pct']}%) | "
            f"blockers={len(res['evaluation']['blockers'])}"
        )
        for b in res["evaluation"]["blockers"]:
            print(f"  BLOCKER: {b}")

    return int(res["exit_code"])


if __name__ == "__main__":
    raise SystemExit(_cli())
