#!/usr/bin/env python3
"""Adapter #11: PPWR-Seal-2027 — EU PPWR (EU) 2025/40 Food-Contact PFAS, Anti-Drift BOM & Art. 39 DoC Sealer.

Statutory anchors:
  - Regulation (EU) 2025/40 (Packaging and Packaging Waste Regulation — PPWR):
      * 2026-08-12: Zero sell-through buffer application of Art. 5 food-contact PFAS & heavy
        metals restrictions and Art. 38–39 / Annex VII–VIII EU Declaration of Conformity (DoC).
      * 2027-02-12: Article 68 mandatory EU-27 member state administrative fines live
        (Germany VerpackDG §66 up to €200k; France; Spain/Portugal up to €3.5M–€5M).
      * 2028-02-12: Article 24 e-commerce / grouped / transport packaging void-space <= 50%.
  - Article 5 chemical limits (exact Decimal):
      * Single targeted non-polymeric PFAS <= 25.00 ppb (ug/kg)
      * Sum of targeted non-polymeric PFAS <= 250.00 ppb (ug/kg)
      * Total fluorine / total PFAS (including polymeric) < 50.00 ppm (mg/kg); if total
        fluorine >= 50.00 ppm, proof of non-PFAS fluorine speciation + targeted LC-MS/MS
        showing PFAS-attributed fluorine < 50.00 ppm is mandatory.
      * Heavy metals (Pb + Cd + Hg + Cr6+) <= 100.00 mg/kg across all packaging.
  - Retention: 5 years (single-use packaging) or 10 years (reusable packaging).

Anti-GIGO Hard Patches:
  1. ISO/IEC 17025 EA-accredited laboratory validation (DAkkS / Accredia / COFRAC / RvA / ENAC /
     UKAS / BELAC / SAS / etc.) + LIMS report SHA-256 lock + optional raw LIMS CSV ingestion.
  2. Strict formulation-drift anti-substitution check: compares `tested_bom_merkle_root` vs
     `shipped_lot_bom_merkle_root` across all substrate, barrier coating, ink, adhesive & primer
     layers (SDS SHA-256 + CAS/mixture + lot number). Any substitution fails closed with
     `FORMULATION_DRIFT_RETEST_REQUIRED`.
  3. Article 24 3D void-space <= 50.0% volumetric check (treating foam/air-cushion/paper
     fillers strictly as empty space per Art. 24(2)) + full 9-field Annex VIII EU DoC exporter.
  4. Strict fail-closed gate + bilateral dual-key Ed25519 co-signing (`iso17025_lab_signatory`
     x `manufacturer_or_importer`) + native OpenSSL RFC 3161 TSA + hash-chained ledger.

Zero external Python dependencies (pure Python 3 stdlib + native openssl).
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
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
    hash_file_sha256,
    merkle_root_hex,
    render_cosigned_dossier,
    verify_cosigned_attestation,
)

ADAPTER_NAME = "eu_ppwr_pfas_doc"
SCHEMA_VERSION = "eu.ppwr.2025_40.doc.v1"
PRIMARY_ROLE = "iso17025_lab_signatory"
COUNTERPARTY_ROLE = "manufacturer_or_importer"
ART68_FINES_DATE = "2027-02-12"
ART24_VOID_DATE = "2028-02-12"

# Statutory Article 5 & Article 24 limits (exact Decimal)
PFAS_SINGLE_MAX_PPB = Decimal("25.00")
PFAS_SUM_MAX_PPB = Decimal("250.00")
TOTAL_FLUORINE_STRICT_LT_PPM = Decimal("50.00")
HEAVY_METALS_MAX_MG_KG = Decimal("100.00")
ART24_MAX_VOID_RATIO_PCT = Decimal("50.00")

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_EORI_RE = re.compile(r"^[A-Z]{2}[A-Z0-9]{4,15}$")

# European co-operation for Accreditation (EA) national ISO/IEC 17025 lab ID patterns.
EA_ACCREDITATION_PATTERNS: dict[str, re.Pattern[str]] = {
    "DAKKS": re.compile(r"^D-PL-\d{5}-\d{2}-\d{2}$"),
    "ACCREDIA": re.compile(r"^(?:LAB\s*N°?\s*)?\d{4}[A-Z]?$", re.IGNORECASE),
    "COFRAC": re.compile(r"^1-\d{4}$"),
    "RVA": re.compile(r"^L\d{3}$"),
    "ENAC": re.compile(r"^\d{1,4}/LE\d{3,4}$"),
    "UKAS": re.compile(r"^\d{4}$"),
    "BELAC": re.compile(r"^\d{3}-TEST$"),
    "SAS": re.compile(r"^STS\s*\d{4}$", re.IGNORECASE),
    "SWEDAC": re.compile(r"^\d{4}$"),
    "FINAS": re.compile(r"^T\d{3}$"),
    "DANAK": re.compile(r"^TEST\s*\d{3,4}$", re.IGNORECASE),
    "PCA": re.compile(r"^AB\s*\d{3,4}$", re.IGNORECASE),
    "SNAS": re.compile(r"^S-\d{3}$"),
    "IPAC": re.compile(r"^L\d{4}$"),
}

# Exact 9 mandatory EU Declaration of Conformity fields per PPWR Regulation (EU) 2025/40 Annex VIII.
ANNEX_VIII_DOC_REQUIRED_FIELDS: tuple[str, ...] = (
    "doc_number",
    "manufacturer_name_and_address",
    "sole_responsibility_statement",
    "packaging_identification",
    "object_of_declaration",
    "applicable_eu_legislation",
    "harmonised_standards_or_methods",
    "signatory_identity",
    "conformity_assessment_reference",
)


def _d(val: Any, field_name: str = "value") -> Decimal:
    if isinstance(val, bool):
        raise ValueError(f"Boolean is not valid Decimal for {field_name}")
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


def _parse_date(val: Any, field_name: str) -> dt.date:
    s = str(val or "").strip()[:10]
    if not _ISO_DATE_RE.match(s):
        raise ValueError(f"Invalid ISO date for {field_name}: {val!r}")
    return dt.date.fromisoformat(s)


def _convert_to_ppb(val: Decimal, unit: str) -> Decimal:
    u = unit.strip().lower().replace("µ", "u")
    if u in {"ppb", "ug/kg", "ng/g"}:
        return val
    if u in {"ppm", "mg/kg", "ug/g"}:
        return val * Decimal("1000")
    raise ValueError(f"Unsupported concentration unit for PFAS (expected ppb/ug/kg/ppm/mg/kg): {unit!r}")


def _convert_to_ppm(val: Decimal, unit: str) -> Decimal:
    u = unit.strip().lower().replace("µ", "u")
    if u in {"ppm", "mg/kg", "ug/g"}:
        return val
    if u in {"ppb", "ug/kg", "ng/g"}:
        return val / Decimal("1000")
    raise ValueError(f"Unsupported concentration unit for fluorine/metals (expected ppm/mg/kg/ppb/ug/kg): {unit!r}")


def parse_lims_csv(csv_path: Path | str) -> dict[str, Any]:
    """Parse ISO 17025 LIMS analytical CSV into Art. 5 PFAS, total fluorine, and heavy metals metrics."""
    path = Path(csv_path)
    file_sha256 = hash_file_sha256(path)
    pfas_analytes_ppb: list[tuple[str, Decimal]] = []
    metals_ppm: dict[str, Decimal] = {"PB": Decimal("0"), "CD": Decimal("0"), "HG": Decimal("0"), "CR6": Decimal("0")}
    total_fluorine_ppm: Decimal | None = None
    pfas_attributed_f_ppm: Decimal | None = None

    with open(path, "r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        if not reader.fieldnames:
            raise ValueError("Empty LIMS analytical CSV")
        for row in reader:
            norm = {k.strip().lower(): (v.strip() if v is not None else "") for k, v in row.items() if k}
            if not any(norm.values()):
                continue
            code = (norm.get("analyte_code") or norm.get("analyte") or "").upper()
            category = (norm.get("category") or "").upper()
            unit = norm.get("unit") or "ppb"
            raw_val = norm.get("result_value") or norm.get("value") or "0"
            if raw_val.startswith("<"):
                val = Decimal("0")  # Below LOQ (<LOQ) treated as 0 for non-detect
            else:
                val = _d(raw_val, f"lims.{code}")

            if category in {"PFAS_TARGETED", "NON_POLY_PFAS"}:
                pfas_analytes_ppb.append((code, _convert_to_ppb(val, unit)))
            elif category == "TOTAL_FLUORINE" or code in {"TOTAL_FLUORINE", "TF", "CIC_TOTAL_F"}:
                total_fluorine_ppm = _convert_to_ppm(val, unit)
            elif category == "PFAS_ATTRIBUTED_FLUORINE" or code in {"TOF_PFAS_F", "PFAS_FLUORINE"}:
                pfas_attributed_f_ppm = _convert_to_ppm(val, unit)
            elif category == "HEAVY_METAL" or code in metals_ppm:
                key = code.replace("CR(VI)", "CR6").replace("CRVI", "CR6")
                if key in metals_ppm:
                    metals_ppm[key] = _convert_to_ppm(val, unit)

    max_single = max((v for _, v in pfas_analytes_ppb), default=Decimal("0"))
    sum_pfas = sum((v for _, v in pfas_analytes_ppb), Decimal("0"))

    return {
        "lims_csv_sha256": file_sha256,
        "total_fluorine_mg_kg": str(_q2(total_fluorine_ppm)) if total_fluorine_ppm is not None else None,
        "pfas_attributed_fluorine_mg_kg": (
            str(_q2(pfas_attributed_f_ppm)) if pfas_attributed_f_ppm is not None else None
        ),
        "max_single_non_poly_pfas_ppb": str(_q2(max_single)),
        "sum_non_poly_pfas_ppb": str(_q2(sum_pfas)),
        "targeted_pfas_analytes_cnt": len(pfas_analytes_ppb),
        "pb_mg_kg": str(_q2(metals_ppm["PB"])),
        "cd_mg_kg": str(_q2(metals_ppm["CD"])),
        "hg_mg_kg": str(_q2(metals_ppm["HG"])),
        "cr6_mg_kg": str(_q2(metals_ppm["CR6"])),
    }


def compute_bom_merkle_root(
    layers: Sequence[Mapping[str, Any]],
    *,
    label_prefix: str = "bom",
) -> tuple[str, dict[str, str], list[str]]:
    """Compute canonical SDS Merkle root for a packaging material BOM and flag malformed layers."""
    errors: list[str] = []
    leaves: list[tuple[str, str]] = []
    fingerprints: dict[str, str] = {}

    if not isinstance(layers, Sequence) or isinstance(layers, (str, bytes)) or len(layers) == 0:
        errors.append(f"EMPTY_{label_prefix.upper()}_FORMULATION_LAYERS")
        return merkle_root_hex([]), fingerprints, errors

    for idx, layer in enumerate(layers, start=1):
        if not isinstance(layer, Mapping):
            errors.append(f"MALFORMED_{label_prefix.upper()}_LAYER_{idx}")
            continue
        lid = str(layer.get("layer_id", "")).strip()
        role = str(layer.get("role", "")).strip().lower()
        mat_code = str(layer.get("material_code", "")).strip().upper()
        cas = str(layer.get("cas_or_mixture_id", "")).strip().upper()
        lot = str(layer.get("lot_number", "")).strip().upper()
        sds_sha = str(layer.get("sds_sha256", "")).strip().lower()
        if not lid or not role or not mat_code or not lot:
            errors.append(f"INCOMPLETE_{label_prefix.upper()}_LAYER_METADATA:{lid or idx}")
        if not _is_hex64(sds_sha):
            errors.append(f"INVALID_SDS_SHA256_{label_prefix.upper()}:{lid or idx}")
        composite = f"{role}|{mat_code}|{cas}|{lot}|{sds_sha}"
        leaf_hash = sha256_hex(composite.encode("utf-8"))
        leaves.append((lid or f"LAYER_{idx}", leaf_hash))
        fingerprints[lid or f"LAYER_{idx}"] = composite

    return merkle_root_hex(leaves), fingerprints, errors


def evaluate_void_space_art24(
    void_spec: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Compute EU PPWR Article 24 3D empty-space (void) ratio <= 50.0% (exact Decimal)."""
    if not isinstance(void_spec, Mapping) or not void_spec:
        return {
            "provided": False,
            "outer_inner_vol_cm3": None,
            "product_vol_cm3": None,
            "filler_counted_as_empty_cm3": "0.00",
            "void_ratio_pct": None,
            "art24_2028_empty_space_ready": None,
            "errors": [],
        }

    errors: list[str] = []
    try:
        ol = _d(void_spec.get("outer_inner_l_mm", "0"), "outer_inner_l_mm")
        ow = _d(void_spec.get("outer_inner_w_mm", "0"), "outer_inner_w_mm")
        oh = _d(void_spec.get("outer_inner_h_mm", "0"), "outer_inner_h_mm")
        if ol <= 0 or ow <= 0 or oh <= 0:
            raise ValueError("Outer inner cavity dimensions must be positive")
        outer_vol_cm3 = (ol * ow * oh) / Decimal("1000")

        if "product_volume_cm3" in void_spec and void_spec["product_volume_cm3"] is not None:
            product_vol_cm3 = _d(void_spec["product_volume_cm3"], "product_volume_cm3")
        else:
            pl = _d(void_spec.get("product_l_mm", "0"), "product_l_mm")
            pw = _d(void_spec.get("product_w_mm", "0"), "product_w_mm")
            ph = _d(void_spec.get("product_h_mm", "0"), "product_h_mm")
            units = _d(void_spec.get("units_per_pack", "1"), "units_per_pack")
            if pl <= 0 or pw <= 0 or ph <= 0 or units <= 0:
                raise ValueError("Product dimensions and units_per_pack must be positive")
            product_vol_cm3 = (pl * pw * ph * units) / Decimal("1000")

        # Art. 24(2): protective fillers (air cushions, bubble wrap, paper cuttings, foam, chips)
        # MUST be counted as empty space, NOT product volume!
        filler_cm3 = _d(void_spec.get("filler_volume_cm3", "0"), "filler_volume_cm3")
        if filler_cm3 < 0:
            raise ValueError("filler_volume_cm3 cannot be negative")
        if product_vol_cm3 <= 0:
            raise ValueError("product_vol_cm3 must be positive")
        if product_vol_cm3 > outer_vol_cm3:
            errors.append(
                f"ART24_INVALID_GEOMETRY_PRODUCT_EXCEEDS_CAVITY:"
                f"product={_q2(product_vol_cm3)}cm3>cavity={_q2(outer_vol_cm3)}cm3"
            )
            return {
                "provided": True,
                "outer_inner_vol_cm3": str(_q2(outer_vol_cm3)),
                "product_vol_cm3": str(_q2(product_vol_cm3)),
                "filler_counted_as_empty_cm3": str(_q2(filler_cm3)),
                "void_ratio_pct": "100.00",
                "art24_2028_empty_space_ready": False,
                "errors": errors,
            }

        void_ratio = _q2((Decimal("1") - (product_vol_cm3 / outer_vol_cm3)) * Decimal("100"))
        ready = void_ratio <= ART24_MAX_VOID_RATIO_PCT
        return {
            "provided": True,
            "outer_inner_vol_cm3": str(_q2(outer_vol_cm3)),
            "product_vol_cm3": str(_q2(product_vol_cm3)),
            "filler_counted_as_empty_cm3": str(_q2(filler_cm3)),
            "void_ratio_pct": str(void_ratio),
            "art24_2028_empty_space_ready": ready,
            "errors": errors,
        }
    except ValueError as exc:
        return {
            "provided": True,
            "outer_inner_vol_cm3": None,
            "product_vol_cm3": None,
            "filler_counted_as_empty_cm3": "0.00",
            "void_ratio_pct": None,
            "art24_2028_empty_space_ready": False,
            "errors": [f"ART24_INVALID_DIMENSIONS:{exc}"],
        }


def build_eu_doc_art39(
    package: Mapping[str, Any],
    *,
    payload: Mapping[str, Any],
) -> tuple[dict[str, Any], list[str]]:
    """Validate Annex VIII 9 mandatory fields and assemble Art. 39 EU Declaration of Conformity."""
    doc_in = package.get("eu_doc_annex_viii") or {}
    if not isinstance(doc_in, Mapping):
        doc_in = {}

    missing: list[str] = []
    doc_fields: dict[str, Any] = {}
    for field in ANNEX_VIII_DOC_REQUIRED_FIELDS:
        val = doc_in.get(field)
        if val is None or (isinstance(val, str) and not val.strip()) or (isinstance(val, (list, dict)) and not val):
            missing.append(field)
            doc_fields[field] = None
        else:
            doc_fields[field] = val

    # Ensure legislation cites Regulation (EU) 2025/40
    leg = str(doc_fields.get("applicable_eu_legislation") or "")
    if leg and "2025/40" not in leg:
        missing.append("applicable_eu_legislation_must_cite_2025_40")

    eu_doc = {
        "schema": "eu.ppwr.2025_40.annex_viii.doc.v1",
        "regulation": "Regulation (EU) 2025/40 (PPWR) Article 39 & Annex VIII",
        "generated_at_utc": utc_now_iso(),
        "sku": str(package.get("packaging_sku", "")),
        "lot_id": str(package.get("lot_id", "")),
        "eu_operator_eori": str(package.get("eu_operator_eori", "")),
        "retention_years": payload.get("retention_years"),
        "retention_until_utc": payload.get("retention_until_utc"),
        "annex_viii_fields": doc_fields,
        "missing_mandatory_fields": missing,
        "compliance_summary": {
            "art5_chemical_pass": payload.get("art5_chemical_pass"),
            "total_fluorine_mg_kg": payload.get("total_fluorine_mg_kg"),
            "max_single_non_poly_pfas_ppb": payload.get("max_single_non_poly_pfas_ppb"),
            "sum_non_poly_pfas_ppb": payload.get("sum_non_poly_pfas_ppb"),
            "heavy_metals_sum_mg_kg": payload.get("heavy_metals_sum_mg_kg"),
            "tested_bom_merkle_root": payload.get("tested_bom_merkle_root"),
            "shipped_lot_bom_merkle_root": payload.get("shipped_lot_bom_merkle_root"),
            "formulation_drift_detected": payload.get("formulation_drift_detected"),
            "void_ratio_pct": payload.get("void_ratio_pct"),
            "art24_2028_empty_space_ready": payload.get("art24_2028_empty_space_ready"),
            "iso17025_lab_id": payload.get("iso17025_lab_id"),
            "lab_lims_report_sha256": payload.get("lab_lims_report_sha256"),
        },
    }
    return eu_doc, missing


def evaluate_ppwr_package(
    package: Mapping[str, Any],
    *,
    lims_csv_path: Path | str | None = None,
) -> dict[str, Any]:
    """Deterministically evaluate EU PPWR (EU) 2025/40 PFAS, heavy metals, BOM drift, Art.24 & Annex VIII."""
    blockers: list[str] = []
    warnings: list[str] = []

    sku = str(package.get("packaging_sku", "")).strip()
    lot_id = str(package.get("lot_id", "")).strip()
    eori = str(package.get("eu_operator_eori", "")).strip().upper()
    if not sku:
        blockers.append("MISSING_PACKAGING_SKU")
        sku = "UNKNOWN"
    if not lot_id:
        blockers.append("MISSING_LOT_ID")
        lot_id = "UNKNOWN"
    if not _EORI_RE.match(eori):
        blockers.append(f"INVALID_OR_MISSING_EU_OPERATOR_EORI:{eori or 'MISSING'}")

    is_food_contact = bool(package.get("is_food_contact", True))
    is_reusable = bool(package.get("is_reusable", False))
    packaging_type = str(
        package.get(
            "packaging_type",
            ("FOOD_CONTACT_REUSABLE" if is_reusable else "FOOD_CONTACT_SINGLE_USE")
            if is_food_contact
            else ("NON_FOOD_REUSABLE" if is_reusable else "NON_FOOD_SINGLE_USE"),
        )
    ).strip().upper()
    packaging_category = str(package.get("packaging_category", "ECOMMERCE")).strip().upper()
    retention_years = 10 if is_reusable else 5

    # ISO/IEC 17025 EA-accredited laboratory verification
    lab = package.get("iso17025_lab") or {}
    if not isinstance(lab, Mapping):
        lab = {}
    acc_body = str(lab.get("accreditation_body", "")).strip()
    lab_id = str(lab.get("iso17025_lab_id", "")).strip()
    lims_sha = str(lab.get("lab_lims_report_sha256", "")).strip().lower()

    pat = EA_ACCREDITATION_PATTERNS.get(acc_body.upper())
    if pat is None or not pat.match(lab_id):
        blockers.append(f"INVALID_ISO17025_LAB_ACCREDITATION_ID:{acc_body}:{lab_id}")

    lims_override: dict[str, Any] = {}
    if lims_csv_path is not None:
        lims_override = parse_lims_csv(lims_csv_path)
        if not lims_sha:
            lims_sha = lims_override["lims_csv_sha256"]

    if not _is_hex64(lims_sha):
        blockers.append("MISSING_OR_INVALID_LAB_LIMS_REPORT_SHA256")

    # Test date vs accreditation expiry & retention date
    retention_until_utc = "INVALID"
    try:
        test_date = _parse_date(lab.get("test_date"), "iso17025_lab.test_date")
        acc_valid_until = _parse_date(lab.get("accreditation_valid_until"), "iso17025_lab.accreditation_valid_until")
        if acc_valid_until < test_date:
            blockers.append(
                f"ISO17025_LAB_ACCREDITATION_EXPIRED:{acc_valid_until.isoformat()}<{test_date.isoformat()}"
            )
        ret_date = dt.date(test_date.year + retention_years, test_date.month, min(test_date.day, 28))
        retention_until_utc = f"{ret_date.isoformat()}T23:59:59Z"
    except ValueError as exc:
        blockers.append(str(exc))

    # Article 5 analytical results (JSON or LIMS CSV override)
    chem = dict(package.get("analytical_results") or {})
    for k in (
        "total_fluorine_mg_kg",
        "pfas_attributed_fluorine_mg_kg",
        "max_single_non_poly_pfas_ppb",
        "sum_non_poly_pfas_ppb",
        "pb_mg_kg",
        "cd_mg_kg",
        "hg_mg_kg",
        "cr6_mg_kg",
    ):
        if k in lims_override and lims_override[k] is not None:
            chem[k] = lims_override[k]

    art5_chemical_pass = True
    tiered_targeted_required = False
    try:
        total_f = _q2(_d(chem.get("total_fluorine_mg_kg", "0"), "total_fluorine_mg_kg"))
        max_single_pfas = _q2(_d(chem.get("max_single_non_poly_pfas_ppb", "0"), "max_single_non_poly_pfas_ppb"))
        sum_pfas = _q2(_d(chem.get("sum_non_poly_pfas_ppb", "0"), "sum_non_poly_pfas_ppb"))
        pb = _q2(_d(chem.get("pb_mg_kg", "0"), "pb_mg_kg"))
        cd = _q2(_d(chem.get("cd_mg_kg", "0"), "cd_mg_kg"))
        hg = _q2(_d(chem.get("hg_mg_kg", "0"), "hg_mg_kg"))
        cr6 = _q2(_d(chem.get("cr6_mg_kg", "0"), "cr6_mg_kg"))
    except ValueError as exc:
        blockers.append(str(exc))
        art5_chemical_pass = False
        total_f = max_single_pfas = sum_pfas = pb = cd = hg = cr6 = Decimal("9999.00")

    if any(x < 0 for x in (total_f, max_single_pfas, sum_pfas, pb, cd, hg, cr6)):
        blockers.append("INVALID_NEGATIVE_ANALYTICAL_VALUE")
        art5_chemical_pass = False

    heavy_metals_sum = _q2(pb + cd + hg + cr6)
    if heavy_metals_sum > HEAVY_METALS_MAX_MG_KG:
        blockers.append(
            f"ART5_HEAVY_METALS_EXCEEDS_100_MG_KG:sum={heavy_metals_sum}>{HEAVY_METALS_MAX_MG_KG}"
        )
        art5_chemical_pass = False

    if is_food_contact:
        if max_single_pfas > PFAS_SINGLE_MAX_PPB:
            blockers.append(
                f"ART5_TARGETED_SINGLE_PFAS_EXCEEDS_25_PPB:{max_single_pfas}>{PFAS_SINGLE_MAX_PPB}"
            )
            art5_chemical_pass = False
        if sum_pfas > PFAS_SUM_MAX_PPB:
            blockers.append(
                f"ART5_TARGETED_SUM_PFAS_EXCEEDS_250_PPB:{sum_pfas}>{PFAS_SUM_MAX_PPB}"
            )
            art5_chemical_pass = False

        # Strict < 50 ppm total fluorine trigger per PPWR Art. 5(5)(c)
        if total_f >= TOTAL_FLUORINE_STRICT_LT_PPM:
            tiered_targeted_required = True
            tof_done = bool(chem.get("tof_or_targeted_done", False))
            non_pfas_proof_sha = str(chem.get("non_pfas_fluorine_proof_sha256", "")).strip().lower()
            pfas_attr_raw = chem.get("pfas_attributed_fluorine_mg_kg")
            if not tof_done or not _is_hex64(non_pfas_proof_sha) or pfas_attr_raw is None:
                blockers.append(
                    f"ART5_TOTAL_FLUORINE_GE_50_PPM_REQUIRES_NON_PFAS_PROOF:total_f={total_f}ppm"
                )
                art5_chemical_pass = False
            else:
                try:
                    pfas_attr_f = _q2(_d(pfas_attr_raw, "pfas_attributed_fluorine_mg_kg"))
                    if pfas_attr_f < 0 or pfas_attr_f >= TOTAL_FLUORINE_STRICT_LT_PPM:
                        blockers.append(
                            f"ART5_PFAS_ATTRIBUTED_FLUORINE_GE_50_PPM:{pfas_attr_f}ppm>=50.00ppm"
                        )
                        art5_chemical_pass = False
                except ValueError as exc:
                    blockers.append(str(exc))
                    art5_chemical_pass = False

    # Strict formulation-drift anti-substitution check (tested BOM SDS Merkle root == shipped lot BOM SDS Merkle root)
    tested_root, tested_fp, tested_errs = compute_bom_merkle_root(
        package.get("tested_sample_bom") or [],
        label_prefix="tested_bom",
    )
    shipped_root, shipped_fp, shipped_errs = compute_bom_merkle_root(
        package.get("shipped_lot_bom") or [],
        label_prefix="shipped_bom",
    )
    blockers.extend(tested_errs)
    blockers.extend(shipped_errs)

    drifted_layers: list[dict[str, Any]] = []
    all_layer_ids = sorted(set(tested_fp.keys()) | set(shipped_fp.keys()))
    for lid in all_layer_ids:
        t_val = tested_fp.get(lid)
        s_val = shipped_fp.get(lid)
        if t_val != s_val:
            drifted_layers.append(
                {
                    "layer_id": lid,
                    "tested_signature": t_val or "MISSING_IN_TESTED_SAMPLE",
                    "shipped_signature": s_val or "MISSING_IN_SHIPPED_LOT",
                }
            )

    formulation_drift_detected = (
        tested_root != shipped_root or len(drifted_layers) > 0 or bool(tested_errs) or bool(shipped_errs)
    )
    if formulation_drift_detected:
        drift_ids = ",".join(d["layer_id"] for d in drifted_layers) or "EMPTY_OR_MALFORMED_BOM"
        blockers.append(f"FORMULATION_DRIFT_RETEST_REQUIRED:layers={drift_ids}")

    # Article 24 3D void-space <= 50.0% check
    void_eval = evaluate_void_space_art24(package.get("void_space_art24"))
    blockers.extend(void_eval["errors"])
    enforce_art24 = bool(
        package.get(
            "enforce_art24_void_gate",
            packaging_category in {"ECOMMERCE", "GROUPED", "TRANSPORT"},
        )
    )
    if enforce_art24:
        if not void_eval["provided"]:
            blockers.append("ART24_MISSING_3D_VOID_SPACE_DIMENSIONS")
        elif void_eval["art24_2028_empty_space_ready"] is False:
            blockers.append(
                f"ART24_VOID_SPACE_EXCEEDS_50_PCT:void={void_eval['void_ratio_pct']}%>50.00%"
            )
    elif void_eval["provided"] and void_eval["art24_2028_empty_space_ready"] is False:
        warnings.append(
            f"ART24_2028_ADVISORY_VOID_EXCEEDS_50_PCT:{void_eval['void_ratio_pct']}%"
        )

    # Assemble draft payload first so Annex VIII DoC can reference exact verified values
    draft_payload: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "packaging_type": packaging_type,
        "packaging_category": packaging_category,
        "is_food_contact": is_food_contact,
        "retention_years": retention_years,
        "retention_until_utc": retention_until_utc,
        "accreditation_body": acc_body,
        "iso17025_lab_id": lab_id,
        "lab_lims_report_sha256": lims_sha,
        "total_fluorine_mg_kg": str(total_f),
        "tiered_targeted_pfas_required": tiered_targeted_required,
        "max_single_non_poly_pfas_ppb": str(max_single_pfas),
        "sum_non_poly_pfas_ppb": str(sum_pfas),
        "heavy_metals_sum_mg_kg": str(heavy_metals_sum),
        "art5_chemical_pass": art5_chemical_pass,
        "tested_bom_merkle_root": tested_root,
        "shipped_lot_bom_merkle_root": shipped_root,
        "formulation_drift_detected": formulation_drift_detected,
        "void_ratio_pct": void_eval["void_ratio_pct"] or "N/A",
        "art24_2028_empty_space_ready": bool(void_eval["art24_2028_empty_space_ready"]),
    }

    eu_doc, missing_doc_fields = build_eu_doc_art39(package, payload=draft_payload)
    if missing_doc_fields:
        blockers.append(f"ANNEX_VIII_DOC_MISSING_MANDATORY_FIELDS:{','.join(missing_doc_fields)}")

    eu_doc_sha256 = sha256_hex(canonical_json(eu_doc))
    ppwr_pass = len(blockers) == 0

    draft_payload["annex_viii_doc_missing_fields_cnt"] = len(missing_doc_fields)
    draft_payload["eu_doc_art39_sha256"] = eu_doc_sha256
    draft_payload["ppwr_doc_gate_pass"] = ppwr_pass

    return {
        "adapter": ADAPTER_NAME,
        "packaging_sku": sku,
        "lot_id": lot_id,
        "eu_operator_eori": eori,
        "subject": f"sku:{sku}|lot:{lot_id}|eori:{eori}",
        "ppwr_doc_gate_pass": ppwr_pass,
        "verdict": "PASS_EU_PPWR_DOC_SEALED" if ppwr_pass else "HOLD_PPWR_FAIL_CLOSED",
        "exit_code": 0 if ppwr_pass else 2,
        "blockers": blockers,
        "warnings": warnings,
        "drifted_layers": drifted_layers,
        "void_space_analysis": void_eval,
        "eu_doc_art39": eu_doc,
        "payload": draft_payload,
    }


def render_ppwr_dossier(
    evaluation: Mapping[str, Any],
    cert: dict[str, Any] | None,
) -> tuple[str, str]:
    """Render 1-page zero-CDN dark-mode HTML & Markdown EU PPWR Art. 5 & Art. 39 DoC dossier."""
    p = evaluation["payload"]
    passed = bool(evaluation["ppwr_doc_gate_pass"]) and cert is not None
    headline_metrics = [
        (
            "Art. 5 PFAS & Heavy Metals",
            f"TF={p['total_fluorine_mg_kg']}ppm | PFAS={p['max_single_non_poly_pfas_ppb']}/{p['sum_non_poly_pfas_ppb']}ppb | HM={p['heavy_metals_sum_mg_kg']}",
        ),
        (
            "Anti-Substitution BOM Merkle",
            "LOCKED (0 DRIFT)" if not p["formulation_drift_detected"] else "FORMULATION DRIFT DETECTED",
        ),
        (
            "Art. 39 DoC & Art. 24 Void Space",
            f"DoC Missing={p['annex_viii_doc_missing_fields_cnt']} | Void={p['void_ratio_pct']}% (<=50%)",
        ),
        (
            "ISO 17025 x Converter TSA Lock",
            f"{p['retention_years']}yr -> {p['retention_until_utc'][:10]}" if passed else "HOLD (UNSEALED)",
        ),
    ]
    sections = [
        (
            "Article 5 Analytical Gate & ISO/IEC 17025 Accreditation",
            json.dumps(
                {
                    "accreditation_body": p["accreditation_body"],
                    "iso17025_lab_id": p["iso17025_lab_id"],
                    "lab_lims_report_sha256": p["lab_lims_report_sha256"],
                    "total_fluorine_mg_kg": p["total_fluorine_mg_kg"],
                    "tiered_targeted_pfas_required": p["tiered_targeted_pfas_required"],
                    "max_single_non_poly_pfas_ppb": p["max_single_non_poly_pfas_ppb"],
                    "sum_non_poly_pfas_ppb": p["sum_non_poly_pfas_ppb"],
                    "heavy_metals_sum_mg_kg": p["heavy_metals_sum_mg_kg"],
                    "art5_chemical_pass": p["art5_chemical_pass"],
                },
                indent=2,
            ),
        ),
        (
            "Tested Sample vs Shipped Lot Formulation Merkle Verification",
            json.dumps(
                {
                    "tested_bom_merkle_root": p["tested_bom_merkle_root"],
                    "shipped_lot_bom_merkle_root": p["shipped_lot_bom_merkle_root"],
                    "formulation_drift_detected": p["formulation_drift_detected"],
                    "drifted_layers": evaluation["drifted_layers"],
                    "void_space_analysis": evaluation["void_space_analysis"],
                },
                indent=2,
            ),
        ),
        (
            "Article 39 / Annex VIII EU Declaration of Conformity & Blockers",
            (
                "BLOCKERS:\n- " + "\n- ".join(evaluation["blockers"])
                if evaluation["blockers"]
                else "NONE — 100% EU PPWR (EU) 2025/40 Art. 5, BOM Anti-Drift, Art. 24 & Annex VIII Cleared."
            )
            + "\n\nEU_DOC_ART39_SHA256="
            + p["eu_doc_art39_sha256"],
        ),
    ]
    return render_cosigned_dossier(
        cert,
        title=f"PPWR-Seal-2027 — EU (EU) 2025/40 Food-Contact PFAS & Art. 39 DoC ({evaluation['packaging_sku']})",
        subject=evaluation["subject"],
        headline_metrics=headline_metrics,
        sections=sections,
        badge_text=(
            "EU PPWR PASS · BILATERAL ED25519 + RFC 3161 TSA"
            if passed
            else "HOLD · FAIL-CLOSED (UNSEALED)"
        ),
        status_tone="ok" if passed else "fail",
    )


def seal_ppwr_attestation(
    package: Mapping[str, Any],
    *,
    lims_csv_path: Path | str | None = None,
    lab_key_dir: Path = DEFAULT_KEY_DIR / "iso17025_lab",
    manufacturer_key_dir: Path = DEFAULT_KEY_DIR / "manufacturer",
    ledger_path: Path | None = None,
    nonce: str = "",
    deterministic_tsq: bool = False,
) -> dict[str, Any]:
    """Evaluate and (only on 100% PASS) bilaterally co-sign an EU PPWR Art. 5 / Art. 39 DoC bundle."""
    evaluation = evaluate_ppwr_package(package, lims_csv_path=lims_csv_path)
    cert: dict[str, Any] | None = None
    ledger_record: dict[str, Any] | None = None

    if evaluation["ppwr_doc_gate_pass"]:
        job_nonce = nonce or str(package.get("lims_job_id", evaluation["lot_id"]))
        cert = cosign_attestation(
            ADAPTER_NAME,
            evaluation["subject"],
            evaluation["payload"],
            primary_role=PRIMARY_ROLE,
            primary_key_dir=Path(lab_key_dir),
            counterparty_role=COUNTERPARTY_ROLE,
            counterparty_key_dir=Path(manufacturer_key_dir),
            nonce=job_nonce,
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
                    "accreditation_body": p["accreditation_body"],
                    "total_fluorine_mg_kg": p["total_fluorine_mg_kg"],
                    "heavy_metals_sum_mg_kg": p["heavy_metals_sum_mg_kg"],
                    "formulation_drift_detected": p["formulation_drift_detected"],
                    "void_ratio_pct": p["void_ratio_pct"],
                    "primary_fp": cert["primary"]["key_fingerprint"],
                    "counterparty_fp": cert["counterparty"]["key_fingerprint"],
                    "tsq_sha256": cert["rfc3161_tsa"]["tsq_sha256"],
                },
                ledger_path=Path(ledger_path),
            )

    md_text, html_text = render_ppwr_dossier(evaluation, cert)
    return {
        "ppwr_doc_gate_pass": evaluation["ppwr_doc_gate_pass"],
        "verdict": evaluation["verdict"],
        "exit_code": evaluation["exit_code"],
        "evaluation": evaluation,
        "eu_doc_art39": evaluation["eu_doc_art39"],
        "certificate": cert,
        "ledger_record": ledger_record,
        "dossier_md": md_text,
        "dossier_html": html_text,
    }


def verify_ppwr_bundle(
    cert: dict[str, Any],
    *,
    expected_doc_sha256: str | None = None,
    ca_file: Path | None = None,
) -> tuple[bool, str]:
    """Independently verify a PPWR-Seal-2027 bilateral Ed25519 + RFC 3161 TSA certificate offline."""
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
    if payload.get("ppwr_doc_gate_pass") is not True:
        return False, "payload_ppwr_gate_not_true"
    if payload.get("formulation_drift_detected") is not False:
        return False, "formulation_drift_flag_true"
    if payload.get("tested_bom_merkle_root") != payload.get("shipped_lot_bom_merkle_root"):
        return False, "bom_merkle_root_mismatch"
    if expected_doc_sha256 is not None and payload.get("eu_doc_art39_sha256") != expected_doc_sha256:
        return False, "eu_doc_art39_sha256_mismatch"
    return True, "VERIFIED_BILATERAL_ED25519_RFC3161"


def build_sample_lims_csv(out_path: Path | str, *, fail_pfas: bool = False) -> Path:
    """Create a realistic ISO/IEC 17025 LIMS analytical report CSV."""
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    rows = [
        ["analyte_code", "cas_number", "category", "result_value", "unit", "loq_value"],
        ["TOTAL_FLUORINE", "7782-41-4", "TOTAL_FLUORINE", "68.50" if fail_pfas else "12.40", "mg/kg", "5.00"],
        ["PFOA", "335-67-1", "PFAS_TARGETED", "31.20" if fail_pfas else "2.10", "ug/kg", "1.00"],
        ["PFOS", "1763-23-1", "PFAS_TARGETED", "18.40" if fail_pfas else "<1.00", "ug/kg", "1.00"],
        ["PFHxA", "307-24-4", "PFAS_TARGETED", "14.90" if fail_pfas else "3.80", "ug/kg", "1.00"],
        ["PFBS", "375-73-5", "PFAS_TARGETED", "9.50" if fail_pfas else "1.50", "ug/kg", "1.00"],
        ["PB", "7439-92-1", "HEAVY_METAL", "6.20", "mg/kg", "0.50"],
        ["CD", "7440-43-9", "HEAVY_METAL", "1.10", "mg/kg", "0.20"],
        ["HG", "7439-97-6", "HEAVY_METAL", "0.20", "mg/kg", "0.10"],
        ["CR6", "18540-29-9", "HEAVY_METAL", "11.00", "mg/kg", "0.50"],
    ]
    with open(p, "w", encoding="utf-8", newline="") as fh:
        csv.writer(fh).writerows(rows)
    return p


def build_sample_ppwr_package(
    *,
    fail_mode: str | None = None,
    is_reusable: bool = False,
) -> dict[str, Any]:
    """Generate realistic EU PPWR (EU) 2025/40 food-contact packaging packages (pass or adversarial fails)."""
    def _h(tag: str) -> str:
        return sha256_hex(f"ppwr-sample:{tag}".encode("utf-8"))

    tested_bom = [
        {
            "layer_id": "L1_SUBSTRATE",
            "role": "substrate",
            "supplier_name": "NordPaper Kraft GmbH",
            "material_code": "NP-KRAFT-280GSM",
            "cas_or_mixture_id": "CAS-65996-61-4",
            "lot_number": "NP2026-1104",
            "sds_sha256": _h("sds-kraft-280"),
        },
        {
            "layer_id": "L2_BARRIER_COATING",
            "role": "barrier_coating",
            "supplier_name": "BioShield Dispersions S.r.l.",
            "material_code": "BS-PFASFREE-AQUA9",
            "cas_or_mixture_id": "MIX-EU-99104",
            "lot_number": "BS26-884A",
            "sds_sha256": _h("sds-barrier-pfasfree"),
        },
        {
            "layer_id": "L3_FOOD_INK",
            "role": "ink",
            "supplier_name": "RheinFlexo Food Inks AG",
            "material_code": "RF-LOWMIG-BLK02",
            "cas_or_mixture_id": "MIX-EU-44210",
            "lot_number": "RF26-302",
            "sds_sha256": _h("sds-ink-lowmig"),
        },
        {
            "layer_id": "L4_ADHESIVE",
            "role": "adhesive",
            "supplier_name": "AlpenBond Packaging GmbH",
            "material_code": "AB-HOTMELT-FC10",
            "cas_or_mixture_id": "MIX-EU-77801",
            "lot_number": "AB26-511",
            "sds_sha256": _h("sds-adh-fc10"),
        },
    ]
    shipped_bom = json.loads(json.dumps(tested_bom))

    analytical: dict[str, Any] = {
        "total_fluorine_mg_kg": "12.40",
        "max_single_non_poly_pfas_ppb": "3.80",
        "sum_non_poly_pfas_ppb": "7.40",
        "pb_mg_kg": "6.20",
        "cd_mg_kg": "1.10",
        "hg_mg_kg": "0.20",
        "cr6_mg_kg": "11.00",
        "tof_or_targeted_done": True,
    }
    void_spec: dict[str, Any] = {
        "outer_inner_l_mm": "240",
        "outer_inner_w_mm": "180",
        "outer_inner_h_mm": "90",
        "product_l_mm": "210",
        "product_w_mm": "155",
        "product_h_mm": "78",
        "units_per_pack": "1",
        "filler_volume_cm3": "250.00",
    }

    if fail_mode == "formulation_drift":
        # Classic covert substitution: converter swaps PFAS-free barrier coating on shipped lot B!
        shipped_bom[1]["material_code"] = "CHEAP-FLUORO-GREASE-X7"
        shipped_bom[1]["lot_number"] = "SUB26-999Z"
        shipped_bom[1]["sds_sha256"] = _h("sds-substituted-fluoro-coating")
    elif fail_mode == "pfas_breach":
        analytical["total_fluorine_mg_kg"] = "64.20"
        analytical["max_single_non_poly_pfas_ppb"] = "31.50"
        analytical["sum_non_poly_pfas_ppb"] = "278.40"
        analytical["tof_or_targeted_done"] = False
    elif fail_mode == "heavy_metals":
        analytical["pb_mg_kg"] = "62.00"
        analytical["cr6_mg_kg"] = "45.00"
    elif fail_mode == "void_breach":
        # Excessive oversized carton: 64.8% empty space (> 50% Art. 24 limit!)
        void_spec["outer_inner_l_mm"] = "350"
        void_spec["outer_inner_w_mm"] = "260"
        void_spec["outer_inner_h_mm"] = "140"

    return {
        "packaging_sku": "EU-FCM-BOX-240X180",
        "lot_id": "LOT-DE-2026-W49-08",
        "lims_job_id": "DAKKS-LIMS-2026-44192",
        "eu_operator_eori": "DE48291047281",
        "is_food_contact": True,
        "is_reusable": is_reusable,
        "packaging_category": "ECOMMERCE",
        "enforce_art24_void_gate": True,
        "iso17025_lab": {
            "accreditation_body": "DAkkS",
            "iso17025_lab_id": "D-PL-14210-01-00",
            "lab_name": "Rhein-Main Food Contact Testing GmbH",
            "test_date": "2026-12-01",
            "accreditation_valid_until": "2029-11-30",
            "lab_lims_report_sha256": _h("lims-report-2026-44192"),
        },
        "analytical_results": analytical,
        "tested_sample_bom": tested_bom,
        "shipped_lot_bom": shipped_bom,
        "void_space_art24": void_spec,
        "eu_doc_annex_viii": {
            "doc_number": "DOC-PPWR-2026-0842",
            "manufacturer_name_and_address": "AlpenPack Converting GmbH, Industriestr. 14, 80339 Munich, Germany (EORI DE48291047281)",
            "sole_responsibility_statement": "This EU Declaration of Conformity is issued under the sole responsibility of the manufacturer.",
            "packaging_identification": "SKU EU-FCM-BOX-240X180 · Grease-resistant folding bakery & takeaway carton (Lot LOT-DE-2026-W49-08)",
            "object_of_declaration": "Single-use food-contact fiberboard carton with aqueous PFAS-free barrier dispersion",
            "applicable_eu_legislation": "Regulation (EU) 2025/40 (PPWR) Articles 5, 24, 38-39; Regulation (EC) No 1935/2004",
            "harmonised_standards_or_methods": "EN 17892 (targeted LC-MS/MS PFAS), CIC Total Fluorine, EN 13428, ISO/IEC 17025",
            "signatory_identity": "Dr. Lukas Weber, Head of Quality & Regulatory Affairs, Munich, 2026-12-05",
            "conformity_assessment_reference": "Annex VII Module A Internal Production Control + DAkkS Lab Report D-PL-14210-01-00 / DAKKS-LIMS-2026-44192",
        },
    }


def _cli(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="PPWR-Seal-2027: EU PPWR (EU) 2025/40 Food-Contact PFAS, Anti-Drift BOM & Art. 39 DoC Sealer"
    )
    parser.add_argument("--package", type=Path, help="Input PPWR JSON package path")
    parser.add_argument("--lims-csv", type=Path, help="Optional ISO 17025 LIMS analytical CSV")
    parser.add_argument("--verify", type=Path, help="Offline verify an existing bilateral certificate.json")
    parser.add_argument("--lab-keys", type=Path, default=DEFAULT_KEY_DIR / "iso17025_lab")
    parser.add_argument("--manufacturer-keys", type=Path, default=DEFAULT_KEY_DIR / "manufacturer")
    parser.add_argument("--ledger", type=Path, help="Optional hash-chained JSONL ledger path")
    parser.add_argument("--out-dir", type=Path, help="Directory to write certificate.json, eu_doc_art39.json, dossier.html, dossier.md")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)

    if args.verify is not None:
        try:
            cert = json.loads(args.verify.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"ERROR: failed to read certificate JSON: {exc}", file=sys.stderr)
            return 3
        ok, reason = verify_ppwr_bundle(cert)
        if args.format == "json":
            print(json.dumps({"verified": ok, "reason": reason, "cert_id": cert.get("cert_id")}, indent=2))
        else:
            print(f"VERIFY={'PASS' if ok else 'FAIL'} reason={reason} cert_id={cert.get('cert_id')}")
        return 0 if ok else 2

    if args.package is None:
        parser.error("Provide --package <file.json> or --verify <certificate.json>")

    try:
        pkg = json.loads(args.package.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"ERROR: malformed input JSON: {exc}", file=sys.stderr)
        return 3

    res = seal_ppwr_attestation(
        pkg,
        lims_csv_path=args.lims_csv,
        lab_key_dir=args.lab_keys,
        manufacturer_key_dir=args.manufacturer_keys,
        ledger_path=args.ledger,
    )

    if args.out_dir is not None:
        args.out_dir.mkdir(parents=True, exist_ok=True)
        (args.out_dir / "dossier.md").write_text(res["dossier_md"], encoding="utf-8")
        (args.out_dir / "dossier.html").write_text(res["dossier_html"], encoding="utf-8")
        (args.out_dir / "eu_doc_art39.json").write_text(
            json.dumps(res["eu_doc_art39"], indent=2), encoding="utf-8"
        )
        (args.out_dir / "evaluation.json").write_text(
            json.dumps(res["evaluation"], indent=2), encoding="utf-8"
        )
        if res["certificate"] is not None:
            (args.out_dir / "certificate.json").write_text(
                json.dumps(res["certificate"], indent=2), encoding="utf-8"
            )

    if args.format == "json":
        summary = {
            "ppwr_doc_gate_pass": res["ppwr_doc_gate_pass"],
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
            f"[{res['verdict']}] {res['evaluation']['packaging_sku']} | "
            f"TF={p['total_fluorine_mg_kg']}ppm PFAS={p['max_single_non_poly_pfas_ppb']}/{p['sum_non_poly_pfas_ppb']}ppb | "
            f"Drift={p['formulation_drift_detected']} | Void={p['void_ratio_pct']}%"
        )
        for b in res["evaluation"]["blockers"]:
            print(f"  BLOCKER: {b}")

    return int(res["exit_code"])


if __name__ == "__main__":
    raise SystemExit(_cli())
