"""Post-June-2026 NSA IDR ($15 Admin Fee / 50-Item Cap) X12 EDI Micro-Batching Kernel.

Pure Python 3 standard library implementation:
  1. Real X12 837P + X12 835 parser & claim/service-line correlator (`NM1*85` NPI,
     `REF*TJ` TIN, `CLM` Claim ID + POS `23/21`, `SV1` CPT + `26/TC/AA` modifiers,
     `CLP` paid/billed, `CAS` CARC `45/253`, `LQ*HE` NSA RARCs
     `N830/N831/N832/N859/N871`, and QPA disclosure).
  2. 2026 Empirical Federal NSA IDR Rules Engine:
     - Excludes state-regulated fully-insured plans (retains ERISA self-funded
       and federal-fallback states only) and statutory public payers.
     - Enforces the June 11, 2026 `$15` federal administrative fee, CMS tiered
       IDRE batch fee model, and November 1, 2026 `50-item` batching cap.
     - Enforces the 90-day cooling-off state machine (`HOLD_COOLING`) against
       both active lockouts and low-EV tiny batches.
     - Auto-detects fee-splitting prohibition states (NY/CA/FL/IL/NJ/MI) and
       switches to compliant fixed tiered per-batch administrative pricing.
  3. Actionable Regulatory Emitters + Ed25519 Attestation Dossier:
     - CMS 30-business-day Open Negotiation notices (`45 CFR §149.510(b)(1)`).
     - `nsa-idr.cms.gov` RFC-4180 bulk import CSV (`READY_TO_FILE` only).
     - State DOI + CMS/DOL EBSA non-payment complaint letters (post-award 30-day
       delinquency / "胜诉呆账态").
     - Ed25519-signed《RCM 微额可追回美元审计简报》(Markdown + HTML) via
       `sovereign_core.attest`.
"""

from __future__ import annotations

import argparse
import csv
from dataclasses import dataclass, field
import datetime as dt
from decimal import Decimal, ROUND_HALF_UP
import io
import json
from pathlib import Path
import re
import sys
from typing import Any, Mapping, Sequence

# Ensure repository root is importable when invoked directly as a script
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from sovereign_core.attest import (  # noqa: E402
    DEFAULT_KEY_DIR,
    DEFAULT_LEDGER_PATH,
    append_ev_ledger,
    render_dossier,
    sign_attestation,
    verify_attestation,
)

from adapters.nsa_idr_packer.safe_harbor import (  # noqa: E402
    SafeHarborAuditReport,
    audit_safe_harbor,
    deidentify_edi_pair,
    detect_x12_delimiters,
    split_x12_segments,
)

# ---------------------------------------------------------------------------
# 2026 Federal NSA IDR Statutory & Regulatory Constants
# ---------------------------------------------------------------------------

FEDERAL_ADMIN_FEE_EFFECTIVE_DATE = dt.date(2026, 6, 11)
POST_2026_06_11_ADMIN_FEE = Decimal("15.00")
LEGACY_ADMIN_FEE = Decimal("115.00")

BATCH_CAP_EFFECTIVE_DATE = dt.date(2026, 11, 1)
MAX_BATCH_ITEMS = 50
COOLING_OFF_DAYS = 90
OPEN_NEGOTIATION_BUSINESS_DAYS = 30
IDR_INITIATION_BUSINESS_DAYS = 4
PAYER_AWARD_PAYMENT_CALENDAR_DAYS = 30

DEFAULT_PROVIDER_WIN_RATE = Decimal("0.85")
DEFAULT_IDRE_SINGLE_FEE = Decimal("600.00")
DEFAULT_IDRE_BATCH_BASE_FEE = Decimal("840.00")
DEFAULT_FAIR_MARKET_QPA_MULT = Decimal("2.20")
DEFAULT_FAIR_MARKET_BILLED_FLOOR = Decimal("0.65")

NSA_ELIGIBLE_RARCS: frozenset[str] = frozenset(
    {"N830", "N831", "N832", "N859", "N861", "N871", "N872"}
)
NSA_FEDERAL_EXPLICIT_RARCS: frozenset[str] = frozenset({"N859", "N861"})
NSA_STATE_IDR_RARCS: frozenset[str] = frozenset({"N860"})
NSA_KEY_CARCS: frozenset[str] = frozenset({"45", "253"})
NSA_QUALIFYING_POS: frozenset[str] = frozenset({"23", "21", "22", "24", "19"})
CLUSTER_MODIFIERS: frozenset[str] = frozenset({"26", "TC", "AA", "QK", "QX", "QZ"})

# Statutory public programs excluded from Federal NSA IDR
PUBLIC_PAYER_FILING_CODES: frozenset[str] = frozenset({"MB", "MA", "MC", "16", "CH", "VA"})

# States with Specified State Law (SSL) or All-Payer Model covering state-regulated
# fully-insured plans (those plans must route to state IDR, NOT Federal IDR).
SPECIFIED_STATE_LAW_STATES: frozenset[str] = frozenset(
    {
        "AZ",
        "CA",
        "CO",
        "CT",
        "DE",
        "FL",
        "GA",
        "IL",
        "MA",
        "MD",
        "ME",
        "MI",
        "MN",
        "NH",
        "NJ",
        "NM",
        "NV",
        "NY",
        "OH",
        "OR",
        "PA",
        "TX",
        "VA",
        "WA",
    }
)

# States where fully-insured plans fall back to the Federal NSA IDR process.
FEDERAL_FALLBACK_STATES: frozenset[str] = frozenset(
    {
        "AK",
        "AL",
        "AR",
        "DC",
        "HI",
        "IA",
        "ID",
        "IN",
        "KS",
        "KY",
        "LA",
        "MO",
        "MS",
        "MT",
        "NC",
        "ND",
        "NE",
        "OK",
        "RI",
        "SC",
        "SD",
        "TN",
        "UT",
        "VT",
        "WI",
        "WV",
        "WY",
    }
)

# States prohibiting percentage-of-recovery fee-splitting with medical billing/RCM vendors.
FEE_SPLITTING_PROHIBITED_STATES: dict[str, str] = {
    "NY": "N.Y. Educ. Law § 6530(19) & 8 NYCRR § 29.1(b)(4)",
    "CA": "Cal. Bus. & Prof. Code § 650 (Corporate Practice / Percentage Fee-Splitting Ban)",
    "FL": "Fla. Stat. § 456.054 & § 817.505 (Patient Brokering / Fee-Splitting Prohibition)",
    "IL": "225 ILCS 60/22.2 (Illinois Medical Practice Act Fee-Splitting Prohibition)",
    "NJ": "N.J.A.C. 13:35-6.17 (NJ Board of Medical Examiners Fee-Splitting Ban)",
    "MI": "MCL 333.16221(d)(ii) (Michigan Public Health Code Fee-Splitting Ban)",
}

STATE_DOI_DIRECTORY: dict[str, dict[str, str]] = {
    "NY": {
        "agency": "New York State Department of Financial Services (NY DFS)",
        "division": "Health Bureau / Consumer Assistance Unit",
        "portal": "https://www.dfs.ny.gov/complaint",
        "prompt_pay_statute": "N.Y. Ins. Law § 3224-a (12% statutory interest penalty)",
    },
    "CA": {
        "agency": "California Department of Insurance (CDI) / DMHC",
        "division": "Consumer Services & Market Conduct Branch",
        "portal": "https://www.insurance.ca.gov/01-consumers/101-help/",
        "prompt_pay_statute": "Cal. Ins. Code § 10123.13 & Health & Safety Code § 1371 (15% interest)",
    },
    "FL": {
        "agency": "Florida Office of Insurance Regulation (FL OIR) / DFS",
        "division": "Division of Consumer Services - Market Investigations",
        "portal": "https://www.myfloridacfo.com/division/consumers",
        "prompt_pay_statute": "Fla. Stat. § 627.6131 (12% simple annual interest)",
    },
    "TX": {
        "agency": "Texas Department of Insurance (TDI)",
        "division": "Managed Care Quality Assurance / Prompt Pay Enforcement",
        "portal": "https://www.tdi.texas.gov/consumer/complfrm.html",
        "prompt_pay_statute": "Tex. Ins. Code Ch. 843 & Ch. 1301 (tiered statutory penalties + 18% interest)",
    },
    "IL": {
        "agency": "Illinois Department of Insurance (IDOI)",
        "division": "Health Care Market Conduct & Consumer Protection",
        "portal": "https://mc.insurance.illinois.gov/",
        "prompt_pay_statute": "215 ILCS 5/368a (9% statutory interest)",
    },
    "GA": {
        "agency": "Georgia Office of Commissioner of Insurance and Safety Fire (OCI)",
        "division": "Consumer Services Division",
        "portal": "https://oci.georgia.gov/",
        "prompt_pay_statute": "O.C.G.A. § 33-24-59.14 (12% annual interest)",
    },
    "NJ": {
        "agency": "New Jersey Department of Banking and Insurance (NJ DOBI)",
        "division": "Office of Consumer Protection Services",
        "portal": "https://www.nj.gov/dobi/",
        "prompt_pay_statute": "N.J.S.A. 17B:30-26 (12% annual interest)",
    },
}

_REL_OFFSET_RE = re.compile(r"^Y(\d{4})_D([+-]\d+)$")
_CENT = Decimal("0.01")


def _q2(val: Decimal) -> Decimal:
    return val.quantize(_CENT, rounding=ROUND_HALF_UP)


def _to_dec(raw: str | Decimal | int | float, default: Decimal = Decimal("0.00")) -> Decimal:
    if isinstance(raw, Decimal):
        return raw
    s = str(raw).strip()
    if not s:
        return default
    try:
        return Decimal(s)
    except Exception:
        return default


# ---------------------------------------------------------------------------
# US Federal Holiday & Business-Day Calendar (CMS 30-Business-Day Clock)
# ---------------------------------------------------------------------------

def _nth_weekday(year: int, month: int, weekday: int, n: int) -> dt.date:
    first = dt.date(year, month, 1)
    offset = (weekday - first.weekday()) % 7
    return first + dt.timedelta(days=offset + (n - 1) * 7)


def _last_weekday(year: int, month: int, weekday: int) -> dt.date:
    next_month = dt.date(year + 1, 1, 1) if month == 12 else dt.date(year, month + 1, 1)
    last = next_month - dt.timedelta(days=1)
    offset = (last.weekday() - weekday) % 7
    return last - dt.timedelta(days=offset)


def _observed(d: dt.date) -> dt.date:
    if d.weekday() == 5:  # Saturday -> Friday
        return d - dt.timedelta(days=1)
    if d.weekday() == 6:  # Sunday -> Monday
        return d + dt.timedelta(days=1)
    return d


def us_federal_holidays(year: int) -> set[dt.date]:
    """Return US Federal Holidays (5 U.S.C. § 6103) observed dates for a year."""
    return {
        _observed(dt.date(year, 1, 1)),   # New Year's Day
        _nth_weekday(year, 1, 0, 3),      # MLK Jr. Day
        _nth_weekday(year, 2, 0, 3),      # Washington's Birthday
        _last_weekday(year, 5, 0),        # Memorial Day
        _observed(dt.date(year, 6, 19)),  # Juneteenth
        _observed(dt.date(year, 7, 4)),   # Independence Day
        _nth_weekday(year, 9, 0, 1),      # Labor Day
        _nth_weekday(year, 10, 0, 2),     # Columbus Day
        _observed(dt.date(year, 11, 11)), # Veterans Day
        _nth_weekday(year, 11, 3, 4),     # Thanksgiving Day
        _observed(dt.date(year, 12, 25)), # Christmas Day
    }


def is_business_day(d: dt.date) -> bool:
    return d.weekday() < 5 and d not in us_federal_holidays(d.year)


def add_business_days(start: dt.date, business_days: int) -> dt.date:
    """Advance `start` by `business_days` federal business days."""
    cur = start
    added = 0
    step = 1 if business_days >= 0 else -1
    target = abs(business_days)
    while added < target:
        cur += dt.timedelta(days=step)
        if is_business_day(cur):
            added += 1
    return cur


def business_days_between(start: dt.date, end: dt.date) -> int:
    """Signed federal business days from `start` to `end`."""
    if start == end:
        return 0
    step = 1 if end > start else -1
    cur = start
    count = 0
    while cur != end:
        cur += dt.timedelta(days=step)
        if is_business_day(cur):
            count += step
    return count


# ---------------------------------------------------------------------------
# Date Token Parser (supports raw YYYYMMDD + Safe Harbor Y2026_D+0014 + YYYY)
# ---------------------------------------------------------------------------

def _parse_date_token(raw: str) -> tuple[dt.date | None, int | None, int | None]:
    """Return (exact_date, relative_day_offset, year) from raw or Safe Harbor token."""
    val = raw.strip()
    if not val:
        return None, None, None
    if "-" in val and len(val) >= 17 and not val.startswith("Y"):
        val = val.split("-", 1)[0]
    m_rel = _REL_OFFSET_RE.match(val)
    if m_rel:
        return None, int(m_rel.group(2)), int(m_rel.group(1))
    digits = "".join(ch for ch in val if ch.isdigit())
    if len(digits) == 8:
        try:
            d = dt.date(int(digits[0:4]), int(digits[4:6]), int(digits[6:8]))
            return d, None, d.year
        except ValueError:
            return None, None, None
    if len(digits) == 4:
        return None, None, int(digits)
    return None, None, None


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------

@dataclass
class ServiceLine837:
    line_number: int
    cpt_code: str
    modifiers: tuple[str, ...]
    billed_amount: Decimal
    units: Decimal
    pos: str
    service_date_raw: str
    line_control_number: str = ""


@dataclass
class Claim837:
    claim_id: str
    billing_provider_name: str
    billing_npi: str
    billing_tin: str
    provider_state: str
    payer_name: str
    payer_id: str
    filing_indicator: str
    plan_hints: list[str]
    total_billed: Decimal
    pos: str
    service_date_raw: str
    service_lines: list[ServiceLine837] = field(default_factory=list)


@dataclass
class Adjustment835:
    group_code: str
    carc: str
    amount: Decimal


@dataclass
class ServiceLine835:
    cpt_code: str
    modifiers: tuple[str, ...]
    billed_amount: Decimal
    paid_amount: Decimal
    units: Decimal
    service_date_raw: str
    line_control_number: str
    adjustments: list[Adjustment835] = field(default_factory=list)
    rarcs: list[str] = field(default_factory=list)
    qpa_amount: Decimal | None = None
    patient_responsibility: Decimal = Decimal("0.00")


@dataclass
class RemitClaim835:
    claim_id: str
    status_code: str
    total_billed: Decimal
    total_paid: Decimal
    patient_responsibility: Decimal
    filing_indicator: str
    payer_icn: str
    facility_pos: str
    payer_name: str
    payer_id: str
    payee_name: str
    payee_npi: str
    payee_tin: str
    payee_state: str
    remittance_date: dt.date | None
    service_date_raw: str
    plan_hints: list[str] = field(default_factory=list)
    claim_adjustments: list[Adjustment835] = field(default_factory=list)
    claim_rarcs: list[str] = field(default_factory=list)
    claim_qpa_amount: Decimal | None = None
    service_lines: list[ServiceLine835] = field(default_factory=list)


@dataclass
class CorrelatedServiceLine:
    claim_id: str
    line_control_number: str
    billing_provider_name: str
    billing_npi: str
    billing_tin: str
    provider_state: str
    payer_name: str
    payer_id: str
    filing_indicator: str
    pos: str
    cpt_code: str
    modifiers: tuple[str, ...]
    cpt_cluster: str
    service_date_raw: str
    service_date: dt.date | None
    service_day_offset: int | None
    remittance_date: dt.date | None
    billed_amount: Decimal
    paid_amount: Decimal
    patient_responsibility: Decimal
    qpa_amount: Decimal
    carcs: tuple[str, ...]
    rarcs: tuple[str, ...]
    nsa_rarcs: tuple[str, ...]
    plan_jurisdiction: str  # FEDERAL_ERISA | FEDERAL_FALLBACK | STATE_REGULATED_FULLY_INSURED | EXCLUDED_PUBLIC_PAYER | NON_NSA_CLAIM
    eligible_for_federal_idr: bool
    exclusion_reason: str | None
    estimated_award: Decimal
    recoverable_delta: Decimal


@dataclass
class ActuarialConfig:
    as_of_date: dt.date = field(default_factory=lambda: dt.date(2026, 12, 6))
    provider_win_rate: Decimal = DEFAULT_PROVIDER_WIN_RATE
    idre_single_fee: Decimal = DEFAULT_IDRE_SINGLE_FEE
    idre_batch_base_fee: Decimal = DEFAULT_IDRE_BATCH_BASE_FEE
    fair_market_qpa_mult: Decimal = DEFAULT_FAIR_MARKET_QPA_MULT
    fair_market_billed_floor: Decimal = DEFAULT_FAIR_MARKET_BILLED_FLOOR
    max_batch_items: int = MAX_BATCH_ITEMS
    cooling_off_days: int = COOLING_OFF_DAYS
    min_batch_items: int = 10
    min_salvo_ev_usd: Decimal = Decimal("1500.00")
    urgent_deadline_business_days: int = 5
    contingency_rate: Decimal = Decimal("0.12")
    audit_kickoff_fee_usd: Decimal = Decimal("1500.00")


@dataclass
class IDRBatch:
    batch_id: str
    billing_provider_name: str
    billing_npi: str
    billing_tin: str
    provider_state: str
    payer_name: str
    payer_id: str
    cpt_cluster: str
    plan_jurisdiction: str
    items: list[CorrelatedServiceLine]
    status: str  # READY_TO_FILE | HOLD_COOLING | SKIP_NEGATIVE_EV
    cooling_reason: str
    unlock_date: dt.date | None
    open_negotiation_deadline: dt.date | None
    gross_billed_usd: Decimal
    gross_paid_usd: Decimal
    gross_qpa_usd: Decimal
    gross_delta_usd: Decimal
    federal_admin_fee_usd: Decimal
    idre_batch_fee_usd: Decimal
    expected_net_ev_usd: Decimal
    conservative_net_after_fees_usd: Decimal
    legacy_single_net_ev_usd: Decimal
    post_2026_unlock_gain_usd: Decimal


@dataclass(frozen=True)
class PricingQuote:
    provider_state: str
    fee_splitting_prohibited: bool
    pricing_mode: str  # FIXED_TIERED_BATCH_FEE | CONTINGENCY_NET_LIFT
    statutory_basis: str
    contingency_pct: float
    audit_kickoff_fee_usd: Decimal
    total_batch_service_fee_usd: Decimal
    per_batch_breakdown: list[dict[str, Any]]


@dataclass(frozen=True)
class UnpaidAward:
    idr_dispute_id: str
    determination_date: dt.date
    award_amount_usd: Decimal
    paid_to_date_usd: Decimal
    payer_name: str
    payer_id: str
    provider_name: str
    billing_npi: str
    billing_tin: str
    provider_state: str
    plan_jurisdiction: str = "FEDERAL_ERISA"
    item_count: int = 1


@dataclass
class PackSummary:
    as_of_date: dt.date
    provider_name: str
    billing_npi: str
    billing_tin: str
    provider_state: str
    total_lines_parsed: int
    eligible_lines: int
    excluded_lines: int
    exclusion_breakdown: dict[str, int]
    batches: list[IDRBatch]
    pricing_quote: PricingQuote

    @property
    def ready_batches(self) -> list[IDRBatch]:
        return [b for b in self.batches if b.status == "READY_TO_FILE"]

    @property
    def cooling_batches(self) -> list[IDRBatch]:
        return [b for b in self.batches if b.status == "HOLD_COOLING"]

    @property
    def total_ready_items(self) -> int:
        return sum(len(b.items) for b in self.ready_batches)

    @property
    def total_cooling_items(self) -> int:
        return sum(len(b.items) for b in self.cooling_batches)

    @property
    def total_ready_gross_delta_usd(self) -> Decimal:
        return _q2(sum((b.gross_delta_usd for b in self.ready_batches), Decimal("0.00")))

    @property
    def total_ready_expected_net_ev_usd(self) -> Decimal:
        return _q2(sum((b.expected_net_ev_usd for b in self.ready_batches), Decimal("0.00")))

    @property
    def total_cooling_gross_delta_usd(self) -> Decimal:
        return _q2(sum((b.gross_delta_usd for b in self.cooling_batches), Decimal("0.00")))

    @property
    def total_post_2026_unlock_gain_usd(self) -> Decimal:
        return _q2(sum((b.post_2026_unlock_gain_usd for b in self.ready_batches), Decimal("0.00")))


# ---------------------------------------------------------------------------
# X12 837P Parser
# ---------------------------------------------------------------------------

def _parse_procedure_composite(composite: str, comp_sep: str) -> tuple[str, tuple[str, ...]]:
    parts = [p.strip() for p in composite.split(comp_sep) if p.strip()]
    if not parts:
        return "", ()
    # Usually HC:99284:26 or 99284:26
    if parts[0].upper() in ("HC", "HP", "IV", "NU", "WK", "AD", "ER") and len(parts) >= 2:
        cpt = parts[1].upper()
        mods = tuple(p.upper() for p in parts[2:])
    else:
        cpt = parts[0].upper()
        mods = tuple(p.upper() for p in parts[1:])
    return cpt, mods


def parse_x12_837p(edi_text: str) -> dict[str, Claim837]:
    """Parse X12 5010 837P professional claims into a dict keyed by CLM01."""
    delims = detect_x12_delimiters(edi_text)
    segments = split_x12_segments(edi_text, delims)

    claims: dict[str, Claim837] = {}

    # Loop-scoped state
    cur_entity = ""
    billing_name = ""
    billing_npi = ""
    billing_tin = ""
    billing_state = ""

    payer_name = ""
    payer_id = ""
    filing_indicator = ""
    sub_plan_hints: list[str] = []

    cur_claim: Claim837 | None = None
    cur_line: ServiceLine837 | None = None
    in_service_loop = False
    line_seq = 0

    for seg in segments:
        if not seg:
            continue
        tag = seg[0]

        if tag == "HL":
            hl_level = seg[3] if len(seg) > 3 else ""
            cur_claim = None
            cur_line = None
            in_service_loop = False
            if hl_level == "20":  # Billing Provider hierarchy reset
                billing_name = ""
                billing_npi = ""
                billing_tin = ""
                billing_state = ""
                cur_entity = ""
            elif hl_level == "22":  # Subscriber hierarchy reset
                payer_name = ""
                payer_id = ""
                filing_indicator = ""
                sub_plan_hints = []
                cur_entity = ""
            continue

        if tag == "NM1":
            entity = seg[1] if len(seg) > 1 else ""
            cur_entity = entity
            if entity == "85":  # Billing Provider
                billing_name = seg[3].strip() if len(seg) > 3 else ""
                if len(seg) > 9 and seg[8] == "XX":
                    billing_npi = seg[9].strip()
                elif len(seg) > 9 and not billing_npi:
                    billing_npi = seg[9].strip()
            elif entity == "PR":  # Payer
                payer_name = seg[3].strip() if len(seg) > 3 else ""
                payer_id = seg[9].strip() if len(seg) > 9 else ""
                if cur_claim is not None:
                    cur_claim.payer_name = payer_name or cur_claim.payer_name
                    cur_claim.payer_id = payer_id or cur_claim.payer_id
            continue

        if tag == "N4":
            if cur_entity in ("85", "77") and len(seg) > 2 and seg[2].strip():
                if cur_entity == "85" or not billing_state:
                    billing_state = seg[2].strip().upper()
            continue

        if tag == "SBR":
            if len(seg) > 9 and seg[9].strip():
                filing_indicator = seg[9].strip().upper()
            if len(seg) > 3 and seg[3].strip():
                sub_plan_hints.append(seg[3].strip())
            if len(seg) > 4 and seg[4].strip():
                sub_plan_hints.append(seg[4].strip())
            continue

        if tag == "CLM":
            claim_id = seg[1].strip() if len(seg) > 1 else ""
            total_billed = _to_dec(seg[2]) if len(seg) > 2 else Decimal("0.00")
            pos_raw = seg[5].strip() if len(seg) > 5 else ""
            pos = pos_raw.split(delims.component)[0].strip() if pos_raw else ""
            cur_claim = Claim837(
                claim_id=claim_id,
                billing_provider_name=billing_name,
                billing_npi=billing_npi,
                billing_tin=billing_tin,
                provider_state=billing_state,
                payer_name=payer_name,
                payer_id=payer_id,
                filing_indicator=filing_indicator,
                plan_hints=list(sub_plan_hints),
                total_billed=total_billed,
                pos=pos,
                service_date_raw="",
            )
            claims[claim_id] = cur_claim
            cur_line = None
            in_service_loop = False
            line_seq = 0
            continue

        if tag == "LX":
            if cur_claim is not None:
                in_service_loop = True
                line_seq += 1
                cur_line = None
            continue

        if tag == "SV1" and cur_claim is not None:
            in_service_loop = True
            proc_comp = seg[1] if len(seg) > 1 else ""
            cpt, mods = _parse_procedure_composite(proc_comp, delims.component)
            line_billed = _to_dec(seg[2]) if len(seg) > 2 else Decimal("0.00")
            units = _to_dec(seg[4], Decimal("1")) if len(seg) > 4 else Decimal("1")
            line_pos = (seg[5].strip() if len(seg) > 5 and seg[5].strip() else cur_claim.pos)
            cur_line = ServiceLine837(
                line_number=line_seq or (len(cur_claim.service_lines) + 1),
                cpt_code=cpt,
                modifiers=mods,
                billed_amount=line_billed,
                units=units,
                pos=line_pos,
                service_date_raw=cur_claim.service_date_raw,
            )
            cur_claim.service_lines.append(cur_line)
            continue

        if tag == "DTP":
            qual = seg[1] if len(seg) > 1 else ""
            val = seg[3].strip() if len(seg) > 3 else ""
            if qual == "472" and val:
                if in_service_loop and cur_line is not None:
                    cur_line.service_date_raw = val
                elif cur_claim is not None:
                    cur_claim.service_date_raw = val
            continue

        if tag == "DTM":
            qual = seg[1] if len(seg) > 1 else ""
            val = seg[2].strip() if len(seg) > 2 else ""
            if qual == "472" and val:
                if in_service_loop and cur_line is not None:
                    cur_line.service_date_raw = val
                elif cur_claim is not None:
                    cur_claim.service_date_raw = val
            continue

        if tag == "REF":
            qual = seg[1] if len(seg) > 1 else ""
            val = seg[2].strip() if len(seg) > 2 else ""
            if qual == "TJ" and cur_entity == "85" and val:
                billing_tin = val
            elif qual == "6R" and cur_line is not None and val:
                cur_line.line_control_number = val
            elif qual in ("CE", "6P", "1L", "EV") and val:
                if cur_claim is not None:
                    cur_claim.plan_hints.append(val)
                else:
                    sub_plan_hints.append(val)
            elif qual == "2U" and cur_entity == "PR" and val:
                payer_id = val
            continue

        if tag == "NTE" and len(seg) > 2 and seg[2].strip():
            if cur_claim is not None:
                cur_claim.plan_hints.append(seg[2].strip())
            continue

    return claims


# ---------------------------------------------------------------------------
# X12 835 Parser
# ---------------------------------------------------------------------------

def _parse_cas_segment(seg: Sequence[str]) -> list[Adjustment835]:
    """Parse all repeating (CARC, amount, qty) triples from an X12 CAS segment."""
    if len(seg) < 4:
        return []
    group = seg[1].strip().upper()
    out: list[Adjustment835] = []
    idx = 2
    while idx + 1 < len(seg):
        carc = seg[idx].strip().upper()
        amt = _to_dec(seg[idx + 1])
        if carc:
            out.append(Adjustment835(group_code=group, carc=carc, amount=amt))
        idx += 3
    return out


def parse_x12_835(edi_text: str) -> list[RemitClaim835]:
    """Parse X12 5010 835 Electronic Remittance Advice claims and service lines."""
    delims = detect_x12_delimiters(edi_text)
    segments = split_x12_segments(edi_text, delims)

    remits: list[RemitClaim835] = []

    cur_entity = ""
    payer_name = ""
    payer_id = ""
    payee_name = ""
    payee_npi = ""
    payee_tin = ""
    payee_state = ""
    remittance_date: dt.date | None = None
    env_plan_hints: list[str] = []

    cur_claim: RemitClaim835 | None = None
    cur_svc: ServiceLine835 | None = None

    for seg in segments:
        if not seg:
            continue
        tag = seg[0]

        if tag == "ST":
            cur_entity = ""
            payer_name = ""
            payer_id = ""
            payee_name = ""
            payee_npi = ""
            payee_tin = ""
            payee_state = ""
            remittance_date = None
            env_plan_hints = []
            cur_claim = None
            cur_svc = None
            continue

        if tag == "BPR":
            if len(seg) > 16 and seg[16].strip():
                d, _, _ = _parse_date_token(seg[16])
                if d is not None:
                    remittance_date = d
            continue

        if tag == "N1":
            entity = seg[1] if len(seg) > 1 else ""
            cur_entity = entity
            if entity == "PR":
                payer_name = seg[2].strip() if len(seg) > 2 else ""
                if len(seg) > 4 and seg[4].strip():
                    payer_id = seg[4].strip()
            elif entity == "PE":
                payee_name = seg[2].strip() if len(seg) > 2 else ""
                if len(seg) > 4 and seg[3] == "XX":
                    payee_npi = seg[4].strip()
                elif len(seg) > 4 and seg[3] == "FI":
                    payee_tin = seg[4].strip()
            continue

        if tag == "N4":
            if cur_entity == "PE" and len(seg) > 2 and seg[2].strip():
                payee_state = seg[2].strip().upper()
            continue

        if tag == "CLP":
            cur_entity = "CLAIM"
            claim_id = seg[1].strip() if len(seg) > 1 else ""
            status_code = seg[2].strip() if len(seg) > 2 else ""
            total_billed = _to_dec(seg[3]) if len(seg) > 3 else Decimal("0.00")
            total_paid = _to_dec(seg[4]) if len(seg) > 4 else Decimal("0.00")
            patient_resp = _to_dec(seg[5]) if len(seg) > 5 else Decimal("0.00")
            filing_ind = seg[6].strip().upper() if len(seg) > 6 else ""
            payer_icn = seg[7].strip() if len(seg) > 7 else ""
            facility_pos = seg[8].strip() if len(seg) > 8 else ""
            cur_claim = RemitClaim835(
                claim_id=claim_id,
                status_code=status_code,
                total_billed=total_billed,
                total_paid=total_paid,
                patient_responsibility=patient_resp,
                filing_indicator=filing_ind,
                payer_icn=payer_icn,
                facility_pos=facility_pos,
                payer_name=payer_name,
                payer_id=payer_id,
                payee_name=payee_name,
                payee_npi=payee_npi,
                payee_tin=payee_tin,
                payee_state=payee_state,
                remittance_date=remittance_date,
                service_date_raw="",
                plan_hints=list(env_plan_hints),
            )
            remits.append(cur_claim)
            cur_svc = None
            continue

        if tag == "SVC" and cur_claim is not None:
            proc_comp = seg[1] if len(seg) > 1 else ""
            cpt, mods = _parse_procedure_composite(proc_comp, delims.component)
            billed = _to_dec(seg[2]) if len(seg) > 2 else Decimal("0.00")
            paid = _to_dec(seg[3]) if len(seg) > 3 else Decimal("0.00")
            units = _to_dec(seg[5], Decimal("1")) if len(seg) > 5 else Decimal("1")
            cur_svc = ServiceLine835(
                cpt_code=cpt,
                modifiers=mods,
                billed_amount=billed,
                paid_amount=paid,
                units=units,
                service_date_raw=cur_claim.service_date_raw,
                line_control_number="",
            )
            cur_claim.service_lines.append(cur_svc)
            continue

        if tag == "CAS" and cur_claim is not None:
            adjs = _parse_cas_segment(seg)
            if cur_svc is not None:
                cur_svc.adjustments.extend(adjs)
                for a in adjs:
                    if a.group_code == "PR":
                        cur_svc.patient_responsibility += a.amount
            else:
                cur_claim.claim_adjustments.extend(adjs)
            continue

        if tag == "LQ" and cur_claim is not None:
            qual = seg[1].strip().upper() if len(seg) > 1 else ""
            code = seg[2].strip().upper() if len(seg) > 2 else ""
            if qual == "HE" and code:
                if cur_svc is not None:
                    cur_svc.rarcs.append(code)
                else:
                    cur_claim.claim_rarcs.append(code)
            continue

        if tag == "AMT" and cur_claim is not None:
            qual = seg[1].strip().upper() if len(seg) > 1 else ""
            val = _to_dec(seg[2]) if len(seg) > 2 else Decimal("0.00")
            # QPA disclosure conventions across clearinghouses: AMT*QPA > AMT*B6 > AMT*AU
            if qual in ("QPA", "B6", "AU"):
                if cur_svc is not None:
                    if qual == "QPA" or cur_svc.qpa_amount is None or qual == "B6":
                        cur_svc.qpa_amount = val
                else:
                    if qual == "QPA" or cur_claim.claim_qpa_amount is None or qual == "B6":
                        cur_claim.claim_qpa_amount = val
            continue

        if tag == "DTM":
            qual = seg[1] if len(seg) > 1 else ""
            val = seg[2].strip() if len(seg) > 2 else ""
            if qual == "405" and cur_claim is None and val:
                d, _, _ = _parse_date_token(val)
                if d is not None and remittance_date is None:
                    remittance_date = d
            elif qual in ("472", "232") and val:
                if cur_svc is not None and qual == "472":
                    cur_svc.service_date_raw = val
                elif cur_claim is not None and not cur_claim.service_date_raw:
                    cur_claim.service_date_raw = val
            continue

        if tag == "REF":
            qual = seg[1] if len(seg) > 1 else ""
            val = seg[2].strip() if len(seg) > 2 else ""
            if qual == "TJ" and cur_entity == "PE" and val:
                payee_tin = val
            elif qual == "2U" and cur_entity == "PR" and val:
                payer_id = val
            elif qual == "6R" and cur_svc is not None and val:
                cur_svc.line_control_number = val
            elif qual == "QPA" and val:
                qpa_val = _to_dec(val)
                if cur_svc is not None:
                    cur_svc.qpa_amount = qpa_val
                elif cur_claim is not None:
                    cur_claim.claim_qpa_amount = qpa_val
            elif qual in ("1L", "6P", "CE", "EV") and val:
                if cur_claim is not None:
                    cur_claim.plan_hints.append(val)
                else:
                    env_plan_hints.append(val)
            continue

    return remits


# ---------------------------------------------------------------------------
# Jurisdiction Classifier, Correlator & Actuarial Engine
# ---------------------------------------------------------------------------

def classify_plan_jurisdiction(
    *,
    filing_indicator: str,
    payer_name: str,
    plan_hints: Sequence[str],
    provider_state: str,
    rarcs: Sequence[str],
    carcs: Sequence[str],
    pos: str,
    qpa_disclosed: bool,
    override_funding: str | None = None,
) -> tuple[str, bool, str | None]:
    """Classify claim line under 2026 Federal NSA IDR jurisdiction rules.

    Returns:
      (plan_jurisdiction, eligible_for_federal_idr, exclusion_reason)
    """
    fi = filing_indicator.upper().strip()
    state = provider_state.upper().strip()
    rarc_set = {r.upper() for r in rarcs}
    carc_set = {c.upper() for c in carcs}
    combined_meta = " ".join([payer_name, *plan_hints]).upper()

    # 1. Exclude Medicare, Medicaid, TRICARE/VA (statutorily outside NSA)
    if fi in PUBLIC_PAYER_FILING_CODES or any(
        tok in combined_meta for tok in ("MEDICARE", "MEDICAID", "TRICARE", "CHAMPVA")
    ):
        return "EXCLUDED_PUBLIC_PAYER", False, f"PUBLIC_PAYER_EXCLUDED:{fi or 'GOV'}"

    # 2. Explicit State IDR RARC (N860) -> state-regulated surprise billing law applies
    if rarc_set & NSA_STATE_IDR_RARCS:
        return "STATE_REGULATED_FULLY_INSURED", False, "STATE_IDR_RARC_N860"

    # 3. Verify NSA trigger (NSA RARC OR qualifying OON POS + CARC 45/253 + QPA)
    has_nsa_rarc = bool(rarc_set & NSA_ELIGIBLE_RARCS)
    has_qualifying_oon_signal = (
        pos in NSA_QUALIFYING_POS and bool(carc_set & NSA_KEY_CARCS) and qpa_disclosed
    )
    if not (has_nsa_rarc or has_qualifying_oon_signal):
        return "NON_NSA_CLAIM", False, "MISSING_NSA_RARC_OR_QUALIFYING_POS"

    # 4. Determine plan funding type: claim-level hints take precedence over payer name
    funding = (override_funding or "").upper().strip()
    hints_text = " ".join(plan_hints).upper()
    payer_upper = payer_name.upper()

    _ERISA_KEYS = ("ERISA", "SELF-FUND", "SELF_FUND", "SELFFUND", "ASO", "PLAN_ERISA")
    _FULLY_INSURED_KEYS = (
        "FULLY-INSURED",
        "FULLY_INSURED",
        "FULLYINSURED",
        "STATE-REG",
        "STATE_REG",
        "STATE_PLAN",
        "HMO_STATE",
        "PLAN_STATE_FULLY_INSURED",
    )
    _FALLBACK_KEYS = ("FEDERAL-FALLBACK", "FEDERAL_FALLBACK", "PLAN_FEDERAL_FALLBACK")

    if not funding:
        # Claim-level plan hints first (most specific)
        if any(k in hints_text for k in _FULLY_INSURED_KEYS):
            funding = "FULLY_INSURED"
        elif any(k in hints_text for k in _ERISA_KEYS):
            funding = "ERISA_SELF_FUNDED"
        elif any(k in hints_text for k in _FALLBACK_KEYS):
            funding = "FEDERAL_FALLBACK"
        # Explicit CMS Federal IDR RARC (N859/N861)
        elif rarc_set & NSA_FEDERAL_EXPLICIT_RARCS:
            funding = "ERISA_SELF_FUNDED"
        # Payer name fallback
        elif any(k in payer_upper for k in _FULLY_INSURED_KEYS):
            funding = "FULLY_INSURED"
        elif any(k in payer_upper for k in _ERISA_KEYS):
            funding = "ERISA_SELF_FUNDED"
        elif state in FEDERAL_FALLBACK_STATES:
            funding = "FEDERAL_FALLBACK"
        else:
            # Conservative default in SSL states: never guess ERISA without evidence
            funding = "FULLY_INSURED"

    if funding == "ERISA_SELF_FUNDED":
        return "FEDERAL_ERISA", True, None

    if funding == "FEDERAL_FALLBACK" or state in FEDERAL_FALLBACK_STATES:
        return "FEDERAL_FALLBACK", True, None

    if state in SPECIFIED_STATE_LAW_STATES or funding == "FULLY_INSURED":
        return (
            "STATE_REGULATED_FULLY_INSURED",
            False,
            f"STATE_REGULATED_FULLY_INSURED_PLAN:{state or 'UNKNOWN'}",
        )

    return "FEDERAL_FALLBACK", True, None


def _build_cpt_cluster(cpt_code: str, modifiers: Sequence[str]) -> str:
    sig_mods = sorted({m.upper() for m in modifiers if m.upper() in CLUSTER_MODIFIERS})
    if sig_mods:
        return f"{cpt_code.upper()}:{','.join(sig_mods)}"
    return cpt_code.upper()


def estimate_recoverable_delta(
    *,
    billed: Decimal,
    paid: Decimal,
    patient_resp: Decimal,
    qpa: Decimal,
    config: ActuarialConfig,
) -> tuple[Decimal, Decimal]:
    """Return (estimated_award_usd, recoverable_delta_usd) capped at billed charges."""
    if billed <= Decimal("0.00"):
        return Decimal("0.00"), Decimal("0.00")
    if qpa > Decimal("0.00"):
        target = min(
            billed,
            max(qpa * config.fair_market_qpa_mult, billed * config.fair_market_billed_floor),
        )
    else:
        target = billed * config.fair_market_billed_floor
    target = _q2(target)
    recognized = paid + patient_resp
    delta = max(Decimal("0.00"), _q2(target - recognized))
    return target, delta


def correlate_837_835(
    claims_837: Mapping[str, Claim837],
    remits_835: Sequence[RemitClaim835],
    *,
    config: ActuarialConfig | None = None,
    plan_funding_overrides: Mapping[str, str] | None = None,
    provider_state_override: str | None = None,
) -> list[CorrelatedServiceLine]:
    """Join parsed X12 837P claims with X12 835 remittances at the service-line level."""
    cfg = config or ActuarialConfig()
    overrides = plan_funding_overrides or {}
    correlated: list[CorrelatedServiceLine] = []

    for rclaim in remits_835:
        c837 = claims_837.get(rclaim.claim_id)

        # Build lookup pool for 837 service lines
        unmatched_837_lines = list(c837.service_lines) if c837 else []

        def _match_837_line(svc: ServiceLine835) -> ServiceLine837 | None:
            # 1. Exact REF*6R line control number join
            if svc.line_control_number:
                for idx, cand in enumerate(unmatched_837_lines):
                    if cand.line_control_number == svc.line_control_number:
                        return unmatched_837_lines.pop(idx)
            # 2. Exact (CPT, modifiers) join
            for idx, cand in enumerate(unmatched_837_lines):
                if cand.cpt_code == svc.cpt_code and cand.modifiers == svc.modifiers:
                    return unmatched_837_lines.pop(idx)
            # 3. Fallback CPT-only join
            for idx, cand in enumerate(unmatched_837_lines):
                if cand.cpt_code == svc.cpt_code:
                    return unmatched_837_lines.pop(idx)
            return None

        # If 835 has no SVC lines (claim-level only), synthesize from 837 or CLP
        svc_lines = rclaim.service_lines
        if not svc_lines and c837 and c837.service_lines:
            svc_lines = [
                ServiceLine835(
                    cpt_code=l.cpt_code,
                    modifiers=l.modifiers,
                    billed_amount=l.billed_amount,
                    paid_amount=rclaim.total_paid if len(c837.service_lines) == 1 else Decimal("0.00"),
                    units=l.units,
                    service_date_raw=l.service_date_raw or rclaim.service_date_raw,
                    line_control_number=l.line_control_number,
                    adjustments=list(rclaim.claim_adjustments),
                    rarcs=list(rclaim.claim_rarcs),
                    qpa_amount=rclaim.claim_qpa_amount,
                    patient_responsibility=rclaim.patient_responsibility if len(c837.service_lines) == 1 else Decimal("0.00"),
                )
                for l in c837.service_lines
            ]

        for svc in svc_lines:
            s837 = _match_837_line(svc)

            billing_name = (
                (c837.billing_provider_name if c837 and c837.billing_provider_name else "")
                or rclaim.payee_name
                or "UNKNOWN_PROVIDER"
            )
            billing_npi = (c837.billing_npi if c837 and c837.billing_npi else "") or rclaim.payee_npi
            billing_tin = (c837.billing_tin if c837 and c837.billing_tin else "") or rclaim.payee_tin
            provider_state = (
                (provider_state_override or "").upper().strip()
                or (c837.provider_state if c837 and c837.provider_state else "")
                or rclaim.payee_state
                or "UNKNOWN"
            )
            payer_name = rclaim.payer_name or (c837.payer_name if c837 else "UNKNOWN_PAYER")
            payer_id = rclaim.payer_id or (c837.payer_id if c837 else "UNKNOWN_PAYER_ID")
            filing_ind = rclaim.filing_indicator or (c837.filing_indicator if c837 else "")
            pos = (
                (s837.pos if s837 and s837.pos else "")
                or (c837.pos if c837 and c837.pos else "")
                or rclaim.facility_pos
            )

            # Merge modifiers from both 837P SV1 and 835 SVC preserving order
            merged_mods: list[str] = []
            for m in (*(s837.modifiers if s837 else ()), *svc.modifiers):
                if m and m not in merged_mods:
                    merged_mods.append(m)
            modifiers = tuple(merged_mods)

            all_adjs = [*rclaim.claim_adjustments, *svc.adjustments]
            carcs = tuple(dict.fromkeys(a.carc for a in all_adjs if a.carc))
            all_rarcs = tuple(dict.fromkeys([*rclaim.claim_rarcs, *svc.rarcs]))
            nsa_rarcs = tuple(r for r in all_rarcs if r in NSA_ELIGIBLE_RARCS)

            billed = svc.billed_amount if svc.billed_amount > 0 else (s837.billed_amount if s837 else rclaim.total_billed)
            paid = svc.paid_amount
            patient_resp = svc.patient_responsibility
            if patient_resp == 0 and len(svc_lines) == 1:
                patient_resp = rclaim.patient_responsibility

            qpa_raw = svc.qpa_amount if svc.qpa_amount is not None else rclaim.claim_qpa_amount
            qpa_disclosed = qpa_raw is not None and qpa_raw > Decimal("0.00")
            qpa_effective = qpa_raw if qpa_raw is not None else (paid + patient_resp)

            combined_hints = [*(c837.plan_hints if c837 else ()), *rclaim.plan_hints]
            override_funding = overrides.get(rclaim.claim_id) or overrides.get(payer_id)

            jurisdiction, eligible, excl_reason = classify_plan_jurisdiction(
                filing_indicator=filing_ind,
                payer_name=payer_name,
                plan_hints=combined_hints,
                provider_state=provider_state,
                rarcs=all_rarcs,
                carcs=carcs,
                pos=pos,
                qpa_disclosed=qpa_disclosed,
                override_funding=override_funding,
            )

            est_award, delta = estimate_recoverable_delta(
                billed=billed,
                paid=paid,
                patient_resp=patient_resp,
                qpa=qpa_effective,
                config=cfg,
            )
            if eligible and delta <= Decimal("0.00"):
                eligible = False
                excl_reason = "ZERO_UNDERPAYMENT_DELTA"

            dos_raw = (
                svc.service_date_raw
                or (s837.service_date_raw if s837 else "")
                or rclaim.service_date_raw
                or (c837.service_date_raw if c837 else "")
            )
            dos_date, dos_offset, _ = _parse_date_token(dos_raw)

            correlated.append(
                CorrelatedServiceLine(
                    claim_id=rclaim.claim_id,
                    line_control_number=svc.line_control_number or (s837.line_control_number if s837 else ""),
                    billing_provider_name=billing_name,
                    billing_npi=billing_npi,
                    billing_tin=billing_tin,
                    provider_state=provider_state,
                    payer_name=payer_name,
                    payer_id=payer_id,
                    filing_indicator=filing_ind,
                    pos=pos,
                    cpt_code=svc.cpt_code,
                    modifiers=modifiers,
                    cpt_cluster=_build_cpt_cluster(svc.cpt_code, modifiers),
                    service_date_raw=dos_raw,
                    service_date=dos_date,
                    service_day_offset=dos_offset,
                    remittance_date=rclaim.remittance_date,
                    billed_amount=_q2(billed),
                    paid_amount=_q2(paid),
                    patient_responsibility=_q2(patient_resp),
                    qpa_amount=_q2(qpa_effective),
                    carcs=carcs,
                    rarcs=all_rarcs,
                    nsa_rarcs=nsa_rarcs,
                    plan_jurisdiction=jurisdiction,
                    eligible_for_federal_idr=eligible,
                    exclusion_reason=excl_reason,
                    estimated_award=est_award,
                    recoverable_delta=delta,
                )
            )
    return correlated


# ---------------------------------------------------------------------------
# 2026 Fee Models, Anti-Fee-Splitting Pricing & 50-Item Cooling-Off Packer
# ---------------------------------------------------------------------------

def federal_admin_fee(as_of_date: dt.date) -> Decimal:
    """Return statutory CMS Federal IDR non-refundable administrative fee."""
    if as_of_date >= FEDERAL_ADMIN_FEE_EFFECTIVE_DATE:
        return POST_2026_06_11_ADMIN_FEE
    return LEGACY_ADMIN_FEE


def idre_batch_fee(
    item_count: int,
    *,
    single_fee: Decimal = DEFAULT_IDRE_SINGLE_FEE,
    batch_base_fee: Decimal = DEFAULT_IDRE_BATCH_BASE_FEE,
) -> Decimal:
    """CMS tiered IDRE certified-entity fee model with 2026.11.1 50-item ceiling.

    Tiers (per CMS IDR Fee Final Rule tiered 25-line-item batch increments):
      - 1 item:       single determination fee ($600 default)
      - 2–20 items:   base batched determination fee ($840 default)
      - 21–45 items:  base + 25% tier 1 increment ($1,050 default)
      - 46–50 items:  base + 50% tier 2 increment ($1,260 default)
      - >50 items:    prohibited under 2026.11.1 50-item cap
    """
    if item_count <= 0:
        return Decimal("0.00")
    if item_count > MAX_BATCH_ITEMS:
        raise ValueError(
            f"Batch item count {item_count} exceeds 2026.11.1 statutory cap of {MAX_BATCH_ITEMS}"
        )
    if item_count == 1:
        return _q2(single_fee)
    if item_count <= 20:
        return _q2(batch_base_fee)
    if item_count <= 45:
        return _q2(batch_base_fee * Decimal("1.25"))
    return _q2(batch_base_fee * Decimal("1.50"))


def fixed_tiered_batch_service_fee(item_count: int) -> Decimal:
    """Fee-splitting-safe flat administrative fee tiered purely by batch size (never %)."""
    if item_count <= 0:
        return Decimal("0.00")
    if item_count <= 10:
        return Decimal("250.00")
    if item_count <= 25:
        return Decimal("450.00")
    return Decimal("750.00")


def quote_vendor_pricing(
    provider_state: str,
    batches: Sequence[IDRBatch],
    *,
    config: ActuarialConfig | None = None,
) -> PricingQuote:
    """Auto-switch between Fixed Tiered Batch Fee (NY/CA/FL/IL/NJ/MI) and Net-Lift Contingency."""
    cfg = config or ActuarialConfig()
    state = provider_state.upper().strip()
    prohibited = state in FEE_SPLITTING_PROHIBITED_STATES
    ready = [b for b in batches if b.status == "READY_TO_FILE"]

    breakdown: list[dict[str, Any]] = []
    total_fee = Decimal("0.00")

    if prohibited:
        for b in ready:
            fee = fixed_tiered_batch_service_fee(len(b.items))
            total_fee += fee
            breakdown.append(
                {
                    "batch_id": b.batch_id,
                    "item_count": len(b.items),
                    "fee_structure": "FIXED_TIER_BY_LINE_COUNT",
                    "vendor_fee_usd": str(fee),
                }
            )
        return PricingQuote(
            provider_state=state,
            fee_splitting_prohibited=True,
            pricing_mode="FIXED_TIERED_BATCH_FEE",
            statutory_basis=FEE_SPLITTING_PROHIBITED_STATES[state],
            contingency_pct=0.0,
            audit_kickoff_fee_usd=_q2(cfg.audit_kickoff_fee_usd),
            total_batch_service_fee_usd=_q2(total_fee),
            per_batch_breakdown=breakdown,
        )

    for b in ready:
        fee = _q2(max(Decimal("0.00"), b.expected_net_ev_usd * cfg.contingency_rate))
        total_fee += fee
        breakdown.append(
            {
                "batch_id": b.batch_id,
                "item_count": len(b.items),
                "fee_structure": f"CONTINGENCY_{int(cfg.contingency_rate * 100)}PCT_NET_LIFT",
                "vendor_fee_usd": str(fee),
            }
        )
    return PricingQuote(
        provider_state=state,
        fee_splitting_prohibited=False,
        pricing_mode="CONTINGENCY_NET_LIFT",
        statutory_basis="Permissive RCM contingency jurisdiction (fixed-tier option also available)",
        contingency_pct=float(cfg.contingency_rate * 100),
        audit_kickoff_fee_usd=_q2(cfg.audit_kickoff_fee_usd),
        total_batch_service_fee_usd=_q2(total_fee),
        per_batch_breakdown=breakdown,
    )


def _lookup_prior_cooling_date(
    cooling_ledger: Mapping[Any, Any] | None,
    tin: str,
    payer_id: str,
    cpt_cluster: str,
) -> dt.date | None:
    if not cooling_ledger:
        return None
    candidates = [
        (tin, payer_id, cpt_cluster),
        f"{tin}|{payer_id}|{cpt_cluster}",
        f"{payer_id}|{cpt_cluster}",
    ]
    for key in candidates:
        if key in cooling_ledger:
            val = cooling_ledger[key]
            if isinstance(val, dt.date):
                return val
            if isinstance(val, str):
                try:
                    return dt.date.fromisoformat(val.strip())
                except ValueError:
                    d, _, _ = _parse_date_token(val)
                    return d
    return None


def _partition_by_30_business_day_window(
    items: Sequence[CorrelatedServiceLine],
) -> list[list[CorrelatedServiceLine]]:
    """Partition items in a cluster so no batch spans >30 business days (~42 calendar days)."""
    if not items:
        return []

    def _sort_key(item: CorrelatedServiceLine) -> tuple[int, int]:
        if item.service_date is not None:
            return (0, item.service_date.toordinal())
        if item.service_day_offset is not None:
            return (1, item.service_day_offset)
        return (2, 0)

    ordered = sorted(items, key=_sort_key)
    windows: list[list[CorrelatedServiceLine]] = []
    current: list[CorrelatedServiceLine] = []
    window_start_date: dt.date | None = None
    window_start_offset: int | None = None

    for item in ordered:
        if not current:
            current = [item]
            window_start_date = item.service_date
            window_start_offset = item.service_day_offset
            continue

        fits = True
        if window_start_date is not None and item.service_date is not None:
            fits = business_days_between(window_start_date, item.service_date) <= OPEN_NEGOTIATION_BUSINESS_DAYS
        elif window_start_offset is not None and item.service_day_offset is not None:
            # 30 business days ~= 42 calendar days in relative-offset Safe Harbor mode
            fits = (item.service_day_offset - window_start_offset) <= 42

        if fits:
            current.append(item)
        else:
            windows.append(current)
            current = [item]
            window_start_date = item.service_date
            window_start_offset = item.service_day_offset

    if current:
        windows.append(current)
    return windows


def pack_idr_batches(
    lines: Sequence[CorrelatedServiceLine],
    *,
    config: ActuarialConfig | None = None,
    cooling_ledger: Mapping[Any, Any] | None = None,
) -> PackSummary:
    """Run 50-item greedy bin-packing + 90-day cooling-off state machine + EV scoring."""
    cfg = config or ActuarialConfig()
    if cfg.max_batch_items > MAX_BATCH_ITEMS:
        raise ValueError(f"max_batch_items cannot exceed statutory cap {MAX_BATCH_ITEMS}")

    admin_fee = federal_admin_fee(cfg.as_of_date)

    exclusion_breakdown: dict[str, int] = {}
    eligible_lines: list[CorrelatedServiceLine] = []
    for line in lines:
        if line.eligible_for_federal_idr:
            eligible_lines.append(line)
        else:
            reason = line.exclusion_reason or line.plan_jurisdiction
            exclusion_breakdown[reason] = exclusion_breakdown.get(reason, 0) + 1

    # Group strictly by CMS batching lane: (TIN, PayerID, CPT+Modifier Cluster)
    lanes: dict[tuple[str, str, str], list[CorrelatedServiceLine]] = {}
    for line in eligible_lines:
        lane_key = (line.billing_tin or line.billing_npi, line.payer_id, line.cpt_cluster)
        lanes.setdefault(lane_key, []).append(line)

    batches: list[IDRBatch] = []
    batch_counter = 0

    for (tin, payer_id, cpt_cluster), lane_items in sorted(lanes.items()):
        prior_date = _lookup_prior_cooling_date(cooling_ledger, tin, payer_id, cpt_cluster)
        active_lockout = False
        lockout_unlock_date: dt.date | None = None
        if prior_date is not None:
            elapsed = (cfg.as_of_date - prior_date).days
            if elapsed < cfg.cooling_off_days:
                active_lockout = True
                lockout_unlock_date = prior_date + dt.timedelta(days=cfg.cooling_off_days)

        windows = _partition_by_30_business_day_window(lane_items)
        lane_salvo_fired = False

        # Process windows with highest aggregate delta first so the 1st salvo captures maximum EV
        windows.sort(
            key=lambda w: sum((x.recoverable_delta for x in w), Decimal("0.00")),
            reverse=True,
        )

        for window_items in windows:
            # Greedy EV packing: sort descending by recoverable_delta before chunking at 50 items
            sorted_items = sorted(window_items, key=lambda x: x.recoverable_delta, reverse=True)
            for offset in range(0, len(sorted_items), cfg.max_batch_items):
                chunk = sorted_items[offset : offset + cfg.max_batch_items]
                batch_counter += 1
                sample = chunk[0]
                batch_id = f"IDR26-{payer_id[:6].upper()}-{cpt_cluster.replace(':', '_').replace(',', '_')}-{batch_counter:03d}"

                gross_billed = _q2(sum((x.billed_amount for x in chunk), Decimal("0.00")))
                gross_paid = _q2(sum((x.paid_amount for x in chunk), Decimal("0.00")))
                gross_qpa = _q2(sum((x.qpa_amount for x in chunk), Decimal("0.00")))
                gross_delta = _q2(sum((x.recoverable_delta for x in chunk), Decimal("0.00")))

                idre_fee = idre_batch_fee(
                    len(chunk),
                    single_fee=cfg.idre_single_fee,
                    batch_base_fee=cfg.idre_batch_base_fee,
                )

                # Risk-adjusted Expected Net EV:
                # Winner recovers award and gets IDRE fee refunded; $15 admin fee is non-refundable.
                # Loser forfeits IDRE fee (prob = 1 - win_rate).
                expected_net_ev = _q2(
                    cfg.provider_win_rate * gross_delta
                    - admin_fee
                    - (Decimal("1.00") - cfg.provider_win_rate) * idre_fee
                )
                conservative_net = _q2(gross_delta - admin_fee - idre_fee)

                # Legacy Pre-June-2026 Single-Claim Benchmark ($115 admin + $600 single IDRE)
                # Each claim individually would only be filed if positive EV under legacy fees.
                legacy_single_total = Decimal("0.00")
                for x in chunk:
                    single_ev = _q2(
                        cfg.provider_win_rate * x.recoverable_delta
                        - LEGACY_ADMIN_FEE
                        - (Decimal("1.00") - cfg.provider_win_rate) * cfg.idre_single_fee
                    )
                    if single_ev > Decimal("0.00"):
                        legacy_single_total += single_ev
                legacy_single_total = _q2(legacy_single_total)
                unlock_gain = _q2(max(Decimal("0.00"), expected_net_ev - legacy_single_total))

                # Earliest Open Negotiation deadline among items with remittance_date
                remit_dates = [x.remittance_date for x in chunk if x.remittance_date is not None]
                on_deadline: dt.date | None = None
                days_to_deadline: int | None = None
                if remit_dates:
                    earliest_remit = min(remit_dates)
                    on_deadline = add_business_days(earliest_remit, OPEN_NEGOTIATION_BUSINESS_DAYS)
                    days_to_deadline = business_days_between(cfg.as_of_date, on_deadline)

                # 90-Day Cooling-Off & Salvo Quality State Machine
                if expected_net_ev <= Decimal("0.00"):
                    status = "SKIP_NEGATIVE_EV"
                    cooling_reason = "NEGATIVE_EXPECTED_NET_EV"
                    unlock_date = None
                elif active_lockout:
                    status = "HOLD_COOLING"
                    cooling_reason = (
                        f"ACTIVE_90D_COOLING_OFF_LOCKOUT:PRIOR={prior_date.isoformat()}"
                    )
                    unlock_date = lockout_unlock_date
                elif lane_salvo_fired:
                    status = "HOLD_COOLING"
                    cooling_reason = "OVERFLOW_PENDING_90D_COOLING_AFTER_SALVO_1"
                    unlock_date = cfg.as_of_date + dt.timedelta(days=cfg.cooling_off_days)
                else:
                    urgent = (
                        days_to_deadline is not None
                        and 0 <= days_to_deadline <= cfg.urgent_deadline_business_days
                    )
                    meets_salvo_bar = (
                        len(chunk) >= cfg.min_batch_items
                        or expected_net_ev >= cfg.min_salvo_ev_usd
                        or urgent
                    )
                    if not meets_salvo_bar:
                        status = "HOLD_COOLING"
                        cooling_reason = (
                            f"ACCUMULATE_BEFORE_90D_COOLING_LOCKOUT:"
                            f"ITEMS={len(chunk)}<{cfg.min_batch_items}_EV=${expected_net_ev}<${cfg.min_salvo_ev_usd}"
                        )
                        unlock_date = None
                    else:
                        status = "READY_TO_FILE"
                        cooling_reason = "CLEAR_URGENT_DEADLINE" if urgent else "CLEAR"
                        unlock_date = None
                        lane_salvo_fired = True

                batches.append(
                    IDRBatch(
                        batch_id=batch_id,
                        billing_provider_name=sample.billing_provider_name,
                        billing_npi=sample.billing_npi,
                        billing_tin=sample.billing_tin,
                        provider_state=sample.provider_state,
                        payer_name=sample.payer_name,
                        payer_id=sample.payer_id,
                        cpt_cluster=cpt_cluster,
                        plan_jurisdiction=sample.plan_jurisdiction,
                        items=chunk,
                        status=status,
                        cooling_reason=cooling_reason,
                        unlock_date=unlock_date,
                        open_negotiation_deadline=on_deadline,
                        gross_billed_usd=gross_billed,
                        gross_paid_usd=gross_paid,
                        gross_qpa_usd=gross_qpa,
                        gross_delta_usd=gross_delta,
                        federal_admin_fee_usd=admin_fee,
                        idre_batch_fee_usd=idre_fee,
                        expected_net_ev_usd=expected_net_ev,
                        conservative_net_after_fees_usd=conservative_net,
                        legacy_single_net_ev_usd=legacy_single_total,
                        post_2026_unlock_gain_usd=unlock_gain,
                    )
                )

    status_rank = {"READY_TO_FILE": 0, "HOLD_COOLING": 1, "SKIP_NEGATIVE_EV": 2}
    batches.sort(key=lambda b: (status_rank.get(b.status, 9), -b.expected_net_ev_usd))

    first_line = lines[0] if lines else None
    provider_name = first_line.billing_provider_name if first_line else "UNKNOWN_PROVIDER"
    billing_npi = first_line.billing_npi if first_line else ""
    billing_tin = first_line.billing_tin if first_line else ""
    provider_state = first_line.provider_state if first_line else "UNKNOWN"

    pricing_quote = quote_vendor_pricing(provider_state, batches, config=cfg)

    return PackSummary(
        as_of_date=cfg.as_of_date,
        provider_name=provider_name,
        billing_npi=billing_npi,
        billing_tin=billing_tin,
        provider_state=provider_state,
        total_lines_parsed=len(lines),
        eligible_lines=len(eligible_lines),
        excluded_lines=len(lines) - len(eligible_lines),
        exclusion_breakdown=exclusion_breakdown,
        batches=batches,
        pricing_quote=pricing_quote,
    )


# ---------------------------------------------------------------------------
# Actionable Regulatory Output Generators
# ---------------------------------------------------------------------------

def generate_open_negotiation_notice(
    batch: IDRBatch,
    *,
    as_of_date: dt.date,
) -> str:
    """Generate statutory CMS 30-Business-Day Open Negotiation Notice (45 CFR §149.510(b)(1))."""
    negotiation_end = add_business_days(as_of_date, OPEN_NEGOTIATION_BUSINESS_DAYS)
    idr_window_end = add_business_days(negotiation_end, IDR_INITIATION_BUSINESS_DAYS)
    target_offer = _q2(sum((x.estimated_award for x in batch.items), Decimal("0.00")))
    sample_rarcs = sorted({r for x in batch.items for r in x.nsa_rarcs})
    sample_pos = sorted({x.pos for x in batch.items if x.pos})

    lines = [
        "========================================================================",
        "NOTICE OF INITIATION OF OPEN NEGOTIATION PERIOD",
        "Pursuant to the No Surprises Act (42 U.S.C. § 300gg-111(c)(1)(A)),",
        "45 CFR § 149.510(b)(1), 29 CFR § 2590.716-8(b)(1), 26 CFR § 54.9816-8T",
        "========================================================================",
        f"Notice Date:                {as_of_date.isoformat()}",
        f"Dispute Batch Reference:    {batch.batch_id}",
        f"Plan Jurisdiction:          {batch.plan_jurisdiction} (Federal IDR Eligible)",
        f"30-Business-Day Period End: {negotiation_end.isoformat()}",
        f"4-Business-Day IDR Filing:  Through {idr_window_end.isoformat()} if unresolved",
        "",
        "1. INITIATING NONPARTICIPATING PROVIDER",
        f"   Provider / Group Name:   {batch.billing_provider_name}",
        f"   Billing NPI:             {batch.billing_npi}",
        f"   Federal TIN (EIN):       {batch.billing_tin}",
        f"   Practice State:          {batch.provider_state}",
        "",
        "2. GROUP HEALTH PLAN / ISSUER",
        f"   Payer / Plan Sponsor:    {batch.payer_name}",
        f"   Payer ID:                {batch.payer_id}",
        "",
        "3. DISPUTED QUALIFIED ITEMS / SERVICES SUMMARY (<= 50-ITEM CAP COMPLIANT)",
        f"   CPT / Modifier Cluster:  {batch.cpt_cluster}",
        f"   Qualified Line Count:    {len(batch.items)} (Statutory Cap: {MAX_BATCH_ITEMS})",
        f"   Place of Service (POS):  {', '.join(sample_pos) or 'N/A'}",
        f"   Observed NSA RARCs:      {', '.join(sample_rarcs) or 'N/A'}",
        f"   Aggregate Billed Amount: ${batch.gross_billed_usd:,.2f}",
        f"   Aggregate Initial Paid:  ${batch.gross_paid_usd:,.2f}",
        f"   Aggregate Disclosed QPA: ${batch.gross_qpa_usd:,.2f}",
        f"   Proposed Out-of-Network Total Payment Offer: ${target_offer:,.2f}",
        f"   Net Additional Payment Requested (Delta):    ${batch.gross_delta_usd:,.2f}",
        "",
        "4. ITEMIZED CLAIM SCHEDULE (Safe-Harbor Pseudonymized Control IDs)",
        "   Claim Control ID       | Service Date   | CPT / Mods    | Paid ($)   | QPA ($)    | Offer ($)",
        "   -----------------------+----------------+---------------+------------+------------+-----------",
    ]
    for item in batch.items:
        mods_str = f"{item.cpt_code}:{','.join(item.modifiers)}" if item.modifiers else item.cpt_code
        lines.append(
            f"   {item.claim_id[:22]:<22} | {item.service_date_raw[:14]:<14} | "
            f"{mods_str[:13]:<13} | {item.paid_amount:>10.2f} | "
            f"{item.qpa_amount:>10.2f} | {item.estimated_award:>9.2f}"
        )
    lines.extend(
        [
            "",
            "5. STATUTORY NOTICE",
            "   Please remit your written counter-offer or confirm QPA methodology details under",
            "   45 CFR § 149.140(d) prior to expiration of the 30-business-day Open Negotiation",
            "   period. Absent resolution, the initiating provider will submit a batched Federal",
            f"   IDR dispute via https://nsa-idr.cms.gov (post-June-2026 $15 federal admin fee).",
            "========================================================================",
        ]
    )
    return "\n".join(lines)


def generate_cms_idr_csv(
    batches: Sequence[IDRBatch],
    *,
    include_cooling: bool = False,
) -> str:
    """Emit RFC-4180 CSV formatted for `nsa-idr.cms.gov` Federal IDR bulk upload."""
    fieldnames = [
        "batch_id",
        "batch_status",
        "claim_control_number",
        "line_control_number",
        "billing_provider_name",
        "billing_provider_npi",
        "billing_provider_tin",
        "provider_state",
        "payer_name",
        "payer_id",
        "plan_jurisdiction",
        "service_date",
        "place_of_service",
        "cpt_code",
        "modifiers",
        "cpt_cluster",
        "billed_amount_usd",
        "paid_amount_usd",
        "patient_cost_share_usd",
        "qpa_amount_usd",
        "carc_codes",
        "nsa_rarc_codes",
        "estimated_award_usd",
        "recoverable_delta_usd",
        "batch_admin_fee_usd",
        "batch_idre_fee_usd",
        "open_negotiation_deadline",
    ]
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=fieldnames, lineterminator="\n")
    writer.writeheader()

    for batch in batches:
        if batch.status != "READY_TO_FILE" and not (include_cooling and batch.status == "HOLD_COOLING"):
            continue
        deadline_str = (
            batch.open_negotiation_deadline.isoformat()
            if batch.open_negotiation_deadline
            else ""
        )
        for item in batch.items:
            writer.writerow(
                {
                    "batch_id": batch.batch_id,
                    "batch_status": batch.status,
                    "claim_control_number": item.claim_id,
                    "line_control_number": item.line_control_number,
                    "billing_provider_name": item.billing_provider_name,
                    "billing_provider_npi": item.billing_npi,
                    "billing_provider_tin": item.billing_tin,
                    "provider_state": item.provider_state,
                    "payer_name": item.payer_name,
                    "payer_id": item.payer_id,
                    "plan_jurisdiction": item.plan_jurisdiction,
                    "service_date": item.service_date_raw,
                    "place_of_service": item.pos,
                    "cpt_code": item.cpt_code,
                    "modifiers": ":".join(item.modifiers),
                    "cpt_cluster": item.cpt_cluster,
                    "billed_amount_usd": f"{item.billed_amount:.2f}",
                    "paid_amount_usd": f"{item.paid_amount:.2f}",
                    "patient_cost_share_usd": f"{item.patient_responsibility:.2f}",
                    "qpa_amount_usd": f"{item.qpa_amount:.2f}",
                    "carc_codes": ";".join(item.carcs),
                    "nsa_rarc_codes": ";".join(item.nsa_rarcs),
                    "estimated_award_usd": f"{item.estimated_award:.2f}",
                    "recoverable_delta_usd": f"{item.recoverable_delta:.2f}",
                    "batch_admin_fee_usd": f"{batch.federal_admin_fee_usd:.2f}",
                    "batch_idre_fee_usd": f"{batch.idre_batch_fee_usd:.2f}",
                    "open_negotiation_deadline": deadline_str,
                }
            )
    return buf.getvalue()


def generate_doi_escalation_letter(
    award: UnpaidAward,
    *,
    as_of_date: dt.date,
) -> str:
    """Generate State DOI + CMS/DOL EBSA non-payment complaint for overdue IDR awards.

    Targets post-5th-Circuit payer slow-pay ("胜诉呆账态") when an insurer fails to
    remit a binding IDRE award within 30 calendar days (`42 U.S.C. § 300gg-111(c)(6)`).
    """
    due_date = award.determination_date + dt.timedelta(days=PAYER_AWARD_PAYMENT_CALENDAR_DAYS)
    overdue_days = max(0, (as_of_date - due_date).days)
    unpaid_balance = _q2(max(Decimal("0.00"), award.award_amount_usd - award.paid_to_date_usd))

    state = award.provider_state.upper().strip()
    doi = STATE_DOI_DIRECTORY.get(
        state,
        {
            "agency": f"{state} Department of Insurance (State DOI)",
            "division": "Market Conduct & Health Enforcement Division",
            "portal": "State Insurance Commissioner Consumer/Provider Complaint Portal",
            "prompt_pay_statute": "Applicable State Unfair Claims Settlement Practices Act",
        },
    )
    erisa_note = (
        "PARALLEL FEDERAL ESCALATION (ERISA SELF-FUNDED PLAN): Copy filed simultaneously "
        "with CMS No Surprises Help Desk (CCIIO) and U.S. Department of Labor Employee "
        "Benefits Security Administration (DOL EBSA) under 29 U.S.C. § 1185e / ERISA § 502."
        if award.plan_jurisdiction == "FEDERAL_ERISA"
        else "STATE REGULATED / FALLBACK ENFORCEMENT: Primary jurisdiction with State DOI "
        "and parallel notice to CMS CCIIO Enforcement."
    )

    return "\n".join(
        [
            "========================================================================",
            "FORMAL REGULATORY COMPLAINT & DEMAND FOR ENFORCEMENT",
            "FAILURE TO REMIT BINDING FEDERAL NSA IDR DETERMINATION WITHIN 30 DAYS",
            "Statutory Basis: 42 U.S.C. § 300gg-111(c)(6) & 45 CFR § 149.510(c)(4)(ix)",
            "========================================================================",
            f"Filing Date:              {as_of_date.isoformat()}",
            f"Primary State Regulator:  {doi['agency']}",
            f"Enforcement Unit:         {doi['division']}",
            f"Filing Portal:            {doi['portal']}",
            f"State Prompt-Pay Law:     {doi['prompt_pay_statute']}",
            "",
            "RESPONDENT PAYER / TPA",
            f"  Payer / Administrator:  {award.payer_name} (Payer ID: {award.payer_id})",
            f"  Plan Classification:    {award.plan_jurisdiction}",
            "",
            "COMPLAINANT PREVAILING PROVIDER",
            f"  Provider Group:         {award.provider_name}",
            f"  Billing NPI / TIN:      NPI {award.billing_npi} / TIN {award.billing_tin}",
            f"  State:                  {state}",
            "",
            "DELINQUENT BINDING IDR AWARD DETAILS",
            f"  CMS IDR Dispute ID:     {award.idr_dispute_id}",
            f"  Batched Line Items:     {award.item_count}",
            f"  IDRE Determination Date:{award.determination_date.isoformat()}",
            f"  Statutory 30-Day Due:   {due_date.isoformat()}",
            f"  Days Past Statutory Due:{overdue_days} calendar days",
            f"  Binding Award Total:    ${award.award_amount_usd:,.2f}",
            f"  Amount Remitted to Date:${award.paid_to_date_usd:,.2f}",
            f"  Unpaid Delinquent Debt: ${unpaid_balance:,.2f}",
            "",
            "LEGAL DEMAND & RELIEF REQUESTED",
            "  1. Under 42 U.S.C. § 300gg-111(c)(6), a Certified IDR Entity determination is",
            "     binding and the health plan/issuer MUST remit full payment within 30 calendar",
            "     days. Non-payment constitutes an unlawful claims settlement practice.",
            f"  2. {erisa_note}",
            "  3. Complainant requests immediate market-conduct inquiry, assessment of civil",
            "     monetary penalties (up to $100/day per affected individual under PHSA § 2723),",
            "     and compulsory remittance of the unpaid balance plus statutory prompt-pay interest.",
            "========================================================================",
        ]
    )


# ---------------------------------------------------------------------------
# Ed25519 Signed Executive Dossier Builder (Reuses sovereign_core.attest)
# ---------------------------------------------------------------------------

def build_rcm_audit_dossier(
    summary: PackSummary,
    *,
    safe_harbor_audit: SafeHarborAuditReport | None = None,
    unpaid_awards: Sequence[UnpaidAward] = (),
    key_dir: Path = DEFAULT_KEY_DIR,
    ledger_path: Path | None = None,
    nonce: str = "",
) -> dict[str, Any]:
    """Sign and render the Ed25519《RCM 微额可追回美元审计简报》(MD + HTML)."""
    overdue_total = _q2(
        sum(
            (max(Decimal("0.00"), a.award_amount_usd - a.paid_to_date_usd) for a in unpaid_awards),
            Decimal("0.00"),
        )
    )

    batch_records = [
        {
            "batch_id": b.batch_id,
            "payer_id": b.payer_id,
            "payer_name": b.payer_name,
            "cpt_cluster": b.cpt_cluster,
            "plan_jurisdiction": b.plan_jurisdiction,
            "item_count": len(b.items),
            "status": b.status,
            "cooling_reason": b.cooling_reason,
            "unlock_date": b.unlock_date.isoformat() if b.unlock_date else None,
            "open_negotiation_deadline": (
                b.open_negotiation_deadline.isoformat() if b.open_negotiation_deadline else None
            ),
            "gross_delta_usd": str(b.gross_delta_usd),
            "federal_admin_fee_usd": str(b.federal_admin_fee_usd),
            "idre_batch_fee_usd": str(b.idre_batch_fee_usd),
            "expected_net_ev_usd": str(b.expected_net_ev_usd),
            "conservative_net_after_fees_usd": str(b.conservative_net_after_fees_usd),
            "legacy_single_net_ev_usd": str(b.legacy_single_net_ev_usd),
            "post_2026_unlock_gain_usd": str(b.post_2026_unlock_gain_usd),
        }
        for b in summary.batches
    ]

    # Strict 0-PHI payload for Ed25519 attestation
    payload: dict[str, Any] = {
        "as_of_date": summary.as_of_date.isoformat(),
        "regulatory_regime": {
            "federal_admin_fee_usd": str(federal_admin_fee(summary.as_of_date)),
            "admin_fee_effective_date": FEDERAL_ADMIN_FEE_EFFECTIVE_DATE.isoformat(),
            "batch_cap_items": MAX_BATCH_ITEMS,
            "batch_cap_effective_date": BATCH_CAP_EFFECTIVE_DATE.isoformat(),
            "cooling_off_days": COOLING_OFF_DAYS,
        },
        "provider": {
            "name": summary.provider_name,
            "billing_npi": summary.billing_npi,
            "billing_tin": summary.billing_tin,
            "state": summary.provider_state,
        },
        "hipaa_safe_harbor": {
            "cfr": "45 CFR §164.514(b)(2)",
            "baa_required": False,
            "verified_zero_phi": safe_harbor_audit.passed if safe_harbor_audit else None,
            "identifiers_stripped": (
                safe_harbor_audit.total_identifiers_stripped if safe_harbor_audit else 0
            ),
        },
        "volume": {
            "total_lines_parsed": summary.total_lines_parsed,
            "eligible_federal_lines": summary.eligible_lines,
            "excluded_lines": summary.excluded_lines,
            "exclusion_breakdown": summary.exclusion_breakdown,
        },
        "economics_usd": {
            "ready_batch_count": len(summary.ready_batches),
            "ready_item_count": summary.total_ready_items,
            "ready_gross_delta_usd": str(summary.total_ready_gross_delta_usd),
            "ready_expected_net_ev_usd": str(summary.total_ready_expected_net_ev_usd),
            "post_2026_regulatory_unlock_gain_usd": str(summary.total_post_2026_unlock_gain_usd),
            "cooling_hold_batch_count": len(summary.cooling_batches),
            "cooling_hold_item_count": summary.total_cooling_items,
            "cooling_hold_gross_delta_usd": str(summary.total_cooling_gross_delta_usd),
            "overdue_winning_awards_usd": str(overdue_total),
        },
        "pricing_compliance": {
            "provider_state": summary.pricing_quote.provider_state,
            "fee_splitting_prohibited": summary.pricing_quote.fee_splitting_prohibited,
            "pricing_mode": summary.pricing_quote.pricing_mode,
            "statutory_basis": summary.pricing_quote.statutory_basis,
            "contingency_pct": summary.pricing_quote.contingency_pct,
            "audit_kickoff_fee_usd": str(summary.pricing_quote.audit_kickoff_fee_usd),
            "total_batch_service_fee_usd": str(summary.pricing_quote.total_batch_service_fee_usd),
        },
        "batches": batch_records,
    }

    subject = f"{summary.provider_name} (NPI:{summary.billing_npi or 'N/A'} | {summary.provider_state})"
    cert = sign_attestation(
        "nsa_idr_packer",
        subject,
        payload,
        key_dir=Path(key_dir),
        nonce=nonce,
    )
    ok, verify_status = verify_attestation(cert)
    if not ok:
        raise RuntimeError(f"Self-verification of Ed25519 attestation failed: {verify_status}")

    headline_metrics = [
        ("Ready Net EV (Post-2026 $15)", f"${summary.total_ready_expected_net_ev_usd:,.2f}"),
        ("Post-2026.6 Unlock Gain", f"+${summary.total_post_2026_unlock_gain_usd:,.2f}"),
        ("Ready Salvos / Items", f"{len(summary.ready_batches)} batches / {summary.total_ready_items} items"),
        ("90d Cooling Hold Pool", f"{len(summary.cooling_batches)} batches (${summary.total_cooling_gross_delta_usd:,.2f})"),
        (
            "Pricing Compliance Mode",
            f"{summary.pricing_quote.pricing_mode} ({summary.pricing_quote.provider_state})",
        ),
        (
            "HIPAA Safe Harbor Audit",
            "0 PHI VERIFIED (No BAA)"
            if (safe_harbor_audit and safe_harbor_audit.passed)
            else "SAFE HARBOR READY",
        ),
    ]

    batch_lines = [
        "Batch ID | Payer | CPT Cluster | Items | Status | Gross Delta | Admin+IDRE | Expected Net EV | Cooling/Note",
        "-" * 108,
    ]
    for b in summary.batches:
        batch_lines.append(
            f"{b.batch_id} | {b.payer_id} | {b.cpt_cluster} | {len(b.items):>2}/{MAX_BATCH_ITEMS} | "
            f"{b.status:<14} | ${b.gross_delta_usd:>9,.2f} | "
            f"${b.federal_admin_fee_usd:.0f}+${b.idre_batch_fee_usd:.0f} | "
            f"${b.expected_net_ev_usd:>9,.2f} | {b.cooling_reason}"
        )

    excl_lines = [
        f"- {k}: {v} line item(s)"
        for k, v in sorted(summary.exclusion_breakdown.items())
    ] or ["- None (100% Federal IDR Eligible)"]

    pricing_lines = [
        f"Provider State:          {summary.pricing_quote.provider_state}",
        f"Fee-Splitting Restricted:{summary.pricing_quote.fee_splitting_prohibited}",
        f"Active Pricing Mode:     {summary.pricing_quote.pricing_mode}",
        f"Statutory Authority:     {summary.pricing_quote.statutory_basis}",
        f"Contingency Rate:        {summary.pricing_quote.contingency_pct:.1f}%",
        f"Audit Kickoff Fee:       ${summary.pricing_quote.audit_kickoff_fee_usd:,.2f}",
        f"Ready Batch Service Fee: ${summary.pricing_quote.total_batch_service_fee_usd:,.2f}",
    ]

    doi_lines = [
        f"Tracked Overdue Winning Awards: {len(unpaid_awards)} | Delinquent Balance: ${overdue_total:,.2f}"
    ]
    for a in unpaid_awards:
        bal = _q2(max(Decimal("0.00"), a.award_amount_usd - a.paid_to_date_usd))
        due = a.determination_date + dt.timedelta(days=PAYER_AWARD_PAYMENT_CALENDAR_DAYS)
        overdue = max(0, (summary.as_of_date - due).days)
        doi_lines.append(
            f"- {a.idr_dispute_id} | {a.payer_name} | Award ${a.award_amount_usd:,.2f} | "
            f"Unpaid ${bal:,.2f} | {overdue}d overdue past 30-day statutory deadline"
        )

    sections = [
        ("1. 50-Item Greedy Micro-Batching & 90-Day Cooling-Off Schedule", "\n".join(batch_lines)),
        ("2. Jurisdiction Filtering (ERISA / Federal Fallback Only)", "\n".join(excl_lines)),
        ("3. Anti-Fee-Splitting Compliant Quote (NY/CA/FL Auto-Guard)", "\n".join(pricing_lines)),
        ("4. Payer Slow-Pay Recovery (State DOI + CMS/EBSA Escalation)", "\n".join(doi_lines)),
    ]

    md_text, html_text = render_dossier(
        cert,
        title="RCM 微额可追回美元审计简报 · Post-2026.6 NSA IDR $15 / 50-Item Audit",
        headline_metrics=headline_metrics,
        sections=sections,
    )

    if ledger_path is not None:
        append_ev_ledger(
            {
                "adapter": "nsa_idr_packer",
                "cert_id": cert["cert_id"],
                "provider_state": summary.provider_state,
                "ready_batches": len(summary.ready_batches),
                "ready_items": summary.total_ready_items,
                "ready_expected_net_ev_usd": float(summary.total_ready_expected_net_ev_usd),
                "post_2026_unlock_gain_usd": float(summary.total_post_2026_unlock_gain_usd),
                "pricing_mode": summary.pricing_quote.pricing_mode,
            },
            ledger_path=Path(ledger_path),
        )

    return {
        "cert": cert,
        "verified": ok,
        "verify_status": verify_status,
        "markdown": md_text,
        "html": html_text,
    }


# ---------------------------------------------------------------------------
# Realistic Demo Bundle Generator (for CLI `--demo` & QA verification)
# ---------------------------------------------------------------------------

def build_demo_edi_bundle() -> tuple[str, str, dict[str, str], list[UnpaidAward]]:
    """Build a realistic multi-scenario X12 837P + 835 pair with PHI, ERISA, State, and Cooling cases."""
    seg837: list[str] = [
        "ISA*00*          *00*          *ZZ*APEXRCM01      *ZZ*WAYSTAR01      *261120*1000*^*00501*000000101*0*P*:~",
        "GS*HC*APEXRCM01*WAYSTAR01*20261120*1000*101*X*005010X222A1~",
        "ST*837*0001*005010X222A1~",
        "BHT*0019*00*DEMO202611*20261120*1000*CH~",
        "NM1*41*2*APEX SPECIALTY RCM LLC*****46*APEX01~",
        "NM1*40*2*WAYSTAR CLEARINGHOUSE*****46*WAYSTAR~",
        "HL*1**20*1~",
        "NM1*85*2*EMPIRE EMERGENCY PHYSICIANS PC*****XX*1234567893~",
        "N3*450 LEXINGTON AVE STE 2200~",
        "N4*NEW YORK*NY*10017~",
        "REF*TJ*134567890~",
    ]
    seg835: list[str] = [
        "ISA*00*          *00*          *ZZ*UHC87726       *ZZ*APEXRCM01      *261125*0930*^*00501*000000202*0*P*:~",
        "GS*HP*UHC87726*APEXRCM01*20261125*0930*202*X*005010X221A1~",
        "ST*835*0001*005010X221A1~",
        "BPR*I*18240.00*C*ACH*CCP*01*021000021*DA*8800112233*1877260000**01*021000021*DA*9911223344*20261125~",
        "TRN*1*EFT202611250099*1877260000~",
        "DTM*405*20261125~",
        "N1*PR*UNITEDHEALTHCARE ASO ERISA PLAN*XV*87726~",
        "N3*PO BOX 30555~",
        "N4*SALT LAKE CITY*UT*84130~",
        "N1*PE*EMPIRE EMERGENCY PHYSICIANS PC*XX*1234567893~",
        "N3*450 LEXINGTON AVE STE 2200~",
        "N4*NEW YORK*NY*10017~",
        "REF*TJ*134567890~",
        "LX*1~",
    ]

    hl_id = 2
    base_dos = dt.date(2026, 11, 1)

    def _add_claim(
        cid: str,
        last: str,
        first: str,
        dob: str,
        street: str,
        city: str,
        zip_code: str,
        ssn: str,
        member_id: str,
        mrn: str,
        phone: str,
        email: str,
        payer_name: str,
        payer_id: str,
        sbr_group: str,
        filing_ind: str,
        pos: str,
        cpt: str,
        mods: str,
        dos: dt.date,
        billed: Decimal,
        paid: Decimal,
        pr: Decimal,
        qpa: Decimal,
        carcs: Sequence[tuple[str, Decimal]],
        rarcs: Sequence[str],
    ) -> None:
        nonlocal hl_id
        dos_str = dos.strftime("%Y%m%d")
        proc = f"HC:{cpt}:{mods}" if mods else f"HC:{cpt}"
        seg837.extend(
            [
                f"HL*{hl_id}*1*22*0~",
                f"SBR*P*18*{sbr_group}******{filing_ind}~",
                f"NM1*IL*1*{last}*{first}*A***MI*{member_id}~",
                f"N3*{street}~",
                f"N4*{city}*NY*{zip_code}~",
                f"DMG*D8*{dob}*M~",
                f"REF*SY*{ssn}~",
                f"PER*IC*{first} {last}*TE*{phone}*EM*{email}~",
                f"NM1*PR*2*{payer_name}*****PI*{payer_id}~",
                f"CLM*{cid}*{billed:.2f}***{pos}:B:1*Y*A*Y*Y~",
                f"DTP*472*D8*{dos_str}~",
                f"REF*EA*{mrn}~",
                "LX*1~",
                f"SV1*{proc}*{billed:.2f}*UN*1***1~",
                f"DTP*472*D8*{dos_str}~",
                f"REF*6R*LN-{cid}~",
            ]
        )
        hl_id += 1

        seg835.extend(
            [
                f"CLP*{cid}*1*{billed:.2f}*{paid:.2f}*{pr:.2f}*{filing_ind}*ICN{cid}*{pos}~",
                f"NM1*QC*1*{last}*{first}*A***MI*{member_id}~",
                f"REF*1L*{sbr_group}~",
                f"DTM*232*{dos_str}~",
                f"SVC*{proc}*{billed:.2f}*{paid:.2f}**1~",
                f"DTM*472*{dos_str}~",
            ]
        )
        for carc, amt in carcs:
            seg835.append(f"CAS*CO*{carc}*{amt:.2f}~")
        if pr > 0:
            seg835.append(f"CAS*PR*2*{pr:.2f}~")
        seg835.append(f"REF*6R*LN-{cid}~")
        seg835.append(f"AMT*B6*{qpa:.2f}~")
        for rarc in rarcs:
            seg835.append(f"LQ*HE*{rarc}~")

    # 1) 56 ERISA Self-Funded ER 99284:26 claims -> top 50 READY_TO_FILE + 6 overflow HOLD_COOLING
    for i in range(1, 57):
        billed = Decimal("520.00") + Decimal(i % 11) * Decimal("20.00")
        qpa = Decimal("145.00")
        pr = Decimal("35.00")
        paid = Decimal("110.00")
        co45 = billed - qpa
        _add_claim(
            cid=f"ERISA-ER-{i:03d}",
            last=f"PATIENTLAST{i:03d}",
            first=f"ALEX{i:03d}",
            dob="19320514" if i == 1 else "19840719",  # Claim 1 tests >89 age rule!
            street=f"{100 + i} W 57TH ST APT {i}B",
            city="MANHATTAN",
            zip_code="82190" if i == 2 else "10019",     # Claim 2 tests restricted ZIP 821 -> 000!
            ssn=f"901-22-{1000 + i:04d}",
            member_id=f"UHCERISA{900000 + i}",
            mrn=f"MRN-{700000 + i}",
            phone=f"212-555-{1000 + i:04d}",
            email=f"alex{i}@patientmail.example",
            payer_name="UNITEDHEALTHCARE ASO ERISA PLAN",
            payer_id="87726",
            sbr_group="ERISA-ASO-778899",
            filing_ind="CI",
            pos="23",
            cpt="99284",
            mods="26",
            dos=base_dos + dt.timedelta(days=i % 14),
            billed=billed,
            paid=paid,
            pr=pr,
            qpa=qpa,
            carcs=[("45", co45)],
            rarcs=["N830", "N831", "N859"],
        )

    # 2) 12 ERISA Self-Funded Anesthesia 00790:AA claims -> locked by active 90-day cooling-off
    for i in range(1, 13):
        _add_claim(
            cid=f"ERISA-ANES-{i:03d}",
            last=f"ANESTHLAST{i:02d}",
            first=f"MORGAN{i:02d}",
            dob="19791103",
            street=f"{200 + i} BROADWAY",
            city="BROOKLYN",
            zip_code="11201",
            ssn=f"902-33-{2000 + i:04d}",
            member_id=f"UHCANES{800000 + i}",
            mrn=f"MRN-A{80000 + i}",
            phone=f"718-555-{2000 + i:04d}",
            email=f"morgan{i}@patientmail.example",
            payer_name="UNITEDHEALTHCARE ASO ERISA PLAN",
            payer_id="87726",
            sbr_group="ERISA-ASO-778899",
            filing_ind="CI",
            pos="21",
            cpt="00790",
            mods="AA",
            dos=base_dos + dt.timedelta(days=i % 10),
            billed=Decimal("780.00"),
            paid=Decimal("180.00"),
            pr=Decimal("40.00"),
            qpa=Decimal("220.00"),
            carcs=[("45", Decimal("555.00")), ("253", Decimal("5.00"))],
            rarcs=["N830", "N832", "N859", "N871"],
        )

    # 3) 3 tiny ERISA Radiology 70450:26 claims -> held by sub-threshold cooling guard
    for i in range(1, 4):
        _add_claim(
            cid=f"ERISA-RAD-{i:03d}",
            last=f"RADLAST{i:02d}",
            first=f"CASEY{i:02d}",
            dob="19910322",
            street=f"{300 + i} MADISON AVE",
            city="QUEENS",
            zip_code="11101",
            ssn=f"903-44-{3000 + i:04d}",
            member_id=f"UHCRAD{700000 + i}",
            mrn=f"MRN-R{70000 + i}",
            phone=f"917-555-{3000 + i:04d}",
            email=f"casey{i}@patientmail.example",
            payer_name="UNITEDHEALTHCARE ASO ERISA PLAN",
            payer_id="87726",
            sbr_group="ERISA-ASO-778899",
            filing_ind="CI",
            pos="23",
            cpt="70450",
            mods="26",
            dos=base_dos + dt.timedelta(days=10 + i),
            billed=Decimal("260.00"),
            paid=Decimal("70.00"),
            pr=Decimal("15.00"),
            qpa=Decimal("85.00"),
            carcs=[("45", Decimal("175.00"))],
            rarcs=["N830", "N859"],
        )

    # 4) 4 NY State-Regulated Fully-Insured claims -> MUST BE EXCLUDED
    for i in range(1, 5):
        _add_claim(
            cid=f"STATE-NY-{i:03d}",
            last=f"STATEPLAN{i:02d}",
            first=f"JORDAN{i:02d}",
            dob="19880615",
            street=f"{400 + i} 5TH AVE",
            city="BRONX",
            zip_code="10451",
            ssn=f"904-55-{4000 + i:04d}",
            member_id=f"EMPIREFI{600000 + i}",
            mrn=f"MRN-S{60000 + i}",
            phone=f"347-555-{4000 + i:04d}",
            email=f"jordan{i}@patientmail.example",
            payer_name="EMPIRE BCBS NY FULLY-INSURED HMO",
            payer_id="87726",
            sbr_group="STATE-FULLY-INSURED-NY01",
            filing_ind="HM",
            pos="23",
            cpt="99284",
            mods="26",
            dos=base_dos + dt.timedelta(days=i),
            billed=Decimal("640.00"),
            paid=Decimal("150.00"),
            pr=Decimal("30.00"),
            qpa=Decimal("180.00"),
            carcs=[("45", Decimal("460.00"))],
            rarcs=["N830", "N860"],
        )

    seg837.extend([f"SE*{len(seg837) - 1}*0001~", "GE*1*101~", "IEA*1*000000101~"])
    seg835.extend([f"SE*{len(seg835) - 1}*0001~", "GE*1*202~", "IEA*1*000000202~"])

    cooling_ledger = {
        "134567890|87726|00790:AA": "2026-10-15",  # 52 days prior to 2026-12-06 (<90d lockout)
    }
    unpaid_awards = [
        UnpaidAward(
            idr_dispute_id="DISP-2026-084921",
            determination_date=dt.date(2026, 10, 10),
            award_amount_usd=Decimal("14850.00"),
            paid_to_date_usd=Decimal("0.00"),
            payer_name="UNITEDHEALTHCARE ASO ERISA PLAN",
            payer_id="87726",
            provider_name="EMPIRE EMERGENCY PHYSICIANS PC",
            billing_npi="1234567893",
            billing_tin="134567890",
            provider_state="NY",
            plan_jurisdiction="FEDERAL_ERISA",
            item_count=42,
        )
    ]
    return "\n".join(seg837) + "\n", "\n".join(seg835) + "\n", cooling_ledger, unpaid_awards


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="nsa_idr_packer",
        description="Post-2026.6 NSA IDR ($15 / 50-Item) Safe-Harbor EDI Micro-Batcher & Attestation Engine",
    )
    parser.add_argument("--edi-837", type=Path, help="Path to raw or Safe-Harbor X12 837P file")
    parser.add_argument("--edi-835", type=Path, help="Path to raw or Safe-Harbor X12 835 file")
    parser.add_argument("--demo", action="store_true", help="Run built-in multi-scenario 837P+835 demo bundle")
    parser.add_argument("--out-dir", type=Path, required=True, help="Directory to write signed dossier, CSV, notices & letters")
    parser.add_argument("--state", type=str, default=None, help="Optional billing provider 2-letter state override (e.g. NY, CA, FL, TX)")
    parser.add_argument("--as-of", type=str, default="2026-12-06", help="Evaluation date YYYY-MM-DD (default: 2026-12-06)")
    parser.add_argument("--cooling-ledger", type=Path, default=None, help="Optional JSON mapping 'TIN|PAYER|CPT' -> 'YYYY-MM-DD'")
    parser.add_argument("--unpaid-awards", type=Path, default=None, help="Optional JSON array of overdue winning IDR awards")
    parser.add_argument(
        "--safe-harbor-mode",
        choices=("relative_offset", "year_only", "off"),
        default="relative_offset",
        help="HIPAA Safe Harbor de-identification mode before parsing (default: relative_offset)",
    )
    parser.add_argument("--key-dir", type=Path, default=DEFAULT_KEY_DIR, help="Ed25519 key directory")
    parser.add_argument("--ledger", type=Path, default=DEFAULT_LEDGER_PATH, help="Append E[V] telemetry to JSONL ledger")
    parser.add_argument("--no-ledger", action="store_true", help="Skip appending to E[V] ledger")
    parser.add_argument("--nonce", type=str, default="", help="Optional attestation nonce")
    args = parser.parse_args(argv)

    as_of_date = dt.date.fromisoformat(args.as_of)
    cooling_ledger: dict[str, str] = {}
    unpaid_awards: list[UnpaidAward] = []

    if args.demo:
        raw_837, raw_835, cooling_ledger, unpaid_awards = build_demo_edi_bundle()
    else:
        if not args.edi_835:
            parser.error("Provide --edi-835 (and optionally --edi-837) or pass --demo.")
        raw_835 = args.edi_835.read_text(encoding="utf-8")
        raw_837 = args.edi_837.read_text(encoding="utf-8") if args.edi_837 else ""

    if args.cooling_ledger:
        cooling_ledger.update(json.loads(args.cooling_ledger.read_text(encoding="utf-8")))

    if args.unpaid_awards:
        raw_awards = json.loads(args.unpaid_awards.read_text(encoding="utf-8"))
        for row in raw_awards:
            unpaid_awards.append(
                UnpaidAward(
                    idr_dispute_id=str(row["idr_dispute_id"]),
                    determination_date=dt.date.fromisoformat(row["determination_date"]),
                    award_amount_usd=_to_dec(row["award_amount_usd"]),
                    paid_to_date_usd=_to_dec(row.get("paid_to_date_usd", "0.00")),
                    payer_name=str(row["payer_name"]),
                    payer_id=str(row.get("payer_id", "")),
                    provider_name=str(row["provider_name"]),
                    billing_npi=str(row.get("billing_npi", "")),
                    billing_tin=str(row.get("billing_tin", "")),
                    provider_state=str(row["provider_state"]),
                    plan_jurisdiction=str(row.get("plan_jurisdiction", "FEDERAL_ERISA")),
                    item_count=int(row.get("item_count", 1)),
                )
            )

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    sh_audit: SafeHarborAuditReport | None = None
    work_837, work_835 = raw_837, raw_835
    if args.safe_harbor_mode != "off":
        sh_837, sh_835 = deidentify_edi_pair(
            raw_837,
            raw_835,
            date_mode=args.safe_harbor_mode,
            reference_year=as_of_date.year,
        )
        audit_837 = audit_safe_harbor(sh_837.deidentified_edi, source_result=sh_837) if raw_837 else None
        audit_835 = audit_safe_harbor(sh_835.deidentified_edi, source_result=sh_835)
        leaks = (audit_837.leaks_found if audit_837 else []) + audit_835.leaks_found
        merged_stats: dict[str, int] = {}
        for d in (sh_837.identifiers_stripped, sh_835.identifiers_stripped):
            for k, v in d.items():
                merged_stats[k] = merged_stats.get(k, 0) + v
        sh_audit = SafeHarborAuditReport(
            passed=len(leaks) == 0,
            safe_harbor_cfr="45 CFR §164.514(b)(2)",
            baa_required=False,
            total_identifiers_stripped=sum(merged_stats.values()),
            identifiers_stripped=merged_stats,
            leaks_found=leaks,
        )
        if not sh_audit.passed:
            raise RuntimeError(f"HIPAA Safe Harbor self-audit failed: {sh_audit.leaks_found}")
        work_837, work_835 = sh_837.deidentified_edi, sh_835.deidentified_edi
        if work_837:
            (out_dir / "safe_harbor_837p.edi").write_text(work_837, encoding="utf-8")
        (out_dir / "safe_harbor_835.edi").write_text(work_835, encoding="utf-8")

    cfg = ActuarialConfig(as_of_date=as_of_date)
    claims_837 = parse_x12_837p(work_837) if work_837 else {}
    remits_835 = parse_x12_835(work_835)
    correlated = correlate_837_835(
        claims_837,
        remits_835,
        config=cfg,
        provider_state_override=args.state,
    )
    summary = pack_idr_batches(correlated, config=cfg, cooling_ledger=cooling_ledger)

    dossier = build_rcm_audit_dossier(
        summary,
        safe_harbor_audit=sh_audit,
        unpaid_awards=unpaid_awards,
        key_dir=args.key_dir,
        ledger_path=None if args.no_ledger else args.ledger,
        nonce=args.nonce,
    )

    cert_path = out_dir / "nsa_idr_attestation.json"
    md_path = out_dir / "nsa_idr_dossier.md"
    html_path = out_dir / "nsa_idr_dossier.html"
    csv_path = out_dir / "cms_idr_bulk_upload.csv"
    notice_path = out_dir / "open_negotiation_notices.txt"
    doi_path = out_dir / "doi_escalation_complaints.txt"

    cert_path.write_text(json.dumps(dossier["cert"], ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(dossier["markdown"], encoding="utf-8")
    html_path.write_text(dossier["html"], encoding="utf-8")
    csv_path.write_text(generate_cms_idr_csv(summary.batches), encoding="utf-8")

    notices = [
        generate_open_negotiation_notice(b, as_of_date=as_of_date)
        for b in summary.ready_batches
    ]
    notice_path.write_text("\n\n".join(notices) + ("\n" if notices else ""), encoding="utf-8")

    doi_letters = [
        generate_doi_escalation_letter(a, as_of_date=as_of_date)
        for a in unpaid_awards
    ]
    doi_path.write_text("\n\n".join(doi_letters) + ("\n" if doi_letters else ""), encoding="utf-8")

    output_summary = {
        "cert_id": dossier["cert"]["cert_id"],
        "ed25519_verified": dossier["verified"],
        "verify_status": dossier["verify_status"],
        "safe_harbor_passed": sh_audit.passed if sh_audit else None,
        "safe_harbor_identifiers_stripped": sh_audit.total_identifiers_stripped if sh_audit else 0,
        "provider_state": summary.provider_state,
        "pricing_mode": summary.pricing_quote.pricing_mode,
        "ready_batches": len(summary.ready_batches),
        "ready_items": summary.total_ready_items,
        "ready_expected_net_ev_usd": str(summary.total_ready_expected_net_ev_usd),
        "cooling_hold_batches": len(summary.cooling_batches),
        "excluded_lines": summary.excluded_lines,
        "artifacts": {
            "cert_json": str(cert_path),
            "dossier_md": str(md_path),
            "dossier_html": str(html_path),
            "cms_csv": str(csv_path),
            "open_negotiation": str(notice_path),
            "doi_complaints": str(doi_path),
        },
    }
    print(json.dumps(output_summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
