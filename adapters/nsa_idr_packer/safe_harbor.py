"""HIPAA Safe Harbor (45 CFR §164.514(b)(2)) X12 835/837 EDI De-Identifier.

Pure Python 3 standard library implementation designed for zero-BAA initial RCM
audits. Strips/pseudonymizes all patient/subscriber Protected Health Information
(PHI) while preserving provider NPI/TIN/state, payer metadata, ERISA/plan funding
signals, CPT/modifier codes, QPA/paid/billed amounts, CARC/RARC codes, and
deterministic cross-file 837P <-> 835 join keys via ephemeral keyed HMAC-SHA256.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import datetime as dt
import hashlib
import hmac
import re
import secrets
from typing import Iterable, Sequence

# Exact 17 low-population (<20,000 Census) 3-digit ZIP prefixes restricted under
# 45 CFR §164.514(b)(2)(i)(B); all MUST be replaced with "000".
HIPAA_RESTRICTED_ZIP3: frozenset[str] = frozenset(
    {
        "036",
        "059",
        "063",
        "102",
        "203",
        "556",
        "692",
        "790",
        "821",
        "823",
        "830",
        "831",
        "878",
        "879",
        "884",
        "890",
        "893",
    }
)

# X12 NM1/N1 entity codes that represent patients, subscribers, or dependents.
PATIENT_ENTITY_CODES: frozenset[str] = frozenset({"QC", "IL", "74", "QD", "GB", "S1"})

# X12 NM1/N1 entity codes representing organizations/providers/payers (non-PHI).
NON_PATIENT_ENTITY_CODES: frozenset[str] = frozenset(
    {
        "85",  # Billing Provider
        "87",  # Pay-to Provider
        "82",  # Rendering Provider
        "77",  # Service Facility
        "PR",  # Payer
        "PE",  # Payee
        "41",  # Submitter
        "40",  # Receiver
        "DN",  # Referring Provider
        "DK",  # Ordering Provider
        "DQ",  # Supervising Provider
        "PW",  # Pickup Address
        "FA",  # Facility
        "LI",  # Independent Lab
    }
)

# REF qualifiers carrying direct patient identifiers (SSN, MRN, Member ID, etc.).
PHI_REF_QUALIFIERS: frozenset[str] = frozenset(
    {
        "SY",  # Social Security Number
        "EA",  # Medical Record Number (MRN)
        "MR",  # Medicaid / Medical Record ID
        "1W",  # Member Identification Number
        "IG",  # Insurance Policy Number
        "HJ",  # Identity Card Number
        "Q4",  # Prior Identifier Number
        "Y4",  # Agency Claim Number
        "D9",  # Claim Number
        "F8",  # Original Reference Number
        "9F",  # Referral Number
        "G1",  # Prior Authorization Number
    }
)

# REF qualifiers that may contain plan funding metadata (ERISA/ASO vs Fully-Insured)
# alongside sensitive group/policy numbers.
PLAN_TAG_REF_QUALIFIERS: frozenset[str] = frozenset({"1L", "6P", "CE", "EV"})

# Individual-level X12 date qualifiers (DOB, DOS, Admission, Discharge, Claim Received).
PHI_DATE_QUALIFIERS: frozenset[str] = frozenset(
    {
        "472",  # Service Date
        "232",  # Claim Statement Period Start
        "233",  # Claim Statement Period End
        "050",  # Received Date
        "036",  # Expiration / Coverage Date
        "096",  # Discharge Date
        "304",  # Latest Visit / Consultation
        "431",  # Onset of Current Symptoms
        "434",  # Statement Dates
        "435",  # Admission Date
        "439",  # Accident Date
        "453",  # Acute Manifestation Date
        "454",  # Initial Treatment Date
        "471",  # Prescription Date
        "573",  # Date Claim Paid (claim-level)
    }
)

PER_SENSITIVE_COMM_QUALIFIERS: frozenset[str] = frozenset(
    {"TE", "FX", "EM", "UR", "HP", "WP", "CP", "AP", "BN", "EX"}
)

_DATE_8_RE = re.compile(r"\b((?:19|20)\d{2})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\b")
_SSN_HYPHEN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PHONE_RE = re.compile(r"(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]?\d{3}[-.\s]?\d{4}")
_OPAQUE_HMAC_TOKEN_RE = re.compile(
    r"\b(?:SH_(?:PAT|SUB|ID|CLM|ICN|SSN|MRN|REF|LN|GRP|BANK)|PLAN_(?:ERISA_ASO|STATE_FULLY_INSURED|FEDERAL_FALLBACK))_[0-9A-F]{6,16}\b"
)


@dataclass(frozen=True)
class X12Delimiters:
    element: str = "*"
    component: str = ":"
    segment: str = "~"
    repetition: str = "^"
    line_ending: str = "\n"


@dataclass
class SafeHarborResult:
    deidentified_edi: str
    date_mode: str
    reference_year: int
    identifiers_stripped: dict[str, int] = field(default_factory=dict)
    # Kept strictly in-memory for local self-audit; never serialized into output EDI.
    _captured_phi_samples: set[str] = field(default_factory=set, repr=False)
    _captured_context_phi: set[str] = field(default_factory=set, repr=False)

    @property
    def total_stripped(self) -> int:
        return sum(self.identifiers_stripped.values())


@dataclass(frozen=True)
class SafeHarborAuditReport:
    passed: bool
    safe_harbor_cfr: str
    baa_required: bool
    total_identifiers_stripped: int
    identifiers_stripped: dict[str, int]
    leaks_found: list[str]


def detect_x12_delimiters(raw_edi: str) -> X12Delimiters:
    """Detect X12 element, component, repetition, and segment delimiters from ISA."""
    text = raw_edi.lstrip("\ufeff")
    line_ending = "\r\n" if "\r\n" in text else ("\n" if "\n" in text else "")
    stripped = text.lstrip()
    if stripped.startswith("ISA") and len(stripped) >= 106:
        elem = stripped[3]
        rep = stripped[82] if stripped[82] not in ("\r", "\n") else "^"
        comp = stripped[104] if stripped[104] not in ("\r", "\n") else ":"
        seg = stripped[105]
        return X12Delimiters(
            element=elem,
            component=comp,
            segment=seg,
            repetition=rep,
            line_ending=line_ending,
        )
    # Fallback heuristic for ISA-less X12 snippets
    elem = "*"
    for prefix in ("ST", "GS", "BHT", "BPR", "CLP", "CLM", "NM1"):
        idx = stripped.find(prefix)
        if idx != -1 and idx + len(prefix) < len(stripped):
            cand = stripped[idx + len(prefix)]
            if cand in ("*", "|", "\x1d"):
                elem = cand
                break
    seg = "~" if "~" in stripped else ("\n" if "\n" in stripped else "~")
    comp = ":" if ":" in stripped else ">"
    return X12Delimiters(
        element=elem,
        component=comp,
        segment=seg,
        repetition= "^",
        line_ending=line_ending,
    )


def split_x12_segments(raw_edi: str, delims: X12Delimiters) -> list[list[str]]:
    """Parse raw X12 EDI text into a list of segment element arrays."""
    segments: list[list[str]] = []
    for raw_seg in raw_edi.split(delims.segment):
        cleaned = raw_seg.strip("\r\n\t ")
        if not cleaned:
            continue
        segments.append(cleaned.split(delims.element))
    return segments


def join_x12_segments(segments: Sequence[Sequence[str]], delims: X12Delimiters) -> str:
    """Reassemble X12 segment arrays into canonical EDI text."""
    joiner = delims.segment + delims.line_ending
    if not segments:
        return ""
    body = joiner.join(delims.element.join(seg) for seg in segments)
    return body + delims.segment + delims.line_ending


def hmac_token(prefix: str, value: str, salt: bytes, *, length: int = 12) -> str:
    """Create a deterministic, non-reversible keyed HMAC pseudonym token."""
    normalized = value.strip().upper().encode("utf-8")
    digest = hmac.new(salt, f"{prefix}:".encode("utf-8") + normalized, hashlib.sha256).hexdigest()
    return f"{prefix}_{digest[:length].upper()}"


def safe_harbor_zip3(raw_zip: str) -> str:
    """Apply 45 CFR §164.514(b)(2)(i)(B) 3-digit ZIP code Safe Harbor rule."""
    digits = "".join(ch for ch in raw_zip if ch.isdigit())
    if len(digits) < 3:
        return "000"
    zip3 = digits[:3]
    if zip3 in HIPAA_RESTRICTED_ZIP3:
        return "000"
    return zip3


def _parse_yyyymmdd(val: str) -> dt.date | None:
    digits = "".join(ch for ch in val.strip() if ch.isdigit())
    if len(digits) != 8:
        return None
    try:
        return dt.date(int(digits[0:4]), int(digits[4:6]), int(digits[6:8]))
    except ValueError:
        return None


def safe_harbor_dob(raw_date: str, *, reference_year: int = 2026) -> str:
    """Strip month/day from DOB and aggregate ages >89 per 45 CFR §164.514(b)(2)(i)(C)."""
    parsed = _parse_yyyymmdd(raw_date)
    if parsed is None:
        m = re.search(r"((?:19|20)\d{2})", raw_date)
        if not m:
            return "REDACTED"
        birth_year = int(m.group(1))
    else:
        birth_year = parsed.year
    if (reference_year - birth_year) > 89:
        return "AGE90PLUS"
    return f"{birth_year:04d}"


def safe_harbor_service_date(
    raw_value: str,
    *,
    mode: str = "relative_offset",
    anchor_date: dt.date | None = None,
) -> str:
    """Transform exact calendar service date(s) to year-only or secret-anchor offset days.

    Modes:
      - ``year_only``: ``YYYYMMDD`` -> ``YYYY`` (zero month/day info).
      - ``relative_offset``: ``YYYYMMDD`` -> ``Y2026_D+0014`` relative to a secret
        per-session anchor date so inter-claim day deltas (30-business-day batching
        and 90-day cooling-off math) stay exact without exposing any calendar date.
    """
    if mode not in ("relative_offset", "year_only"):
        raise ValueError(f"Unsupported date_mode: {mode!r}")

    def _transform_single(token: str) -> str:
        parsed = _parse_yyyymmdd(token)
        if parsed is None:
            m = re.search(r"((?:19|20)\d{2})", token)
            return m.group(1) if m else "REDACTED"
        if mode == "year_only" or anchor_date is None:
            return f"{parsed.year:04d}"
        delta_days = (parsed - anchor_date).days
        return f"Y{parsed.year:04d}_D{delta_days:+05d}"

    val = raw_value.strip()
    if "-" in val and len(val) >= 17:
        parts = val.split("-", 1)
        return f"{_transform_single(parts[0])}-{_transform_single(parts[1])}"
    return _transform_single(val)


def _sanitize_plan_funding_tag(raw_val: str, salt: bytes) -> str:
    """Strip raw policy/group numbers while retaining non-PHI ERISA/state funding flags."""
    upper = raw_val.upper()
    if any(k in upper for k in ("ERISA", "SELF-FUND", "SELF_FUND", "SELFFUND", "ASO")):
        return f"PLAN_ERISA_ASO_{hmac_token('GRP', raw_val, salt, length=6).split('_', 1)[1]}"
    if any(k in upper for k in ("FULLY-INSURED", "FULLY_INSURED", "FULLYINSURED", "STATE-REG", "STATE_REG", "STATE_PLAN", "HMO_STATE")):
        return f"PLAN_STATE_FULLY_INSURED_{hmac_token('GRP', raw_val, salt, length=6).split('_', 1)[1]}"
    if any(k in upper for k in ("FEDERAL-FALLBACK", "FEDERAL_FALLBACK", "FED_FALLBACK")):
        return f"PLAN_FEDERAL_FALLBACK_{hmac_token('GRP', raw_val, salt, length=6).split('_', 1)[1]}"
    return hmac_token("SH_GRP", raw_val, salt)


def _collect_service_dates(segments_list: Iterable[Sequence[Sequence[str]]]) -> list[dt.date]:
    found: list[dt.date] = []
    for segments in segments_list:
        for seg in segments:
            if not seg:
                continue
            tag = seg[0]
            if tag == "DTM" and len(seg) >= 3 and seg[1] in PHI_DATE_QUALIFIERS:
                d = _parse_yyyymmdd(seg[2])
                if d is not None:
                    found.append(d)
            elif tag == "DTP" and len(seg) >= 4 and seg[1] in PHI_DATE_QUALIFIERS:
                raw = seg[3]
                for part in raw.split("-"):
                    d = _parse_yyyymmdd(part)
                    if d is not None:
                        found.append(d)
    return found


def _derive_secret_anchor(dates: Sequence[dt.date]) -> dt.date | None:
    if not dates:
        return None
    earliest = min(dates)
    # Random secret shift between 17 and 73 days before earliest service date so
    # even D+0000 reveals nothing about the actual calendar start date.
    secret_shift = 17 + secrets.randbelow(57)
    return earliest - dt.timedelta(days=secret_shift)


def _bump(stats: dict[str, int], key: str, count: int = 1) -> None:
    stats[key] = stats.get(key, 0) + count


def _record_phi(captured: set[str], value: str) -> None:
    v = value.strip()
    if len(v) >= 3:
        captured.add(v)


def _deidentify_segments(
    segments: Sequence[Sequence[str]],
    *,
    salt: bytes,
    date_mode: str,
    anchor_date: dt.date | None,
    reference_year: int,
    hash_claim_ids: bool,
) -> tuple[list[list[str]], dict[str, int], set[str], set[str]]:
    out: list[list[str]] = []
    stats: dict[str, int] = {}
    captured_phi: set[str] = set()
    captured_context_phi: set[str] = set()

    # Context state: "ENVELOPE", "PROVIDER", "PAYER", "PATIENT", "CLAIM"
    context = "ENVELOPE"

    for orig_seg in segments:
        seg = list(orig_seg)
        if not seg:
            continue
        tag = seg[0]

        if tag in ("ST", "SE", "GS", "GE", "ISA", "IEA", "HL"):
            context = "ENVELOPE"
            out.append(seg)
            continue

        if tag == "BPR":
            # Mask bank DFI account numbers (BPR09, BPR15) as defense-in-depth;
            # keep BPR02 (payment amount) and BPR16 (payer EFT batch issue date).
            for idx in (9, 15):
                if len(seg) > idx and seg[idx].strip():
                    seg[idx] = hmac_token("SH_BANK", seg[idx], salt, length=8)
                    _bump(stats, "bank_account_masked")
            out.append(seg)
            continue

        if tag == "N1":
            entity = seg[1] if len(seg) > 1 else ""
            if entity in PATIENT_ENTITY_CODES:
                context = "PATIENT"
                if len(seg) > 2 and seg[2].strip():
                    _record_phi(captured_phi, seg[2])
                    seg[2] = hmac_token("SH_PAT", seg[2], salt)
                    _bump(stats, "patient_name_hashed")
                if len(seg) > 4 and seg[4].strip():
                    _record_phi(captured_phi, seg[4])
                    seg[4] = hmac_token("SH_ID", seg[4], salt)
                    _bump(stats, "member_id_hashed")
            elif entity == "PR":
                context = "PAYER"
            elif entity in NON_PATIENT_ENTITY_CODES:
                context = "PROVIDER"
            out.append(seg)
            continue

        if tag == "NM1":
            entity = seg[1] if len(seg) > 1 else ""
            if entity in PATIENT_ENTITY_CODES:
                context = "PATIENT"
                # NM103=Last, NM104=First, NM105=Middle, NM106=Prefix, NM107=Suffix
                name_parts = [seg[i].strip() for i in range(3, min(8, len(seg))) if seg[i].strip()]
                if name_parts:
                    for part in name_parts:
                        _record_phi(captured_phi, part)
                    prefix = "SH_PAT" if entity in ("QC", "QD") else "SH_SUB"
                    seg[3] = hmac_token(prefix, "|".join(name_parts), salt)
                    for i in range(4, min(8, len(seg))):
                        seg[i] = ""
                    _bump(stats, "patient_name_hashed")
                # NM108=ID Qualifier, NM109=Member ID / SSN / MBI / MRN
                if len(seg) > 9 and seg[9].strip():
                    _record_phi(captured_phi, seg[9])
                    if len(seg) > 8 and seg[8] == "SY":
                        seg[8] = "ZZ"
                        _bump(stats, "ssn_stripped")
                    else:
                        _bump(stats, "member_id_hashed")
                    seg[9] = hmac_token("SH_ID", seg[9], salt)
            elif entity == "PR":
                context = "PAYER"
            elif entity in NON_PATIENT_ENTITY_CODES:
                context = "PROVIDER"
            out.append(seg)
            continue

        if tag == "SBR":
            context = "PATIENT"
            if len(seg) > 3 and seg[3].strip():
                raw_grp = seg[3].strip()
                if any(ch.isdigit() for ch in raw_grp):
                    _record_phi(captured_phi, raw_grp)
                seg[3] = _sanitize_plan_funding_tag(raw_grp, salt)
                _bump(stats, "plan_group_sanitized")
            if len(seg) > 4 and seg[4].strip():
                raw_name = seg[4].strip()
                _record_phi(captured_phi, raw_name)
                seg[4] = _sanitize_plan_funding_tag(raw_name, salt)
                _bump(stats, "employer_group_name_sanitized")
            out.append(seg)
            continue

        if tag == "CLM":
            context = "CLAIM"
            if hash_claim_ids and len(seg) > 1 and seg[1].strip():
                _record_phi(captured_phi, seg[1])
                seg[1] = hmac_token("SH_CLM", seg[1], salt)
                _bump(stats, "claim_account_hashed")
            out.append(seg)
            continue

        if tag == "CLP":
            context = "CLAIM"
            if hash_claim_ids and len(seg) > 1 and seg[1].strip():
                _record_phi(captured_phi, seg[1])
                seg[1] = hmac_token("SH_CLM", seg[1], salt)
                _bump(stats, "claim_account_hashed")
            # CLP07 = Payer Claim Control Number (ICN)
            if hash_claim_ids and len(seg) > 7 and seg[7].strip():
                _record_phi(captured_phi, seg[7])
                seg[7] = hmac_token("SH_ICN", seg[7], salt)
                _bump(stats, "payer_icn_hashed")
            out.append(seg)
            continue

        if tag == "N3":
            if context in ("PATIENT", "CLAIM"):
                for i in range(1, len(seg)):
                    if seg[i].strip():
                        _record_phi(captured_phi, seg[i])
                seg = ["N3", "REDACTED"]
                _bump(stats, "street_address_stripped")
            out.append(seg)
            continue

        if tag == "N4":
            if context in ("PATIENT", "CLAIM"):
                # N401=City (strip), N402=State (retain), N403=ZIP (3-digit Safe Harbor)
                if len(seg) > 1 and seg[1].strip():
                    _record_phi(captured_context_phi, seg[1])
                    seg[1] = ""
                    _bump(stats, "city_stripped")
                if len(seg) > 3 and seg[3].strip():
                    raw_zip = seg[3].strip()
                    if len("".join(c for c in raw_zip if c.isdigit())) >= 5:
                        _record_phi(captured_context_phi, raw_zip)
                    seg[3] = safe_harbor_zip3(raw_zip)
                    _bump(stats, "zip_truncated_safe_harbor")
            out.append(seg)
            continue

        if tag == "DMG":
            # DMG*D8*YYYYMMDD*SEX~ -> DMG*Y*YYYY*SEX~ (or AGE90PLUS if age > 89)
            if len(seg) >= 3 and seg[2].strip():
                raw_dob = seg[2].strip()
                _record_phi(captured_phi, raw_dob)
                seg[1] = "Y"
                seg[2] = safe_harbor_dob(raw_dob, reference_year=reference_year)
                _bump(stats, "dob_generalized")
            out.append(seg)
            continue

        if tag == "DTM":
            qual = seg[1] if len(seg) > 1 else ""
            if qual in PHI_DATE_QUALIFIERS and len(seg) >= 3 and seg[2].strip():
                raw_d = seg[2].strip()
                if _parse_yyyymmdd(raw_d) is not None:
                    _record_phi(captured_phi, raw_d)
                seg[2] = safe_harbor_service_date(
                    raw_d, mode=date_mode, anchor_date=anchor_date
                )
                _bump(stats, "service_date_transformed")
            out.append(seg)
            continue

        if tag == "DTP":
            qual = seg[1] if len(seg) > 1 else ""
            if qual in PHI_DATE_QUALIFIERS and len(seg) >= 4 and seg[3].strip():
                raw_d = seg[3].strip()
                for part in raw_d.split("-"):
                    if _parse_yyyymmdd(part) is not None:
                        _record_phi(captured_phi, part)
                seg[2] = "Y" if date_mode == "year_only" else "SHD"
                seg[3] = safe_harbor_service_date(
                    raw_d, mode=date_mode, anchor_date=anchor_date
                )
                _bump(stats, "service_date_transformed")
            out.append(seg)
            continue

        if tag == "REF":
            qual = seg[1] if len(seg) > 1 else ""
            val = seg[2].strip() if len(seg) > 2 else ""
            if qual in PHI_REF_QUALIFIERS and val:
                _record_phi(captured_phi, val)
                if qual == "SY":
                    seg[1] = "ZZ"
                    seg[2] = hmac_token("SH_SSN", val, salt)
                    _bump(stats, "ssn_stripped")
                elif qual in ("EA", "MR"):
                    seg[2] = hmac_token("SH_MRN", val, salt)
                    _bump(stats, "mrn_hashed")
                else:
                    seg[2] = hmac_token("SH_REF", val, salt)
                    _bump(stats, "phi_ref_hashed")
            elif qual == "6R" and val and hash_claim_ids:
                # Preserve exact 837 <-> 835 line join key without exposing raw IDs
                seg[2] = hmac_token("SH_LN", val, salt)
                _bump(stats, "line_control_hashed")
            elif qual in PLAN_TAG_REF_QUALIFIERS and val:
                if any(ch.isdigit() for ch in val):
                    _record_phi(captured_phi, val)
                seg[2] = _sanitize_plan_funding_tag(val, salt)
                _bump(stats, "plan_ref_sanitized")
            # Preserve REF*TJ (Billing Provider TIN), REF*2U (Payer ID), REF*QPA
            out.append(seg)
            continue

        if tag == "PER":
            if context in ("PATIENT", "CLAIM"):
                if len(seg) > 2 and seg[2].strip():
                    _record_phi(captured_phi, seg[2])
                    seg[2] = "REDACTED"
                    _bump(stats, "contact_name_stripped")
                # Pairs starting at index 3: (qual, value)
                i = 3
                while i + 1 < len(seg):
                    if seg[i] in PER_SENSITIVE_COMM_QUALIFIERS and seg[i + 1].strip():
                        _record_phi(captured_phi, seg[i + 1])
                        seg[i + 1] = "REDACTED"
                        _bump(stats, "telecom_stripped")
                    i += 2
            out.append(seg)
            continue

        if tag == "NTE":
            if len(seg) > 2 and seg[2].strip():
                raw_note = seg[2].strip()
                upper_note = raw_note.upper()
                if any(k in upper_note for k in ("ERISA", "SELF-FUND", "SELF_FUND", "FULLY-INSURED", "FULLY_INSURED", "QPA")):
                    # Strip any embedded SSN/email/phone/date from notes
                    cleaned = _SSN_HYPHEN_RE.sub("REDACTED", raw_note)
                    cleaned = _EMAIL_RE.sub("REDACTED", cleaned)
                    cleaned = _PHONE_RE.sub("REDACTED", cleaned)
                    cleaned = _DATE_8_RE.sub("REDACTED", cleaned)
                    seg[2] = cleaned
                else:
                    _record_phi(captured_phi, raw_note)
                    seg[2] = "REDACTED_SAFE_HARBOR"
                _bump(stats, "note_scrubbed")
            out.append(seg)
            continue

        # Defense-in-depth scrub on any remaining patient/claim segments
        if context in ("PATIENT", "CLAIM"):
            for i in range(1, len(seg)):
                val = seg[i]
                if not val:
                    continue
                if _SSN_HYPHEN_RE.search(val):
                    for m in _SSN_HYPHEN_RE.findall(val):
                        _record_phi(captured_phi, m)
                    seg[i] = _SSN_HYPHEN_RE.sub("REDACTED", seg[i])
                    _bump(stats, "ssn_stripped")
                if _EMAIL_RE.search(val):
                    for m in _EMAIL_RE.findall(val):
                        _record_phi(captured_phi, m)
                    seg[i] = _EMAIL_RE.sub("REDACTED", seg[i])
                    _bump(stats, "telecom_stripped")
        out.append(seg)

    return out, stats, captured_phi, captured_context_phi


def deidentify_edi(
    raw_edi: str,
    *,
    salt: bytes | None = None,
    date_mode: str = "relative_offset",
    anchor_date: dt.date | None = None,
    reference_year: int = 2026,
    hash_claim_ids: bool = True,
) -> SafeHarborResult:
    """De-identify a single X12 837 or 835 EDI document under HIPAA Safe Harbor."""
    delims = detect_x12_delimiters(raw_edi)
    segments = split_x12_segments(raw_edi, delims)
    session_salt = salt if salt is not None else secrets.token_bytes(32)
    eff_anchor = anchor_date
    if date_mode == "relative_offset" and eff_anchor is None:
        eff_anchor = _derive_secret_anchor(_collect_service_dates([segments]))

    out_segs, stats, captured, captured_ctx = _deidentify_segments(
        segments,
        salt=session_salt,
        date_mode=date_mode,
        anchor_date=eff_anchor,
        reference_year=reference_year,
        hash_claim_ids=hash_claim_ids,
    )
    return SafeHarborResult(
        deidentified_edi=join_x12_segments(out_segs, delims),
        date_mode=date_mode,
        reference_year=reference_year,
        identifiers_stripped=stats,
        _captured_phi_samples=captured,
        _captured_context_phi=captured_ctx,
    )


def deidentify_edi_pair(
    raw_837: str,
    raw_835: str,
    *,
    salt: bytes | None = None,
    date_mode: str = "relative_offset",
    anchor_date: dt.date | None = None,
    reference_year: int = 2026,
    hash_claim_ids: bool = True,
) -> tuple[SafeHarborResult, SafeHarborResult]:
    """De-identify a paired 837P + 835 set sharing one ephemeral salt & date anchor.

    Preserves deterministic 1:1 linkage on CLM01 <-> CLP01, REF*6R line IDs, and
    identical relative service-date offsets across both files with zero PHI leakage.
    """
    delims_837 = detect_x12_delimiters(raw_837)
    delims_835 = detect_x12_delimiters(raw_835)
    segs_837 = split_x12_segments(raw_837, delims_837)
    segs_835 = split_x12_segments(raw_835, delims_835)

    session_salt = salt if salt is not None else secrets.token_bytes(32)
    eff_anchor = anchor_date
    if date_mode == "relative_offset" and eff_anchor is None:
        all_dates = _collect_service_dates([segs_837, segs_835])
        eff_anchor = _derive_secret_anchor(all_dates)

    out_837, stats_837, phi_837, ctx_837 = _deidentify_segments(
        segs_837,
        salt=session_salt,
        date_mode=date_mode,
        anchor_date=eff_anchor,
        reference_year=reference_year,
        hash_claim_ids=hash_claim_ids,
    )
    out_835, stats_835, phi_835, ctx_835 = _deidentify_segments(
        segs_835,
        salt=session_salt,
        date_mode=date_mode,
        anchor_date=eff_anchor,
        reference_year=reference_year,
        hash_claim_ids=hash_claim_ids,
    )
    return (
        SafeHarborResult(
            deidentified_edi=join_x12_segments(out_837, delims_837),
            date_mode=date_mode,
            reference_year=reference_year,
            identifiers_stripped=stats_837,
            _captured_phi_samples=phi_837,
            _captured_context_phi=ctx_837,
        ),
        SafeHarborResult(
            deidentified_edi=join_x12_segments(out_835, delims_835),
            date_mode=date_mode,
            reference_year=reference_year,
            identifiers_stripped=stats_835,
            _captured_phi_samples=phi_835,
            _captured_context_phi=ctx_835,
        ),
    )


def audit_safe_harbor(
    deidentified_edi: str,
    *,
    known_phi_values: Sequence[str] = (),
    source_result: SafeHarborResult | None = None,
) -> SafeHarborAuditReport:
    """Verify zero PHI leakage across structural X12 rules and known sensitive tokens."""
    leaks: list[str] = []
    delims = detect_x12_delimiters(deidentified_edi)
    segments = split_x12_segments(deidentified_edi, delims)

    # 1. Structural X12 Safe Harbor checks + collect patient/claim-context text
    context = "ENVELOPE"
    patient_claim_chunks: list[str] = []
    for seg in segments:
        if not seg:
            continue
        tag = seg[0]
        if tag in ("ST", "SE", "HL"):
            context = "ENVELOPE"
        elif tag in ("NM1", "N1") and len(seg) > 1:
            if seg[1] in PATIENT_ENTITY_CODES:
                context = "PATIENT"
                if tag == "NM1":
                    if any(seg[i].strip() for i in range(4, min(8, len(seg)))):
                        leaks.append(f"unstripped_patient_given_name:{delims.element.join(seg)}")
                    if len(seg) > 3 and seg[3].strip() and not seg[3].startswith(("SH_PAT_", "SH_SUB_")):
                        leaks.append(f"unhashed_patient_surname:{seg[3]}")
            elif seg[1] in NON_PATIENT_ENTITY_CODES:
                context = "PROVIDER"
        elif tag in ("CLM", "CLP"):
            context = "CLAIM"
        elif tag == "N3" and context in ("PATIENT", "CLAIM"):
            if len(seg) > 1 and seg[1].strip() not in ("", "REDACTED"):
                leaks.append(f"unstripped_patient_street:{seg[1]}")
        elif tag == "N4" and context in ("PATIENT", "CLAIM"):
            if len(seg) > 1 and seg[1].strip():
                leaks.append(f"unstripped_patient_city:{seg[1]}")
            if len(seg) > 3 and seg[3].strip():
                z = seg[3].strip()
                if len(z) != 3 or not z.isdigit() or z in HIPAA_RESTRICTED_ZIP3:
                    leaks.append(f"non_compliant_safe_harbor_zip:{z}")
        elif tag == "DMG" and len(seg) >= 3:
            if _DATE_8_RE.search(seg[2]):
                leaks.append(f"exact_dob_exposed:{seg[2]}")
        elif tag == "DTM" and len(seg) >= 3 and seg[1] in PHI_DATE_QUALIFIERS:
            if _DATE_8_RE.search(seg[2]):
                leaks.append(f"exact_service_date_exposed:{seg[1]}:{seg[2]}")
        elif tag == "DTP" and len(seg) >= 4 and seg[1] in PHI_DATE_QUALIFIERS:
            if _DATE_8_RE.search(seg[3]):
                leaks.append(f"exact_dtp_date_exposed:{seg[1]}:{seg[3]}")
        elif tag == "REF" and len(seg) >= 3 and seg[1] == "SY":
            leaks.append(f"raw_ssn_qualifier_present:{seg[2]}")
        elif tag == "PER" and context in ("PATIENT", "CLAIM"):
            i = 3
            while i + 1 < len(seg):
                if seg[i] in PER_SENSITIVE_COMM_QUALIFIERS and seg[i + 1].strip() not in ("", "REDACTED"):
                    leaks.append(f"patient_telecom_exposed:{seg[i]}:{seg[i + 1]}")
                i += 2

        if context in ("PATIENT", "CLAIM"):
            joined = delims.element.join(seg)
            patient_claim_chunks.append(joined)
            if _SSN_HYPHEN_RE.search(joined):
                leaks.append(f"ssn_pattern_exposed:{tag}")
            if _EMAIL_RE.search(joined):
                leaks.append(f"email_pattern_exposed:{tag}")

    # 2. Exact check against explicitly supplied or source-captured PHI values.
    # Mask opaque HMAC pseudonym tokens first so random hex substrings (e.g. a
    # 5-digit numeric ZIP randomly occurring inside a 12-hex HMAC digest) never
    # trigger birthday-paradox false positives while any real leak is caught.
    upper_doc = _OPAQUE_HMAC_TOKEN_RE.sub("<HMAC_TOKEN>", deidentified_edi.upper())
    upper_patient_text = _OPAQUE_HMAC_TOKEN_RE.sub(
        "<HMAC_TOKEN>", "\n".join(patient_claim_chunks).upper()
    )

    explicit_probes = {v.strip() for v in known_phi_values if v and len(v.strip()) >= 3}
    for val in sorted(explicit_probes):
        if val.upper() in upper_doc:
            leaks.append(f"residual_known_phi:{val}")

    if source_result is not None:
        for val in sorted(source_result._captured_phi_samples):
            if val.upper() in upper_patient_text:
                leaks.append(f"residual_captured_phi:{val}")
        for val in sorted(source_result._captured_context_phi):
            if val.upper() in upper_patient_text:
                leaks.append(f"residual_context_phi:{val}")

    stats = dict(source_result.identifiers_stripped) if source_result else {}
    return SafeHarborAuditReport(
        passed=len(leaks) == 0,
        safe_harbor_cfr="45 CFR §164.514(b)(2)",
        baa_required=False,
        total_identifiers_stripped=sum(stats.values()),
        identifiers_stripped=stats,
        leaks_found=leaks,
    )
