"""Adapter #17 (Gen-9): US SEC Form 8-K Item 1.05 & Reg S-K Item 106 (17 CFR 229.106) Sealer.

Statute: SEC Cybersecurity Risk Management, Strategy, Governance & Incident Disclosure
         (Form 8-K Item 1.05 mandatory 4-business-day clock + 17 CFR 229.106).
Cliff  : LIVE ENFORCEMENT across all ~6,000+ US SEC public registrants:
         exact US federal-holiday-aware 4-business-day filing clock, "without unreasonable
         delay" materiality determination audit, strict DOJ Attorney General written delay gate.
"""

from .sec_8k_seal import (
    ADAPTER_NAME,
    COUNTERPARTY_ROLE,
    ITEM_105_REQUIRED_ELEMENTS,
    PRIMARY_ROLE,
    SCHEMA_VERSION,
    add_sec_business_days,
    build_sample_sec_8k_package,
    evaluate_sec_8k_package,
    is_us_sec_federal_holiday,
    seal_sec_8k_attestation,
    verify_sec_8k_bundle,
)

__all__ = [
    "ADAPTER_NAME",
    "COUNTERPARTY_ROLE",
    "ITEM_105_REQUIRED_ELEMENTS",
    "PRIMARY_ROLE",
    "SCHEMA_VERSION",
    "add_sec_business_days",
    "build_sample_sec_8k_package",
    "evaluate_sec_8k_package",
    "is_us_sec_federal_holiday",
    "seal_sec_8k_attestation",
    "verify_sec_8k_bundle",
]
