"""Adapter #16 (Gen-9): EU NIS2 Directive (EU) 2022/2555 Art. 23 & (EU) 2024/2690 Incident Sealer.

Statute: Directive (EU) 2022/2555 (NIS2) Art. 20, 21, 23, 34 & Implementing Regulation (EU) 2024/2690.
Cliff  : LIVE ENFORCEMENT across 160,000+ EU Essential & Important Entities:
         24h Early Warning / 72h Incident Notification / 1-Month Final Report;
         Art. 34 fines up to EUR 10M or 2% turnover (Essential) / EUR 7M or 1.4% (Important).
"""

from .nis2_seal import (
    ADAPTER_NAME,
    ART21_REQUIRED_CONTROLS,
    ART23_EARLY_WARNING_HOURS,
    ART23_FINAL_REPORT_DAYS,
    ART23_NOTIFICATION_HOURS,
    COUNTERPARTY_ROLE,
    PRIMARY_ROLE,
    SCHEMA_VERSION,
    build_sample_nis2_package,
    evaluate_nis2_package,
    seal_nis2_attestation,
    verify_nis2_bundle,
)

__all__ = [
    "ADAPTER_NAME",
    "ART21_REQUIRED_CONTROLS",
    "ART23_EARLY_WARNING_HOURS",
    "ART23_FINAL_REPORT_DAYS",
    "ART23_NOTIFICATION_HOURS",
    "COUNTERPARTY_ROLE",
    "PRIMARY_ROLE",
    "SCHEMA_VERSION",
    "build_sample_nis2_package",
    "evaluate_nis2_package",
    "seal_nis2_attestation",
    "verify_nis2_bundle",
]
