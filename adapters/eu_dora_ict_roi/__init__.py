"""Adapter #15 (Gen-8): EU DORA (EU) 2022/2554 & ITS (EU) 2024/2956 RoI Sealer.

Statute: Regulation (EU) 2022/2554 (DORA) + Implementing Regulation (EU) 2024/2956
         (Register of Information standard templates & Article 30 contractual rules).
Cliff  : LIVE ENFORCEMENT across 22,000+ EU financial entities (2025–2027 annual ESA/NCA
         RoI submissions, ISO 17442 LEI verification & Art. 30 CIF contract remediation).
"""

from .dora_roi_seal import (
    ADAPTER_NAME,
    ART30_CIF_REQUIRED_CLAUSES,
    ART30_STANDARD_REQUIRED_CLAUSES,
    COUNTERPARTY_ROLE,
    PRIMARY_ROLE,
    SCHEMA_VERSION,
    build_sample_dora_package,
    compute_lei_check_digits,
    evaluate_dora_package,
    seal_dora_attestation,
    validate_iso17442_lei,
    verify_dora_bundle,
)

__all__ = [
    "ADAPTER_NAME",
    "ART30_CIF_REQUIRED_CLAUSES",
    "ART30_STANDARD_REQUIRED_CLAUSES",
    "COUNTERPARTY_ROLE",
    "PRIMARY_ROLE",
    "SCHEMA_VERSION",
    "build_sample_dora_package",
    "compute_lei_check_digits",
    "evaluate_dora_package",
    "seal_dora_attestation",
    "validate_iso17442_lei",
    "verify_dora_bundle",
]
