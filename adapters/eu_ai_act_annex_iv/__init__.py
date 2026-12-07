"""Adapter #14 (Gen-8): EU AI Act (EU) 2024/1689 High-Risk Annex IV & Art. 12 Log Sealer.

Statute: Regulation (EU) 2024/1689 (EU Artificial Intelligence Act).
Cliffs : Aug 2, 2026 (High-Risk Annex III / governance enforcement) & Aug 2, 2027
         (Annex I regulated product safety AI). Fines up to EUR 15M or 3% turnover
         (Art. 9-17 / Annex IV / Art. 12) and EUR 35M or 7% (Art. 5 prohibited AI).
"""

from .ai_act_seal import (
    ADAPTER_NAME,
    ANNEX_IV_REQUIRED_SECTIONS,
    ART5_PROHIBITED_PRACTICES,
    COUNTERPARTY_ROLE,
    MIN_ART12_LOG_RETENTION_DAYS,
    PRIMARY_ROLE,
    SCHEMA_VERSION,
    build_ai_act_doc_annex_v,
    build_sample_ai_act_package,
    evaluate_ai_act_package,
    seal_ai_act_attestation,
    verify_ai_act_bundle,
    verify_art12_log_chain,
)

__all__ = [
    "ADAPTER_NAME",
    "ANNEX_IV_REQUIRED_SECTIONS",
    "ART5_PROHIBITED_PRACTICES",
    "COUNTERPARTY_ROLE",
    "MIN_ART12_LOG_RETENTION_DAYS",
    "PRIMARY_ROLE",
    "SCHEMA_VERSION",
    "build_ai_act_doc_annex_v",
    "build_sample_ai_act_package",
    "evaluate_ai_act_package",
    "seal_ai_act_attestation",
    "verify_ai_act_bundle",
    "verify_art12_log_chain",
]
