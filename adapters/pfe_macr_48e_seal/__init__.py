"""Adapter #9: MACR-Gate-48E — OBBBA & IRS Notice 2026-15 PFE MACR Safe Harbor Sealer."""

from .macr_gate import (
    ADAPTER_NAME,
    COUNTERPARTY_ROLE,
    NOTICE_2025_08_ASSIGNED_COST_TABLES,
    NOTICE_2025_08_TABLE_SHA256,
    PRIMARY_ROLE,
    SCHEMA_VERSION,
    STATUTORY_MACR_THRESHOLDS,
    build_sample_macr_package,
    evaluate_macr_package,
    get_statutory_min_macr_pct,
    load_mpc_items_from_csv,
    render_macr_dossier,
    seal_macr_attestation,
    verify_macr_bundle,
)

__all__ = [
    "ADAPTER_NAME",
    "COUNTERPARTY_ROLE",
    "NOTICE_2025_08_ASSIGNED_COST_TABLES",
    "NOTICE_2025_08_TABLE_SHA256",
    "PRIMARY_ROLE",
    "SCHEMA_VERSION",
    "STATUTORY_MACR_THRESHOLDS",
    "build_sample_macr_package",
    "evaluate_macr_package",
    "get_statutory_min_macr_pct",
    "load_mpc_items_from_csv",
    "render_macr_dossier",
    "seal_macr_attestation",
    "verify_macr_bundle",
]
