"""Gen-7 Supramolecular Cross-Regulation Proof Graph (`sovereign.supramolecular.v1`).

Composes any set of signed Sovereign adapter certificates (`sovereign.attest.v1`
and `sovereign.cosign.v1`) into ONE cryptographically linked, bilaterally
co-signed, RFC 3161 timestamped Merkle Evidence Bundle with deterministic
cross-cliff consistency invariants.

Zero external Python dependencies: Python 3 stdlib + native `openssl` via
`sovereign_core.cosign`.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping, Sequence

from sovereign_core.attest import canonical_json, sha256_hex, utc_now_iso
from sovereign_core.cosign import (
    DEFAULT_KEY_DIR,
    append_chained_ledger,
    cosign_attestation,
    merkle_root_hex,
    render_cosigned_dossier,
    verify_any_attestation,
    verify_cosigned_attestation,
)

SUPRAMOLECULAR_SCHEMA = "sovereign.supramolecular.v1"
ADAPTER_NAME = "supramolecular_proof_chain"
PRIMARY_ROLE = "chief_compliance_officer"
COUNTERPARTY_ROLE = "independent_external_auditor"


def _extract_cert_meta(cert: Mapping[str, Any], index: int) -> dict[str, Any]:
    """Normalize metadata across both v1 single-signed and v1 bilateral cosigned certs."""
    schema = str(cert.get("schema") or "sovereign.attest.v1")
    adapter = str(cert.get("adapter") or f"unknown_adapter_{index}")
    subject = str(cert.get("subject") or f"subject_{index}")
    cert_id = str(cert.get("cert_id") or f"{adapter.upper()}-{str(cert.get('payload_sha256') or '')[:12].upper()}")
    payload_sha256 = str(cert.get("payload_sha256") or "")
    payload = cert.get("payload") if isinstance(cert.get("payload"), dict) else {}

    signer_roles: list[dict[str, str]] = []
    if schema == "sovereign.cosign.v1":
        prim = cert.get("primary") or {}
        cpty = cert.get("counterparty") or {}
        if isinstance(prim, dict) and prim.get("key_fingerprint"):
            signer_roles.append({"role": str(prim.get("role") or "primary"), "key_fingerprint": str(prim["key_fingerprint"])})
        if isinstance(cpty, dict) and cpty.get("key_fingerprint"):
            signer_roles.append({"role": str(cpty.get("role") or "counterparty"), "key_fingerprint": str(cpty["key_fingerprint"])})
    else:
        fp = str(cert.get("key_fingerprint") or sha256_hex(str(cert.get("public_key_pem") or "").encode("utf-8"))[:16])
        signer_roles.append({"role": "primary", "key_fingerprint": fp})

    # Detect explicit boolean pass/fail gate fields inside child payload
    pass_flags: dict[str, bool] = {}
    for k, v in payload.items():
        if isinstance(v, bool) and (k.endswith("_pass") or k in ("passed", "compliant", "eligible", "gate_pass")):
            pass_flags[k] = v

    # Extract retention horizon if present
    retention_years = 0
    raw_ret = payload.get("retention_years")
    if isinstance(raw_ret, (int, float)) and raw_ret > 0:
        retention_years = int(raw_ret)

    # Extract BOM / external Merkle roots if present
    merkle_refs: dict[str, str] = {}
    for k, v in payload.items():
        if isinstance(v, str) and len(v) == 64 and ("merkle" in k.lower() or "bom" in k.lower() or "sbom" in k.lower()):
            merkle_refs[k] = v.lower()

    return {
        "index": index,
        "schema": schema,
        "adapter": adapter,
        "cert_id": cert_id,
        "subject": subject,
        "payload_sha256": payload_sha256,
        "cert_canonical_sha256": sha256_hex(canonical_json(dict(cert))),
        "signer_roles": signer_roles,
        "pass_flags": pass_flags,
        "all_pass_flags_true": all(pass_flags.values()) if pass_flags else True,
        "retention_years": retention_years,
        "merkle_refs": merkle_refs,
    }


def evaluate_supramolecular_chain(
    certificates: Sequence[Mapping[str, Any]],
    *,
    chain_id: str,
    bundle_profile: str = "CROSS_JURISDICTION_ENTERPRISE",
    shared_claim_links: Sequence[Mapping[str, Any]] = (),
    ca_file: Path | None = None,
) -> dict[str, Any]:
    """Recursively verify all child certs and evaluate cross-cliff consistency invariants."""
    blockers: list[str] = []
    warnings: list[str] = []
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    invariants: list[dict[str, Any]] = []

    if len(certificates) < 2:
        blockers.append("SUPRAMOLECULAR_MIN_TWO_CERTS: A cross-cliff proof chain requires >= 2 signed certificates")

    seen_ids: set[tuple[str, str]] = set()
    merkle_leaves: list[tuple[str, str]] = []
    role_to_fps: dict[str, set[str]] = {}
    fp_to_roles: dict[str, set[str]] = {}
    adapter_map: dict[str, list[dict[str, Any]]] = {}

    for idx, raw_cert in enumerate(certificates):
        if not isinstance(raw_cert, Mapping):
            blockers.append(f"LEAF_{idx}_NOT_MAPPING")
            continue
        meta = _extract_cert_meta(raw_cert, idx)
        if meta["schema"] == "sovereign.cosign.v1":
            v_ok, v_reason = verify_cosigned_attestation(dict(raw_cert), require_distinct_keys=True, ca_file=ca_file)
        else:
            v_ok, v_reason = verify_any_attestation(dict(raw_cert))
        meta["crypto_verified"] = bool(v_ok)
        meta["crypto_reason"] = str(v_reason)

        if not v_ok:
            blockers.append(f"LEAF_CRYPTO_VERIFY_FAILED:{meta['adapter']}:{meta['cert_id']}:{v_reason}")

        dedup_key = (meta["adapter"], meta["cert_id"])
        if dedup_key in seen_ids:
            blockers.append(f"DUPLICATE_LEAF_REPLAY:{meta['adapter']}:{meta['cert_id']}")
        seen_ids.add(dedup_key)

        if not meta["all_pass_flags_true"]:
            failed_keys = [k for k, v in meta["pass_flags"].items() if not v]
            blockers.append(f"CHILD_COMPLIANCE_GATE_FAILED:{meta['adapter']}:{','.join(failed_keys)}")

        for sr in meta["signer_roles"]:
            role = sr["role"]
            fp = sr["key_fingerprint"]
            role_to_fps.setdefault(role, set()).add(fp)
            fp_to_roles.setdefault(fp, set()).add(role)

        leaf_label = f"{meta['adapter']}:{meta['cert_id']}"
        leaf_digest = meta["payload_sha256"] or meta["cert_canonical_sha256"]
        merkle_leaves.append((leaf_label, leaf_digest))
        nodes.append(meta)
        adapter_map.setdefault(meta["adapter"], []).append(meta)

    # INV-01: Cryptographic leaf verification
    inv1_ok = all(n["crypto_verified"] for n in nodes) and len(nodes) >= 2
    invariants.append({
        "id": "INV-01-LEAF-CRYPTO",
        "name": "All Constituent Certificates Cryptographically Verified",
        "passed": inv1_ok,
        "detail": f"{sum(1 for n in nodes if n['crypto_verified'])}/{len(nodes)} leaf certificates verified",
    })

    # INV-02: Strict all-pass gate (zero failure laundering)
    inv2_ok = all(n["all_pass_flags_true"] for n in nodes) and len(nodes) >= 2
    invariants.append({
        "id": "INV-02-ZERO-LAUNDERING",
        "name": "Zero Non-Compliant Filing Laundering",
        "passed": inv2_ok,
        "detail": "All child statutory pass gates are strictly True" if inv2_ok else "One or more child certificates failed statutory pass gates",
    })

    # INV-03: Cross-certificate independence (no single key impersonating both producer & external verifier)
    producer_tokens = ("supplier", "manufacturer", "operator", "deployer", "developer")
    verifier_tokens = ("auditor", "verifier", "cpa", "lab", "assessor", "reviewer", "notified")
    collusion_fps: list[str] = []
    for fp, roles in fp_to_roles.items():
        has_prod = any(any(tok in r.lower() for tok in producer_tokens) for r in roles)
        has_ver = any(any(tok in r.lower() for tok in verifier_tokens) for r in roles)
        if has_prod and has_ver:
            collusion_fps.append(f"{fp}({','.join(sorted(roles))})")
    inv3_ok = len(collusion_fps) == 0
    if not inv3_ok:
        blockers.append(f"CROSS_CERT_KEY_COLLUSION:{';'.join(collusion_fps)}")
    invariants.append({
        "id": "INV-03-SIGNER-INDEPENDENCE",
        "name": "Cross-Regulation Producer vs Independent Verifier Key Separation",
        "passed": inv3_ok,
        "detail": "Zero cross-role key reuse detected" if inv3_ok else f"Collusion detected: {collusion_fps}",
    })

    # INV-04: Explicit shared-claim cross-cliff links (e.g., BOM hash / facility ID / SBOM root equality across regulations)
    link_failures: list[str] = []
    cert_by_adapter = {n["adapter"]: certificates[n["index"]] for n in nodes}
    for link_idx, link in enumerate(shared_claim_links):
        left_adapter = str(link.get("left_adapter") or "")
        left_field = str(link.get("left_field") or "")
        right_adapter = str(link.get("right_adapter") or "")
        right_field = str(link.get("right_field") or "")
        relation = str(link.get("relation") or "equals").lower()
        label = str(link.get("label") or f"link_{link_idx}")

        l_cert = cert_by_adapter.get(left_adapter)
        r_cert = cert_by_adapter.get(right_adapter)
        if l_cert is None or r_cert is None:
            link_failures.append(f"{label}:missing_adapter({left_adapter},{right_adapter})")
            continue
        l_val = (l_cert.get("payload") or {}).get(left_field)
        r_val = (r_cert.get("payload") or {}).get(right_field)

        matched = False
        if relation == "equals":
            matched = l_val is not None and l_val == r_val
        elif relation == "both_truthy":
            matched = bool(l_val) and bool(r_val)
        elif relation == "non_empty":
            matched = bool(str(l_val or "").strip()) and bool(str(r_val or "").strip())
        else:
            matched = l_val == r_val

        edges.append({
            "label": label,
            "left": f"{left_adapter}.{left_field}",
            "right": f"{right_adapter}.{right_field}",
            "relation": relation,
            "left_value": str(l_val)[:80],
            "right_value": str(r_val)[:80],
            "passed": matched,
        })
        if not matched:
            link_failures.append(f"{label}:{left_adapter}.{left_field}={l_val!r} vs {right_adapter}.{right_field}={r_val!r}")

    if link_failures:
        blockers.append(f"CROSS_CLIFF_INVARIANT_MISMATCH:{';'.join(link_failures)}")
    invariants.append({
        "id": "INV-04-CROSS-CLIFF-PARITY",
        "name": "Cross-Jurisdiction Shared-Claim & BOM/SBOM Parity",
        "passed": len(link_failures) == 0,
        "detail": f"{len(edges) - len(link_failures)}/{len(edges)} cross-cliff claim links satisfied" if edges else "No explicit cross-cliff links declared (structural graph check only)",
    })

    # Compute Merkle root & strictest retention horizon across all child regulations
    graph_merkle_root = merkle_root_hex(merkle_leaves)
    strictest_retention_years = max([n["retention_years"] for n in nodes] + [5])
    adapters_covered = sorted({n["adapter"] for n in nodes})
    chain_pass = len(blockers) == 0

    payload = {
        "schema_version": SUPRAMOLECULAR_SCHEMA,
        "chain_id": chain_id,
        "bundle_profile": bundle_profile,
        "constituent_cert_count": len(nodes),
        "adapters_covered": adapters_covered,
        "graph_merkle_root": graph_merkle_root,
        "leaf_digests": [{"label": lbl, "sha256": dig} for lbl, dig in sorted(merkle_leaves)],
        "cross_cliff_edges_count": len(edges),
        "cross_cliff_edges": edges,
        "invariants_passed": sum(1 for inv in invariants if inv["passed"]),
        "invariants_total": len(invariants),
        "invariants": invariants,
        "strictest_retention_years": strictest_retention_years,
        "chain_pass": chain_pass,
    }

    return {
        "adapter": ADAPTER_NAME,
        "chain_id": chain_id,
        "bundle_profile": bundle_profile,
        "subject": f"chain:{chain_id}|profile:{bundle_profile}|nodes:{len(nodes)}",
        "chain_pass": chain_pass,
        "verdict": "PASS_SUPRAMOLECULAR_CHAIN_SEALED" if chain_pass else "BLOCK_SUPRAMOLECULAR_CHAIN_REJECTED",
        "exit_code": 0 if chain_pass else 2,
        "blockers": blockers,
        "warnings": warnings,
        "nodes": nodes,
        "edges": edges,
        "invariants": invariants,
        "payload": payload,
    }


def seal_supramolecular_chain(
    certificates: Sequence[Mapping[str, Any]],
    *,
    chain_id: str,
    bundle_profile: str = "CROSS_JURISDICTION_ENTERPRISE",
    shared_claim_links: Sequence[Mapping[str, Any]] = (),
    primary_key_dir: Path = DEFAULT_KEY_DIR / "cco",
    counterparty_key_dir: Path = DEFAULT_KEY_DIR / "external_auditor",
    ledger_path: Path | None = None,
    nonce: str = "",
    deterministic_tsq: bool = False,
    ca_file: Path | None = None,
) -> dict[str, Any]:
    """Evaluate cross-regulation invariants and bilaterally seal the master Merkle chain."""
    ev = evaluate_supramolecular_chain(
        certificates,
        chain_id=chain_id,
        bundle_profile=bundle_profile,
        shared_claim_links=shared_claim_links,
        ca_file=ca_file,
    )

    master_cert: dict[str, Any] | None = None
    ledger_record: dict[str, Any] | None = None
    if ev["chain_pass"]:
        master_cert = cosign_attestation(
            ADAPTER_NAME,
            ev["subject"],
            ev["payload"],
            primary_role=PRIMARY_ROLE,
            primary_key_dir=primary_key_dir,
            counterparty_role=COUNTERPARTY_ROLE,
            counterparty_key_dir=counterparty_key_dir,
            nonce=nonce or f"{chain_id}|{utc_now_iso()}",
            deterministic_tsq=deterministic_tsq,
        )
        if ledger_path is not None:
            ledger_record = append_chained_ledger(
                {
                    "adapter": ADAPTER_NAME,
                    "cert_id": master_cert["cert_id"],
                    "subject": ev["subject"],
                    "graph_merkle_root": ev["payload"]["graph_merkle_root"],
                    "adapters_covered": ev["payload"]["adapters_covered"],
                    "payload_sha256": master_cert["payload_sha256"],
                },
                ledger_path=ledger_path,
            )

    md, html_doc = render_cosigned_dossier(
        master_cert,
        title=f"Sovereign Supramolecular Proof Graph — {bundle_profile}",
        subject=ev["subject"],
        headline_metrics=[
            ("Verdict", ev["verdict"]),
            ("Constituent Certs", str(len(ev["nodes"]))),
            ("Invariants", f"{ev['payload']['invariants_passed']}/{ev['payload']['invariants_total']}"),
            ("Merkle Root", ev["payload"]["graph_merkle_root"][:16] + "..."),
            ("Retention Floor", f"{ev['payload']['strictest_retention_years']} years"),
        ],
        sections=[
            (
                "Constituent Statutory Certificates",
                "\n".join(
                    f"- `{n['adapter']}` (`{n['cert_id']}`) · verified=`{n['crypto_verified']}` · payload=`{n['payload_sha256'][:16]}...`"
                    for n in ev["nodes"]
                )
                or "None",
            ),
            (
                "Cross-Cliff Invariants",
                "\n".join(
                    f"- **{'PASS' if inv['passed'] else 'FAIL'}** `{inv['id']}`: {inv['name']} — {inv['detail']}"
                    for inv in ev["invariants"]
                ),
            ),
            (
                "Blockers",
                "\n".join(f"- `{b}`" for b in ev["blockers"]) if ev["blockers"] else "None — all cross-regulation checks passed.",
            ),
        ],
        badge_text="GEN-7 SUPRAMOLECULAR MERKLE PROOF GRAPH · DUAL-KEY ED25519 + RFC 3161",
        status_tone="ok" if ev["chain_pass"] else "fail",
    )

    return {
        "chain_pass": ev["chain_pass"],
        "verdict": ev["verdict"],
        "exit_code": ev["exit_code"],
        "evaluation": ev,
        "certificate": master_cert,
        "constituent_certificates": [dict(c) for c in certificates],
        "ledger_record": ledger_record,
        "dossier_md": md,
        "dossier_html": html_doc,
    }


def verify_supramolecular_chain(
    master_cert: Mapping[str, Any],
    constituent_certificates: Sequence[Mapping[str, Any]],
    *,
    ca_file: Path | None = None,
) -> tuple[bool, str]:
    """Recursively verify master dual-signature, every leaf cert, and exact Merkle root binding."""
    ok_master, reason_master = verify_cosigned_attestation(
        dict(master_cert),
        require_distinct_keys=True,
        expected_roles=(PRIMARY_ROLE, COUNTERPARTY_ROLE),
        ca_file=ca_file,
    )
    if not ok_master:
        return False, f"master_cert_invalid:{reason_master}"

    payload = master_cert.get("payload")
    if not isinstance(payload, dict) or payload.get("schema_version") != SUPRAMOLECULAR_SCHEMA:
        return False, "invalid_supramolecular_schema"

    expected_root = str(payload.get("graph_merkle_root") or "")
    recomputed_leaves: list[tuple[str, str]] = []
    for idx, child in enumerate(constituent_certificates):
        meta = _extract_cert_meta(child, idx)
        if meta["schema"] == "sovereign.cosign.v1":
            c_ok, c_reason = verify_cosigned_attestation(dict(child), require_distinct_keys=True, ca_file=ca_file)
        else:
            c_ok, c_reason = verify_any_attestation(dict(child))
        if not c_ok:
            return False, f"child_cert_invalid:{meta['adapter']}:{c_reason}"
        leaf_label = f"{meta['adapter']}:{meta['cert_id']}"
        leaf_digest = meta["payload_sha256"] or meta["cert_canonical_sha256"]
        recomputed_leaves.append((leaf_label, leaf_digest))

    actual_root = merkle_root_hex(recomputed_leaves)
    if actual_root != expected_root:
        return False, f"merkle_root_mismatch:expected={expected_root[:16]}:actual={actual_root[:16]}"

    if len(recomputed_leaves) != int(payload.get("constituent_cert_count") or -1):
        return False, "constituent_count_mismatch"

    return True, "VERIFIED_SUPRAMOLECULAR_MERKLE_GRAPH_DUAL_ED25519"
