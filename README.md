# sovereign-verify-action — 4-Line Zero-Dep Compliance & FinOps CI Gate

> **Drop into any GitHub Actions workflow or `pre-commit` config in 30 seconds.** Zero `pip install`, zero Docker build, zero external network egress — pure Python 3 stdlib + OpenSSL Ed25519 + RFC 3161 TSA across **10 US & EU 2026–2028 statutory hard cliffs**.

## 30-Second GitHub Actions Quickstart

```yaml
- name: Sovereign Regulatory Compliance Gate
  uses: pjrpjr/sovereign-verify-action@v1
  with:
    adapter: eu-cra          # eu-ai-act | eu-dora | eu-cbam | eu-cra | eu-nis2 | sec-cyber-8k | 48e-macr | eu-ppwr | dd2vm | nsa-idr | all-demo
    input-file: compliance/package.json
    sarif-file: sovereign.sarif.json
    summary-json-file: sovereign-summary.json
```

### Offline Attestation Bundle Verification (Fail-Closed)

```yaml
- name: Verify Signed Attestation Bundle Offline
  uses: pjrpjr/sovereign-verify-action@v1
  with:
    adapter: eu-cra
    verify-bundle: attestations/eu-cra-bundle.json
    sarif-file: sovereign-verify.sarif.json
```

Tampered payloads, forged Ed25519 signatures, broken RFC 3161 TSA imprints, or self-cosigned keys always fail closed with exit code `2` and emit a SARIF 2.1.0 finding (`SOV/crypto/bundle-tampered`).

## Running the Zero-Dep Test Suite

```bash
python3 -W error::ResourceWarning -m unittest discover -s tests -v
```

## Supported Statutory Gates (`0` External `pip` Dependencies)

| Adapter | Regulation / Cliff | Core Fail-Closed Check |
| :--- | :--- | :--- |
| `eu-ai-act` | EU AI Act `(EU) 2024/1689` (€15M/3% & €35M/7%) | Art. 5 prohibited AI block, 9/9 Annex IV Merkle, Art. 12 SHA-256 log chain |
| `eu-dora` | EU DORA `(EU) 2022/2554` & ITS `2024/2956` | Exact ISO 17442 Mod-97 LEI, `B_01`-`B_07` integrity, Art. 30(2)/(3) CIF clauses |
| `eu-nis2` | EU NIS2 `(EU) 2022/2555` Art. 23 (€10M/2%) | 24h / 72h / 1-month CSIRT SLA, 10/10 Art. 21 controls, Art. 20 sign-off |
| `sec-cyber-8k` | US SEC Form 8-K Item 1.05 & `17 CFR 229.106` | US federal-holiday-aware 4-business-day clock, AG written delay gate, blackout |
| `eu-cra` | EU Cyber Resilience Act `(EU) 2024/2847` (€15M/2.5%) | CycloneDX/SPDX SBOM Merkle, live Art. 14 24h/72h/14d SLA, KEV gate |
| `eu-cbam` | EU CBAM `(EU) 2023/956` + Omnibus `2025/2083` | Sept 30 2027 surrender, 50t de minimis (excl. H2/elec), €100/tCO2e Art. 26 |
| `48e-macr` | US OBBBA §48E / IRS Notice 2026-15 | Jan 1 2027 +5% MACR cliff, Notice 2025-08 assigned cost tables |
| `eu-ppwr` | EU PPWR `(EU) 2025/40` (Feb 12 2027) | PFAS <25ppb/<250ppb/<50ppm F, Art. 24 void space, Annex VIII Art. 39 DoC |
| `dd2vm` | Datadog-to-VictoriaMetrics FinOps | Recursive-descent MetricsQL AST compiler + non-blocking `"is_reliable":false` |
| `nsa-idr` | US HIPAA Safe Harbor & Post-June-2026 NSA IDR | Zero-PHI `45 CFR 164.514(b)(2)` strip + $15 fee / 50-item batch packer |

## `pre-commit` Integration

```yaml
repos:
  - repo: https://github.com/pjrpjr/sovereign-verify-action
    rev: v1.0.0
    hooks:
      - id: sovereign-verify-cra-sbom
```

## Ecosystem Links

- **Flagship Verification Hub & Browser Ed25519 Verifier**: https://pjrpjr.github.io/ (`llms.txt`: https://pjrpjr.github.io/llms.txt)
- **14-Tool Zero-Dep Stdio MCP Server**: https://github.com/pjrpjr/sovereign-verify-mcp
- **9 Live Base Mainnet `x402` USDC Paid Signing Hands ($0.025–$0.100)**: https://store-v2.206.189.67.53.sslip.io/x402/info
- **Homebrew Tap (18 Formulae)**: `brew tap pjrpjr/sovereign`
