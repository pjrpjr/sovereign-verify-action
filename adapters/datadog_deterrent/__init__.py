"""Track 1B — Datadog 1-Line BYOC Shadow Renewal Deterrent Pack.

Exports:
  - `compile_dd_query`: Lexer + recursive-descent AST compiler (Datadog -> MetricsQL)
  - `translate_monitors_and_dashboards`: Datadog Monitors & Dashboards -> vmalert YAML + Grafana JSON
  - `build_deterrent_dossier`: Ed25519-signed CFO 7-Day Walkaway Renewal Deterrent Dossier (MD + HTML)
  - `check_deploy_safety_gate`: Verifies mandatory `"is_reliable":false` non-blocking contract
  - `DEPLOY_DIR`: Path to BYOC VPC docker-compose + Vector + shadow_env.sh stack
  - `main`: CLI entrypoint
"""

from .dd2vm import (
    DEPLOY_DIR,
    NON_BLOCKING_MARKER,
    DDQueryParser,
    DDQuerySyntaxError,
    MetricsQLCompiler,
    Token,
    build_deterrent_dossier,
    check_deploy_safety_gate,
    compile_dd_query,
    main,
    tokenize,
    translate_monitors_and_dashboards,
)

__all__ = [
    "DEPLOY_DIR",
    "NON_BLOCKING_MARKER",
    "DDQueryParser",
    "DDQuerySyntaxError",
    "MetricsQLCompiler",
    "Token",
    "build_deterrent_dossier",
    "check_deploy_safety_gate",
    "compile_dd_query",
    "main",
    "tokenize",
    "translate_monitors_and_dashboards",
]
