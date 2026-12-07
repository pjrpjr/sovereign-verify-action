"""Pure-stdlib helpers for sovereign-verify-action E2E, YAML contract, and JSON Schema tests."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any, Mapping, Sequence

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNNER_PATH = REPO_ROOT / "sovereign_action_runner.py"
ACTION_YML_PATH = REPO_ROOT / "action.yml"
PRECOMMIT_YML_PATH = REPO_ROOT / ".pre-commit-hooks.yaml"
FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures"
SCHEMAS_DIR = REPO_ROOT / "schemas"


def run_runner(
    args: Sequence[str] = (),
    *,
    env: Mapping[str, str] | None = None,
    cwd: Path | None = None,
) -> tuple[int, str, str, dict[str, Any]]:
    """Invoke sovereign_action_runner.py under `-W error::ResourceWarning`."""
    proc_env = {k: v for k, v in os.environ.items() if not k.startswith("SOV_") and k not in ("GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY")}
    if env:
        proc_env.update(env)
    proc = subprocess.run(
        [sys.executable, "-W", "error::ResourceWarning", str(RUNNER_PATH), *args],
        cwd=str(cwd or REPO_ROOT),
        env=proc_env,
        capture_output=True,
        text=True,
        check=False,
    )
    parsed: dict[str, Any] = {}
    if proc.stdout.strip():
        parsed = json.loads(proc.stdout)
    return proc.returncode, proc.stdout, proc.stderr, parsed


def parse_github_output(path: Path) -> dict[str, str]:
    """Parse GitHub Actions `GITHUB_OUTPUT` key=value lines."""
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        if not raw_line.strip():
            continue
        if "=" not in raw_line:
            raise AssertionError(f"Malformed GITHUB_OUTPUT line (missing '='): {raw_line!r}")
        k, v = raw_line.split("=", 1)
        out[k] = v
    return out


def _parse_yaml_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val:
        return ""
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        if val.startswith('"'):
            return json.loads(val)
        return val[1:-1].replace("''", "'")
    low = val.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    if low in ("null", "~"):
        return None
    if re.fullmatch(r"-?\d+", val):
        return int(val)
    return val


def _split_yaml_kv(content: str) -> tuple[str, str]:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(content):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double:
            if idx + 1 == len(content) or content[idx + 1] == " ":
                return content[:idx].strip(), content[idx + 1 :].strip()
    raise ValueError(f"Invalid YAML mapping line: {content!r}")


def parse_simple_yaml(text: str) -> Any:
    """Strict pure-stdlib YAML parser for GitHub Actions & pre-commit YAML configs.

    Supports nested mappings, sequences of mappings, quoted/unquoted scalars,
    booleans, and `|` literal block scalars. Rejects tabs and duplicate keys.
    """
    raw_lines = text.splitlines()
    lines: list[tuple[int, str]] = []
    for lineno, raw in enumerate(raw_lines, start=1):
        if "\t" in raw[: len(raw) - len(raw.lstrip(" \t"))]:
            raise ValueError(f"YAML indentation tab forbidden at line {lineno}")
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        lines.append((indent, raw))

    def _parse_block_scalar(start_idx: int, parent_indent: int) -> tuple[str, int]:
        block_lines: list[str] = []
        idx = start_idx
        min_indent: int | None = None
        while idx < len(lines):
            ind, raw = lines[idx]
            if ind <= parent_indent:
                break
            if min_indent is None or ind < min_indent:
                min_indent = ind
            block_lines.append(raw)
            idx += 1
        cut = min_indent or 0
        return "\n".join(ln[cut:] for ln in block_lines), idx

    def _parse_node(idx: int, base_indent: int) -> tuple[Any, int]:
        if idx >= len(lines):
            return {}, idx
        ind, raw = lines[idx]
        content = raw.strip()
        if content.startswith("- ") or content == "-":
            return _parse_seq(idx, ind)
        return _parse_map(idx, ind)

    def _parse_seq(idx: int, seq_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        while idx < len(lines):
            ind, raw = lines[idx]
            if ind < seq_indent:
                break
            if ind != seq_indent:
                raise ValueError(f"Unexpected sequence indentation: {raw!r}")
            content = raw.strip()
            if not (content.startswith("- ") or content == "-"):
                break
            rest = content[2:].strip() if content.startswith("- ") else ""
            idx += 1
            if not rest:
                item, idx = _parse_node(idx, seq_indent + 2)
                items.append(item)
            elif ": " in rest or rest.endswith(":"):
                k, v = _split_yaml_kv(rest)
                obj: dict[str, Any] = {}
                item_indent = seq_indent + 2
                if v == "|":
                    obj[k], idx = _parse_block_scalar(idx, item_indent)
                elif v == "":
                    obj[k], idx = _parse_node(idx, item_indent + 2)
                else:
                    obj[k] = _parse_yaml_scalar(v)
                if idx < len(lines) and lines[idx][0] >= item_indent:
                    more, idx = _parse_map(idx, lines[idx][0])
                    for mk, mv in more.items():
                        if mk in obj:
                            raise ValueError(f"Duplicate YAML key: {mk!r}")
                        obj[mk] = mv
                items.append(obj)
            else:
                items.append(_parse_yaml_scalar(rest))
        return items, idx

    def _parse_map(idx: int, map_indent: int) -> tuple[dict[str, Any], int]:
        result: dict[str, Any] = {}
        while idx < len(lines):
            ind, raw = lines[idx]
            if ind < map_indent:
                break
            if ind != map_indent:
                raise ValueError(f"Unexpected mapping indentation: {raw!r}")
            content = raw.strip()
            if content.startswith("- "):
                break
            k, v = _split_yaml_kv(content)
            if k in result:
                raise ValueError(f"Duplicate YAML key: {k!r}")
            idx += 1
            if v == "|":
                result[k], idx = _parse_block_scalar(idx, map_indent)
            elif v == "":
                if idx < len(lines) and lines[idx][0] > map_indent:
                    result[k], idx = _parse_node(idx, lines[idx][0])
                else:
                    result[k] = ""
            else:
                result[k] = _parse_yaml_scalar(v)
        return result, idx

    parsed, next_idx = _parse_node(0, lines[0][0] if lines else 0)
    if next_idx != len(lines):
        raise ValueError(f"Trailing unparsed YAML at line index {next_idx}")
    return parsed


def validate_against_json_schema(instance: Any, schema: Mapping[str, Any], path: str = "$") -> list[str]:
    """Pure-stdlib recursive JSON Schema Draft 2020-12 validator for repository schemas."""
    errors: list[str] = []

    if "const" in schema and instance != schema["const"]:
        errors.append(f"{path}: expected const {schema['const']!r}, got {instance!r}")
        return errors

    if "enum" in schema and instance not in schema["enum"]:
        errors.append(f"{path}: value {instance!r} not in enum {schema['enum']!r}")

    expected_type = schema.get("type")
    if expected_type is not None:
        if expected_type == "object" and not isinstance(instance, Mapping):
            return errors + [f"{path}: expected object, got {type(instance).__name__}"]
        if expected_type == "array" and not isinstance(instance, list):
            return errors + [f"{path}: expected array, got {type(instance).__name__}"]
        if expected_type == "string" and not isinstance(instance, str):
            return errors + [f"{path}: expected string, got {type(instance).__name__}"]
        if expected_type == "boolean" and not isinstance(instance, bool):
            return errors + [f"{path}: expected boolean, got {type(instance).__name__}"]
        if expected_type == "integer" and (not isinstance(instance, int) or isinstance(instance, bool)):
            return errors + [f"{path}: expected integer, got {type(instance).__name__}"]

    if isinstance(instance, str):
        if "minLength" in schema and len(instance) < int(schema["minLength"]):
            errors.append(f"{path}: string length {len(instance)} < minLength {schema['minLength']}")
        if "pattern" in schema and not re.search(str(schema["pattern"]), instance):
            errors.append(f"{path}: string {instance!r} does not match pattern {schema['pattern']!r}")

    if isinstance(instance, int) and not isinstance(instance, bool):
        if "minimum" in schema and instance < schema["minimum"]:
            errors.append(f"{path}: integer {instance} < minimum {schema['minimum']}")

    if isinstance(instance, list):
        if "minItems" in schema and len(instance) < int(schema["minItems"]):
            errors.append(f"{path}: array length {len(instance)} < minItems {schema['minItems']}")
        if "items" in schema and isinstance(schema["items"], Mapping):
            for idx, item in enumerate(instance):
                errors.extend(validate_against_json_schema(item, schema["items"], f"{path}[{idx}]"))

    if isinstance(instance, Mapping):
        for req in schema.get("required") or []:
            if req not in instance:
                errors.append(f"{path}: missing required property {req!r}")
        props = schema.get("properties") or {}
        if schema.get("additionalProperties") is False:
            extra = sorted(set(instance.keys()) - set(props.keys()))
            if extra:
                errors.append(f"{path}: unexpected additional properties {extra!r}")
        for key, subschema in props.items():
            if key in instance and isinstance(subschema, Mapping):
                errors.extend(validate_against_json_schema(instance[key], subschema, f"{path}.{key}"))

    return errors
