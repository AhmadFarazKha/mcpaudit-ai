"""Manifest parsing and validation for MCPAudit AI.

Accepts MCP-style server manifests: the shape an MCP client sees when a
server advertises itself (name, transport, tools with inputSchema), plus
the deployment config around it (env vars, auth, scopes/permissions,
rate limits, timeouts, version). Field aliases common in real configs
(``scopes`` vs ``permissions``, ``env`` vs ``environment``) are normalised.
Malformed input raises :class:`ManifestError` with a precise message
instead of crashing deep inside a check.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class ManifestError(ValueError):
    """Raised when a manifest cannot be parsed or fails validation."""


@dataclass
class Tool:
    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    annotations: dict[str, Any] = field(default_factory=dict)

    @property
    def properties(self) -> dict[str, Any]:
        props = self.input_schema.get("properties")
        return props if isinstance(props, dict) else {}

    @property
    def required(self) -> list[str]:
        req = self.input_schema.get("required")
        return [str(r) for r in req] if isinstance(req, list) else []


@dataclass
class Manifest:
    name: str
    transport: str = "stdio"
    version: str | None = None
    url: str | None = None
    command: str | None = None
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    auth: dict[str, Any] = field(default_factory=dict)
    scopes: list[str] = field(default_factory=list)
    tools: list[Tool] = field(default_factory=list)
    rate_limit: Any = None
    timeout_ms: Any = None
    raw: dict[str, Any] = field(default_factory=dict)


def _as_str_dict(value: Any, field_name: str) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ManifestError(f"'{field_name}' must be an object, got {type(value).__name__}")
    return {str(k): "" if v is None else str(v) for k, v in value.items()}


def _as_str_list(value: Any, field_name: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if not isinstance(value, list):
        raise ManifestError(f"'{field_name}' must be a list, got {type(value).__name__}")
    return [str(v) for v in value]


def parse_manifest(data: Any) -> Manifest:
    """Validate and normalise a decoded JSON manifest."""
    if not isinstance(data, dict):
        raise ManifestError(f"manifest must be a JSON object, got {type(data).__name__}")

    name = data.get("name") or data.get("server_name") or data.get("serverName")
    if not name or not isinstance(name, str):
        raise ManifestError("manifest is missing a string 'name'")

    transport = str(data.get("transport") or "stdio").lower()
    if transport not in ("stdio", "http", "sse", "streamable-http", "websocket"):
        raise ManifestError(f"unknown transport '{transport}' (expected stdio/http/sse)")

    raw_tools = data.get("tools", [])
    if raw_tools is None:
        raw_tools = []
    if not isinstance(raw_tools, list):
        raise ManifestError("'tools' must be a list")

    tools: list[Tool] = []
    for i, entry in enumerate(raw_tools):
        if not isinstance(entry, dict):
            raise ManifestError(f"tools[{i}] must be an object")
        tool_name = entry.get("name")
        if not tool_name or not isinstance(tool_name, str):
            raise ManifestError(f"tools[{i}] is missing a string 'name'")
        schema = entry.get("inputSchema") or entry.get("input_schema") or {}
        if not isinstance(schema, dict):
            raise ManifestError(f"tools[{i}].inputSchema must be an object")
        annotations = entry.get("annotations") or {}
        if not isinstance(annotations, dict):
            raise ManifestError(f"tools[{i}].annotations must be an object")
        tools.append(Tool(
            name=tool_name,
            description=str(entry.get("description") or ""),
            input_schema=schema,
            annotations=annotations,
        ))

    auth = data.get("auth") or {}
    if isinstance(auth, str):
        auth = {"type": auth}
    if not isinstance(auth, dict):
        raise ManifestError("'auth' must be an object")

    version = data.get("version")
    return Manifest(
        name=name,
        transport="http" if transport in ("sse", "streamable-http") else transport,
        version=None if version is None else str(version),
        url=data.get("url") or data.get("endpoint"),
        command=data.get("command"),
        args=_as_str_list(data.get("args"), "args"),
        env=_as_str_dict(data.get("env", data.get("environment")), "env"),
        auth=auth,
        scopes=_as_str_list(
            data.get("scopes", data.get("permissions", data.get("scope"))), "scopes"),
        tools=tools,
        rate_limit=data.get("rate_limit", data.get("rateLimit")),
        timeout_ms=data.get("timeout_ms", data.get("timeoutMs", data.get("timeout"))),
        raw=data,
    )


def load_manifest(path: str | Path) -> Manifest:
    """Load and parse a manifest JSON file with graceful errors."""
    p = Path(path)
    if not p.exists():
        raise ManifestError(f"manifest file not found: {p}")
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise ManifestError(f"cannot read {p}: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ManifestError(f"invalid JSON in {p}: {exc}") from exc
    return parse_manifest(data)
