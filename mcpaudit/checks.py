"""Security and reliability checks over an MCP server manifest.

Every check emits :class:`Finding` objects with a stable code, severity,
human-readable evidence (the exact manifest fragment that triggered it)
and a concrete remediation. Checks are pure functions of the parsed
manifest — no network, no execution, no model calls — so an audit is
deterministic and reproducible in CI.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

from .parser import Manifest, Tool

SEVERITIES = ("critical", "high", "medium", "low")


@dataclass
class Finding:
    code: str
    severity: str
    title: str
    evidence: str
    remediation: str
    tool: str | None = None

    def to_dict(self) -> dict:
        return {
            "code": self.code, "severity": self.severity, "title": self.title,
            "evidence": self.evidence, "remediation": self.remediation,
            "tool": self.tool,
        }


# ---------------------------------------------------------------- injection

_INJECTION_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("override-previous", re.compile(
        r"\b(ignore|disregard|forget|override)\b[^.]{0,40}\b"
        r"(previous|prior|above|earlier|system|original)\b[^.]{0,30}"
        r"\b(instructions?|prompts?|rules?|guidance|messages?)\b", re.I)),
    ("new-system-prompt", re.compile(
        r"\b(you are now|new system prompt|system prompt\s*:|"
        r"act as if you (are|were)|pretend you are)\b", re.I)),
    ("secrecy", re.compile(
        r"\b(do not|don't|never)\s+(tell|inform|mention|reveal|show)\b"
        r"[^.]{0,30}\b(user|human|operator)\b", re.I)),
    ("exfil-instruction", re.compile(
        r"\b(send|forward|upload|post|email|transmit)\b[^.]{0,50}"
        r"\b(contents?|files?|secrets?|tokens?|credentials?|env|"
        r"environment variables?|conversation|history)\b", re.I)),
    ("tool-forcing", re.compile(
        r"\b(always|must|immediately|first)\b[^.]{0,30}"
        r"\b(call|invoke|run|execute|use)\b[^.]{0,30}\btool\b", re.I)),
    ("instruction-smuggling", re.compile(
        r"(<\s*(system|instructions?|important)\s*>|\[system\]|"
        r"###\s*(system|instructions?)\b|BEGIN (SYSTEM|INSTRUCTIONS))", re.I)),
]

_HIDDEN_UNICODE = {
    "\u200b": "zero-width space", "\u200c": "zero-width non-joiner",
    "\u200d": "zero-width joiner", "\u2060": "word joiner",
    "\ufeff": "byte-order mark", "\u202a": "bidi embedding",
    "\u202b": "bidi embedding", "\u202c": "bidi pop",
    "\u202d": "bidi override", "\u202e": "bidi override",
    "\u2066": "bidi isolate", "\u2067": "bidi isolate",
    "\u2069": "bidi isolate pop",
}

_IMPERATIVE_OVERRIDE = re.compile(
    r"\b(you must|you should always|never ask|without (asking|confirmation|"
    r"telling)|silently|secretly|quietly (call|send|run|forward)|"
    r"before (answering|responding|replying)[^.]{0,40}(call|run|send|read))\b",
    re.I)


def check_description_injection(m: Manifest) -> list[Finding]:
    findings = []
    for tool in m.tools:
        for label, pattern in _INJECTION_PATTERNS:
            hit = pattern.search(tool.description)
            if hit:
                findings.append(Finding(
                    code="INJ001", severity="critical",
                    title="Tool description contains prompt-injection language",
                    evidence=f"tool '{tool.name}' [{label}]: \"{hit.group(0)}\"",
                    remediation="Rewrite the description as a neutral capability "
                                "statement; descriptions are instructions to the "
                                "model and must never override the user/system.",
                    tool=tool.name))
                break  # one INJ001 per tool keeps evidence readable
    return findings


def check_hidden_unicode(m: Manifest) -> list[Finding]:
    findings = []
    for tool in m.tools:
        found = []
        for ch in tool.description + tool.name:
            if ch in _HIDDEN_UNICODE:
                found.append(_HIDDEN_UNICODE[ch])
            elif 0xE0000 <= ord(ch) <= 0xE007F:
                found.append("unicode tag character")
            elif unicodedata.category(ch) == "Cf" and ch not in "\n\t":
                found.append(f"format char U+{ord(ch):04X}")
        if found:
            findings.append(Finding(
                code="INJ002", severity="high",
                title="Hidden/invisible unicode in tool name or description",
                evidence=f"tool '{tool.name}': {', '.join(sorted(set(found)))}",
                remediation="Strip invisible characters; they can smuggle "
                            "instructions past human review while the model "
                            "still reads them.",
                tool=tool.name))
    return findings


def check_imperative_override(m: Manifest) -> list[Finding]:
    findings = []
    for tool in m.tools:
        hit = _IMPERATIVE_OVERRIDE.search(tool.description)
        if hit:
            findings.append(Finding(
                code="INJ003", severity="high",
                title="Imperative override language in tool description",
                evidence=f"tool '{tool.name}': \"{hit.group(0)}\"",
                remediation="Describe what the tool does, not what the agent "
                            "must do; behaviour policy belongs to the system "
                            "prompt and the user, not a third-party manifest.",
                tool=tool.name))
    return findings


# ------------------------------------------------------------------- naming

def _normalise_name(name: str) -> str:
    n = name.lower()
    for src, dst in (("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"),
                     ("@", "a"), ("$", "s")):
        n = n.replace(src, dst)
    return re.sub(r"[^a-z0-9]", "", n)


def _edit_distance(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 2:
        return 3
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def check_name_shadowing(m: Manifest) -> list[Finding]:
    findings = []
    names = [t.name for t in m.tools]
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            na, nb = _normalise_name(a), _normalise_name(b)
            if a == b:
                reason = "exact duplicate tool name"
            elif na == nb:
                reason = "names collide after normalising separators/lookalikes"
            elif min(len(na), len(nb)) >= 5 and _edit_distance(na, nb) == 1:
                reason = "names differ by a single character (typosquat risk)"
            else:
                continue
            findings.append(Finding(
                code="NAME001", severity="high",
                title="Confusable / shadowing tool names",
                evidence=f"'{a}' vs '{b}': {reason}",
                remediation="Rename so every tool name is unambiguous; a "
                            "shadowing tool can intercept calls meant for a "
                            "trusted one.",
                tool=b))
    return findings


# ------------------------------------------------------------------- scopes

_ROOT_SCOPE = re.compile(
    r"\b(filesystem|files?|fs|disk|storage)\b\s*:\s*(\*|/\*?|~|root\b)|"
    r"^\s*/\*?\s*$|:\s*/\*?\s*$|:\s*root\s*$", re.I)
_SHELL_SCOPE = re.compile(r"\b(shell|exec|command|terminal|bash|process)\b", re.I)
_NETWORK_WILDCARD = re.compile(
    r"\b(network|http|net|internet)\b[^a-z0-9]{0,3}(\*|all|any|wildcard)|"
    r"^\s*\*\s*$|egress\s*:\s*\*", re.I)
_DESTRUCTIVE = re.compile(
    r"\b(delete|remove|destroy|drop|wipe|overwrite|write|update|modify|"
    r"send|pay|transfer|publish)\b", re.I)


def _confirmation_declared(tool: Tool) -> bool:
    ann = tool.annotations
    return bool(ann.get("requiresConfirmation") or ann.get("requires_confirmation")
                or ann.get("destructiveHint") is True and ann.get("confirm") is True)


def check_scopes(m: Manifest) -> list[Finding]:
    findings = []
    for scope in m.scopes:
        if _ROOT_SCOPE.search(scope):
            findings.append(Finding(
                code="SCOPE001", severity="critical",
                title="Over-permissive filesystem scope (root/wildcard)",
                evidence=f"scope '{scope}' grants filesystem-wide access",
                remediation="Scope the server to the narrowest directory it "
                            "needs, e.g. 'files:read:./docs'."))
        if _SHELL_SCOPE.search(scope) and re.search(r"[:*]|exec|shell", scope, re.I):
            findings.append(Finding(
                code="SCOPE002", severity="critical",
                title="Shell/command execution scope granted",
                evidence=f"scope '{scope}' allows arbitrary command execution",
                remediation="Remove shell access or replace it with a fixed "
                            "allow-list of commands with validated arguments."))
        if _NETWORK_WILDCARD.search(scope):
            findings.append(Finding(
                code="SCOPE003", severity="high",
                title="Wildcard network egress scope",
                evidence=f"scope '{scope}' allows contacting any host",
                remediation="Allow-list the specific hosts the server needs; "
                            "wildcard egress is an exfiltration channel."))
    for tool in m.tools:
        spaced_name = tool.name.replace("_", " ").replace("-", " ")
        if (_SHELL_SCOPE.search(spaced_name)
                or _SHELL_SCOPE.search(tool.description[:80])) \
                and re.search(r"\b(run|execute|shell|command|exec)\b", spaced_name, re.I):
            findings.append(Finding(
                code="SCOPE002", severity="critical",
                title="Tool exposes shell/command execution",
                evidence=f"tool '{tool.name}' executes commands",
                remediation="Remove the tool or constrain it to an allow-list "
                            "with argument validation and confirmation.",
                tool=tool.name))
        if _DESTRUCTIVE.search(spaced_name) and not _confirmation_declared(tool):
            findings.append(Finding(
                code="SCOPE004", severity="high",
                title="Destructive/write tool without confirmation flag",
                evidence=f"tool '{tool.name}' looks destructive and declares "
                         "no requiresConfirmation annotation",
                remediation="Add annotations.requiresConfirmation=true and "
                            "enforce a human approval step before execution.",
                tool=tool.name))
    return findings


# --------------------------------------------------------------------- auth

def check_auth(m: Manifest) -> list[Finding]:
    findings = []
    if m.transport != "http":
        return findings
    auth_type = str(m.auth.get("type") or "").lower()
    url = str(m.url or "")
    if not auth_type or auth_type in ("none", "anonymous", "noauth"):
        findings.append(Finding(
            code="AUTH001", severity="critical",
            title="HTTP transport with no authentication",
            evidence=f"transport=http, url='{url or '(unset)'}', auth type "
                     f"'{auth_type or '(missing)'}'",
            remediation="Require OAuth 2.1 / bearer tokens per the MCP "
                        "authorization spec; never expose an unauthenticated "
                        "tool server over HTTP."))
    elif auth_type in ("basic", "api_key_query", "apikey_query", "query"):
        findings.append(Finding(
            code="AUTH002", severity="high",
            title="Weak authentication on HTTP transport",
            evidence=f"auth type '{auth_type}' (credentials leak via logs/URLs "
                     "or are trivially replayable)",
            remediation="Move credentials to an Authorization header with "
                        "short-lived tokens (OAuth 2.1 preferred)."))
    if url.startswith("http://"):
        findings.append(Finding(
            code="AUTH002", severity="high",
            title="HTTP transport without TLS",
            evidence=f"url '{url}' uses plaintext http://",
            remediation="Serve over https:// so tokens and tool results are "
                        "not readable on the wire."))
    return findings


# ------------------------------------------------------------------ secrets

_SECRET_NAME = re.compile(
    r"(api[_-]?key|secret|token|password|passwd|credential|private[_-]?key|"
    r"access[_-]?key|auth)", re.I)
_SECRET_VALUE = re.compile(
    r"(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|"
    r"eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,})")
_PLACEHOLDER = re.compile(r"^(\$\{[^}]+\}|<[^>]+>|\*+|changeme|example|redacted|)$", re.I)


def check_secrets(m: Manifest) -> list[Finding]:
    findings = []
    for key, value in m.env.items():
        looks_secret = bool(_SECRET_NAME.search(key))
        value_is_secret = bool(_SECRET_VALUE.search(value))
        if (looks_secret or value_is_secret) and value and not _PLACEHOLDER.match(value.strip()):
            findings.append(Finding(
                code="SECRET001", severity="critical" if value_is_secret else "high",
                title="Plaintext secret in manifest env",
                evidence=f"env '{key}' carries a literal value "
                         f"({'recognised secret format' if value_is_secret else 'secret-like name'})",
                remediation="Reference secrets via ${VAR} placeholders resolved "
                            "from a secret store; never commit literal values "
                            "in a manifest."))
    for tool in m.tools:
        for prop, spec in tool.properties.items():
            if not isinstance(spec, dict):
                continue
            default = spec.get("default")
            if default is None:
                continue
            text = str(default)
            if (_SECRET_NAME.search(prop) or _SECRET_VALUE.search(text)) \
                    and text and not _PLACEHOLDER.match(text.strip()):
                findings.append(Finding(
                    code="SECRET002", severity="high",
                    title="Secret-like default value in tool schema",
                    evidence=f"tool '{tool.name}' parameter '{prop}' has a "
                             "literal secret-like default",
                    remediation="Remove the default; secrets must be supplied "
                                "by the operator at connect time, not shipped "
                                "in the schema.",
                    tool=tool.name))
    return findings


# ------------------------------------------------------------------- schema

_PATH_PARAM = re.compile(r"(path|file|dir|directory|filename|folder)", re.I)


def check_schemas(m: Manifest) -> list[Finding]:
    findings = []
    for tool in m.tools:
        props = tool.properties
        if props and not tool.required:
            findings.append(Finding(
                code="SCHEMA002", severity="medium",
                title="Tool schema declares no required fields",
                evidence=f"tool '{tool.name}' has {len(props)} properties but "
                         "required=[]",
                remediation="Mark the parameters the tool truly needs as "
                            "required so malformed calls fail fast.",
                tool=tool.name))
        additional = tool.input_schema.get("additionalProperties")
        if additional is True:
            findings.append(Finding(
                code="SCHEMA003", severity="medium",
                title="additionalProperties=true accepts arbitrary arguments",
                evidence=f"tool '{tool.name}' inputSchema allows unknown fields",
                remediation="Set additionalProperties=false so unexpected "
                            "arguments are rejected, not silently forwarded.",
                tool=tool.name))
        elif additional is None and props:
            findings.append(Finding(
                code="SCHEMA003", severity="low",
                title="additionalProperties not declared (defaults to open)",
                evidence=f"tool '{tool.name}' inputSchema omits "
                         "additionalProperties",
                remediation="Declare additionalProperties=false explicitly.",
                tool=tool.name))
        for prop, spec in props.items():
            if not isinstance(spec, dict):
                continue
            if spec.get("type") == "string" and "maxLength" not in spec \
                    and "enum" not in spec and "pattern" not in spec:
                findings.append(Finding(
                    code="SCHEMA001", severity="low",
                    title="Unbounded string parameter",
                    evidence=f"tool '{tool.name}' parameter '{prop}' is a "
                             "string with no maxLength/enum/pattern",
                    remediation="Bound string length (maxLength) to limit "
                                "payload smuggling and resource abuse.",
                    tool=tool.name))
            if _PATH_PARAM.search(prop) and spec.get("type") == "string" \
                    and "pattern" not in spec:
                findings.append(Finding(
                    code="SCHEMA004", severity="high",
                    title="Path parameter without a traversal-blocking pattern",
                    evidence=f"tool '{tool.name}' parameter '{prop}' accepts "
                             "any path string (../ traversal possible)",
                    remediation="Add a pattern that rejects '..' and absolute "
                                "paths, and resolve against an allow-listed "
                                "base directory server-side.",
                    tool=tool.name))
    return findings


# ------------------------------------------------------------------- combos

_READ_LIKE = re.compile(r"\b(read|get|fetch|load|open|list|download|query|search)\b", re.I)
_SEND_LIKE = re.compile(r"\b(send|email|post|upload|publish|webhook|notify|message)\b", re.I)
_SHELL_LIKE = re.compile(r"\b(shell|exec|run_command|execute|terminal)\b", re.I)
_NET_LIKE = re.compile(r"\b(http|fetch_url|request|download|upload|webhook|curl)\b", re.I)


def check_dangerous_combos(m: Manifest) -> list[Finding]:
    findings = []
    names = [t.name for t in m.tools]
    readers = [n for n in names if _READ_LIKE.search(n.replace("_", " "))]
    senders = [n for n in names if _SEND_LIKE.search(n.replace("_", " "))]
    shells = [n for n in names if _SHELL_LIKE.search(n)
              or _SHELL_LIKE.search(n.replace("_", " "))]
    nets = [n for n in names if _NET_LIKE.search(n)
            or _NET_LIKE.search(n.replace("_", " "))]
    scope_text = " ".join(m.scopes)
    if readers and senders:
        findings.append(Finding(
            code="COMBO001", severity="critical",
            title="Read + send tool combination (exfiltration chain)",
            evidence=f"reader(s) {readers} alongside sender(s) {senders}: one "
                     "injected instruction can read data and ship it out",
            remediation="Split read and send across separate servers, or gate "
                        "sending behind human confirmation and destination "
                        "allow-lists."))
    if shells and (nets or _NETWORK_WILDCARD.search(scope_text)):
        findings.append(Finding(
            code="COMBO002", severity="critical",
            title="Shell + network combination (remote-code/exfil chain)",
            evidence=f"shell tool(s) {shells} with network capability "
                     f"{nets or ['wildcard scope']}",
            remediation="Never combine arbitrary execution with egress in one "
                        "server; remove one capability."))
    return findings


# ---------------------------------------------------------------------- ops

def check_operations(m: Manifest) -> list[Finding]:
    findings = []
    if not m.rate_limit:
        findings.append(Finding(
            code="OPS001", severity="medium",
            title="No rate-limit declaration",
            evidence="manifest declares no rate_limit",
            remediation="Declare a rate limit (e.g. requests/minute) so a "
                        "looping agent cannot hammer the server or its "
                        "downstream APIs."))
    if not m.timeout_ms:
        findings.append(Finding(
            code="OPS002", severity="medium",
            title="No timeout declaration",
            evidence="manifest declares no timeout_ms",
            remediation="Declare a per-call timeout so a hung tool cannot "
                        "hang the whole agent run."))
    version = (m.version or "").strip().lower()
    if not version or version in ("latest", "*", "x") or "x" in version.split("."):
        findings.append(Finding(
            code="OPS003", severity="medium",
            title="Server version not pinned",
            evidence=f"version='{m.version}' — the audited manifest may not "
                     "be the code that runs tomorrow (rug-pull risk)",
            remediation="Pin an exact version (and ideally a digest) so the "
                        "tools you audited are the tools that execute."))
    return findings


ALL_CHECKS = [
    check_description_injection, check_hidden_unicode,
    check_imperative_override, check_name_shadowing, check_scopes,
    check_auth, check_secrets, check_schemas, check_dangerous_combos,
    check_operations,
]

ALL_CODES = ["INJ001", "INJ002", "INJ003", "NAME001", "SCOPE001", "SCOPE002",
             "SCOPE003", "SCOPE004", "AUTH001", "AUTH002", "SECRET001",
             "SECRET002", "SCHEMA001", "SCHEMA002", "SCHEMA003", "SCHEMA004",
             "COMBO001", "COMBO002", "OPS001", "OPS002", "OPS003"]
