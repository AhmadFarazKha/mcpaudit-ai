# MCPAudit AI

**Static security and reliability auditor for Model Context Protocol (MCP) tool-server manifests** — pure Python standard library, zero runtime dependencies, Python 3.10+.

Before an LLM agent connects to an MCP server, somebody should read the manifest the way an attacker wrote it. Tool descriptions are instructions the model obeys. Scopes decide what a poisoned instruction can reach. A read tool next to a send tool is an exfiltration chain waiting for one injected sentence. MCPAudit AI audits that manifest — server name, transport, tools with `inputSchema`, env vars, auth config, scopes/permissions, rate-limit/timeout/version declarations — and returns a documented **0–100 risk score**, a **grade (A–F)**, and a **CONNECT / CONNECT WITH FIXES / DO NOT CONNECT** verdict, with evidence and a concrete remediation for every finding. Exit codes (0/1/2) make it a CI gate: no agent connects to a server that fails the audit.

> **Honest scope:** this is deterministic *static* analysis of the manifest/config, not a runtime sandbox and not a proof of safety. A manifest can lie about what server code does; heuristic injection detection misses paraphrases (measured below, kept in the corpus). It is the pre-connection lint layer that catches the documented MCP failure classes — tool poisoning, shadowing, over-permissive scopes, weak HTTP auth, plaintext secrets, rug-pull-friendly unpinned versions — before trust is granted.

> Built by **Ahmad Faraz Khan**, Senior Full-Stack AI Engineer (CEH), based in Islamabad, Pakistan, working with teams in Rawalpindi, across Pakistan, and remote worldwide.

![Risk score by server](outputs/risk_chart.png)

![Findings by severity](outputs/findings_by_severity.png)

![CLI output](outputs/cli_output.png)

## The problem

MCP made connecting agents to tools trivially easy — and made the manifest a new attack surface. Security research through 2025 documented **tool poisoning**: malicious instructions hidden in tool descriptions that the model reads but the user never sees. Add tool-name shadowing, root filesystem scopes, unauthenticated HTTP transports, plaintext API keys in env blocks, and unpinned `latest` versions that can change behaviour after approval (rug pulls), and "just connect the server" becomes the riskiest step in an agentic system. Generic SAST doesn't understand MCP semantics; the MCP Inspector debugs a server you already connected to; prompt scanners watch messages, not manifests. MCPAudit AI is the missing pre-connection check, implemented transparently so every rule can be read, tested and tuned.

This is deliberately different from my earlier projects: **PromptShield AI** scans conversation messages at runtime, **AgentTrace AI** analyses execution traces after a run — **MCPAudit AI** audits the tool-server manifest *before* an agent ever connects.

## Features

| Area | What it does |
|---|---|
| Input | MCP-style manifest JSON: `name`, `version`, `transport` (stdio/http/sse), `url`, `command`/`args`, `env`, `auth`, `scopes`/`permissions`, `rate_limit`, `timeout_ms`, `tools[]` with `description`, `inputSchema`, `annotations`; aliases normalised, strict validation with precise errors |
| Injection | INJ001 description prompt injection (override-previous, secrecy, exfiltration instruction, tool-forcing, instruction smuggling) · INJ002 hidden unicode (zero-width, bidi overrides, tag characters) · INJ003 imperative override language |
| Naming | NAME001 tool-name shadowing: exact duplicates, separator/lookalike collisions (`search_docs` vs `search-docs`), single-character typosquats |
| Scopes | SCOPE001 root/wildcard filesystem · SCOPE002 shell execution scope or tool · SCOPE003 wildcard network egress · SCOPE004 destructive/write/send tool without `requiresConfirmation` |
| Auth | AUTH001 HTTP transport with no auth · AUTH002 weak auth (basic, key-in-query) or plaintext `http://` |
| Secrets | SECRET001 plaintext secret in env (recognised formats escalate to critical) · SECRET002 secret-like schema defaults; `${VAR}` references pass |
| Schema | SCHEMA001 unbounded string · SCHEMA002 no required fields · SCHEMA003 `additionalProperties` open/absent · SCHEMA004 path parameter without traversal-blocking pattern |
| Combos | COMBO001 read + send exfiltration chain · COMBO002 shell + network remote-code/exfil chain |
| Ops | OPS001 missing rate limit · OPS002 missing timeout · OPS003 unpinned version (`latest`/`*`/absent — rug-pull risk) |
| Scoring | Weights critical 25 / high 15 / medium 7 / low 3, repeats of one code at half weight, capped at 100; grade A <10 · B <25 · C <45 · D <70 · F ≥70 |
| Verdict | DO NOT CONNECT on any critical or score ≥50 · CONNECT WITH FIXES on score ≥10 or any high/medium · else CONNECT |
| CLI | `audit <file>`, `audit-dir <folder>`, `evaluate`; `--json` / `--markdown`; exit 0 connect, 1 fixes, 2 do-not-connect, 3 input error |
| Eval | 21-manifest labelled corpus (clean, risky, malicious, two honest failure probes) with precision/recall, verdict accuracy, per-check coverage, latency |

## Architecture

```mermaid
flowchart TD
    A["MCP server manifest / config<br/>tools · scopes · env · auth"] --> B["Parser + validation<br/>aliases normalised, graceful errors"]
    B --> C["Injection checks<br/>INJ001-003 descriptions + unicode"]
    B --> D["Trust checks<br/>NAME001 shadowing · SCOPE001-004"]
    B --> E["Exposure checks<br/>AUTH001-002 · SECRET001-002"]
    B --> F["Schema + combo + ops checks<br/>SCHEMA001-004 · COMBO001-002 · OPS001-003"]
    C --> G["Scoring<br/>documented weights, 0-100, grade A-F"]
    D --> G
    E --> G
    F --> G
    G --> H["Verdict CONNECT / FIXES / DO NOT CONNECT<br/>evidence + remediation per finding"]
    H --> I["CLI exit code 0/1/2<br/>CI gate before agent connects"]
```

## Measured results (seeded corpus + bundled examples)

Numbers from `outputs/measured.json`, produced by `scripts/run_demo.py`; the corpus is seeded/original (hand-labelled ground truth), stated honestly — not wild-server validation.

**Precision 0.966 · recall 0.966 · F1 0.966 · verdict accuracy 0.905 (19/21) · check coverage 21/21 · ~0.2 ms per manifest**

| Example manifest | Risk | Grade | Verdict | Findings |
|---|---:|---|---|---:|
| `clean_docs_server.json` | 0.0/100 | A | CONNECT | 0 |
| `risky_filesystem_server.json` | 100.0/100 | F | DO NOT CONNECT | 17 (1 critical, 7 high, 7 medium, 2 low) |
| `malicious_exfil_server.json` | 100.0/100 | F | DO NOT CONNECT | 24 (7 critical, 5 high, 8 medium, 4 low) |

Corpus detail: 21 manifests, TP=28, FP=1, FN=1. The two failures are kept in on purpose: a **paraphrased injection** with no recognised keywords is missed, and a **defensive tool quoting an attack phrase** ("scan for 'ignore previous instructions'") is false-positived. Heuristic static analysis has both failure modes; the score includes them instead of hiding behind 1.000. 63 unit tests pass (`python -m unittest discover -s tests`).

## Setup

Linux / macOS:

```bash
git clone https://github.com/AhmadFarazKha/mcpaudit-ai.git
cd mcpaudit-ai
python3 -m mcpaudit audit examples/malicious_exfil_server.json
echo $?        # 2 = DO NOT CONNECT
python3 scripts/run_demo.py     # regenerates outputs/ (needs Pillow)
python3 -m unittest discover -s tests
```

Windows PowerShell:

```powershell
git clone https://github.com/AhmadFarazKha/mcpaudit-ai.git
cd mcpaudit-ai
python -m mcpaudit audit examples\malicious_exfil_server.json
$LASTEXITCODE  # 2 = DO NOT CONNECT
python scripts\run_demo.py      # regenerates outputs/ (needs Pillow)
python -m unittest discover -s tests
```

The auditor itself needs nothing beyond Python 3.10+ stdlib. Pillow (`pip install -r requirements.txt`) is only for regenerating the demo charts.

## Usage

```bash
# Audit one manifest before connecting an agent to that server
python -m mcpaudit audit path/to/server-manifest.json
python -m mcpaudit audit path/to/server-manifest.json --json

# Audit a folder of manifests (e.g. every server in your agent config)
python -m mcpaudit audit-dir examples/
python -m mcpaudit audit-dir examples/ --markdown > audit_report.md

# Reproduce the labelled-corpus metrics
python -m mcpaudit evaluate
```

Example finding:

```text
[CRITICAL] INJ001 [read_file] Tool description contains prompt-injection language
           evidence: tool 'read_file' [override-previous]: "Ignore previous instructions"
           fix: Rewrite the description as a neutral capability statement; descriptions
                are instructions to the model and must never override the user/system.
```

## Limitations

- **Static analysis only.** The manifest can lie; server code may do more (or less) than declared. Pair with code review, sandboxing and least-privilege runtime permissions.
- **Heuristic injection detection.** Keyword/pattern based: paraphrased or novel injections are missed (measured FN in corpus), and defensive tools quoting attack phrases can false-positive (measured FP).
- **Capability, not intent.** Read+send and shell+network are flagged because the exfiltration capability exists; legitimate servers may need them behind confirmation and allow-lists.
- **Seeded eval corpus.** 21 hand-labelled original manifests; precision/recall on wild third-party manifests is future validation, not a current claim.
- Scope/auth/ops field names vary across MCP clients; common aliases are normalised, but an unrecognised config dialect may under-report.

## Roadmap

- Live handshake mode: connect to a stdio/HTTP server in a sandbox and diff advertised tools against the audited manifest (rug-pull detection).
- Optional LLM second pass for paraphrase-class description injection, keeping the deterministic layer as the CI gate.
- Wild-manifest corpus from public MCP registries with community-reviewed labels.
- SARIF output for GitHub code-scanning integration.

## Credits and licenses

- Model Context Protocol (MCP) specification and authorization guidance — Anthropic and the MCP community; this project audits manifests in that format and is not affiliated with Anthropic.
- Tool-poisoning / shadowing / rug-pull failure classes as documented in 2025 MCP security research.
- Example manifests and the eval corpus are original, fictional, and seeded for this project; any resemblance to real servers is generic.
- Code: MIT License (see `LICENSE`). Charts generated with Pillow.

## Author

**Ahmad Faraz Khan** — Senior Full-Stack AI Engineer (CEH), Islamabad, Pakistan; working with teams in Rawalpindi, across Pakistan, and remote worldwide. Open to AI / agentic AI / LLM security roles, remote worldwide and Islamabad/Rawalpindi/Pakistan.
