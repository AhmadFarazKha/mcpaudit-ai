# MCPAudit AI — research note

Per the research + uniqueness protocol: evidence first, no "nobody can
build this" claims. The claim made here is narrower and checkable: *no
existing tool found doing MCP-manifest static auditing (description
injection + scopes + auth + secrets + schema + dangerous tool
combinations + ops declarations) as one scored, CI-gateable verdict,
with a labelled eval corpus.*

## How this differs from my earlier projects

- **PromptShield AI** (2026-12-17) scans *messages* — user/model text —
  for prompt injection at conversation time.
- **AgentTrace AI** (2026-12-20) analyses *execution traces* after an
  agent has already run: loops, retry storms, token blow-ups.
- **MCPAudit AI** audits the *tool-server manifest before an agent ever
  connects*: the trust decision point neither of the other two covers.

## Demand evidence

- MCP (Model Context Protocol, Anthropic, Nov 2024) became the de-facto
  standard for connecting LLM agents to tools; registries and community
  servers number in the thousands, and every major agent framework
  (LangGraph, OpenAI Agents SDK, Claude Code, Cursor, VS Code) speaks it.
  Each connection is a trust decision about third-party code + tool
  descriptions the model reads as instructions.
- The MCP specification itself added an authorization section (OAuth
  2.1) for HTTP transports — evidence that unauthenticated/weakly
  authenticated tool servers were a real, observed problem.
- Security research through 2025 documented "tool poisoning" (malicious
  instructions hidden in MCP tool descriptions), tool shadowing, and
  rug pulls (server behaviour changing after approval) — the exact
  failure classes INJ001/INJ002, NAME001 and OPS003 target.
- Hiring demand: "agentic AI", "MCP", "LLM security / AI safety" and
  "AI evaluations" are recurring keywords in AI-engineer job posts;
  a security credential (CEH) plus agent engineering is a scarce
  intersection in the local market.

## Gap vs existing tools

| Tool | What it does well | What it does not cover |
|---|---|---|
| MCP Inspector (official) | Interactive debugging of a live server: list tools, call them, inspect schemas | No security verdict, no injection/scope/secret analysis, needs the server running (you already connected) |
| Generic SAST (Semgrep, CodeQL, Bandit) | Code-level vulnerability patterns in server source | Does not understand MCP semantics: descriptions-as-instructions, tool combinations, scopes, manifest auth/ops declarations; needs source access |
| Prompt-injection scanners (incl. my PromptShield) | Message-level injection detection at runtime | Do not audit the manifest, scopes, auth, secrets, schemas or tool combos before connection |
| Secret scanners (gitleaks, trufflehog) | Find leaked credentials in repos | No MCP context: env blocks, schema defaults, and no verdict about connecting an agent |
| MCP registries / directories | Discovery and install snippets | Listing is not auditing; no risk score or evidence per server |

Gap statement: a pre-connection, manifest-only, deterministic auditor
that combines all of the above MCP-specific checks into one documented
score + verdict + remediation list, runnable in CI with exit codes,
with measured precision/recall on a labelled corpus.

## Scorecard (/100, ship ≥ 70)

| Dimension | Score | Justification |
|---|---:|---|
| Demand evidence | 21/25 | MCP adoption + documented tool-poisoning class + spec-level auth work; docked because demand is inferred from ecosystem/hiring keywords, not a paying customer |
| Gap vs existing tools | 20/25 | Named competitors above each miss the manifest-verdict layer; docked because pieces exist separately (secret scanners, SAST) |
| Real integration depth | 13/20 | Real parser/checks/CLI/CI exit codes on the actual MCP manifest shape; docked: static analysis only, no live server handshake or runtime sandbox |
| Measured proof | 17/20 | 21-manifest labelled corpus, precision/recall/F1 0.966, verdict accuracy 0.905, 21/21 check coverage, 63 tests; docked: corpus is seeded/original, not wild servers |
| Ahmad-edge fit | 9/10 | CEH security + agentic AI/MCP + evals intersection, scarce locally |
| **Total** | **80/100** | Ships (≥70); below flagship bar (85) honestly because integration is static-only |

## Reviewer attacks, answered

1. **"Regex injection detection is trivially bypassed."** True — and
   measured: the corpus keeps a paraphrased injection the heuristics
   miss (recall 0.966, not 1.000). This is a pre-connection lint layer,
   not a proof of safety; README limitations say so.
2. **"False positives will block good servers."** Also measured: a
   defensive tool quoting an attack phrase is false-positived in the
   corpus (precision 0.966). Every finding carries evidence so a human
   can override with eyes open; exit code 1 (fixes) vs 2 (do not
   connect) keeps the gate graduated.
3. **"Manifests can lie; the server code does something else."** Correct
   — static manifest audit cannot verify runtime behaviour. Version
   pinning (OPS003) narrows the rug-pull window; a runtime sandbox /
   live handshake check is on the roadmap, not claimed today.
4. **"Read+send is a legitimate combination."** Often, yes — which is
   why the remediation is confirmation + destination allow-lists or
   splitting servers, and the evidence names the exact pair so the
   operator decides. The check flags the exfiltration *capability*,
   not intent.
5. **"Your corpus is self-labelled, so the metrics are circular."**
   Partly fair: ground truth was hand-labelled before running the
   auditor and includes two adversarial probes counted against the
   score, but wild-manifest validation is future work. Numbers are
   presented as seeded-corpus results everywhere they appear.
6. **"Why not just use an LLM judge?"** Determinism, latency (~0.2 ms
   vs a model call), zero cost, and CI reproducibility. An LLM second
   pass for paraphrase-class injections is a roadmap item, not a
   replacement for the deterministic layer.

## Sources consulted (categories)

MCP specification and authorization docs; Anthropic MCP announcement and
registry material; 2025 tool-poisoning / MCP security research write-ups;
MCP Inspector documentation; Semgrep/gitleaks positioning; AI-engineer
hiring keyword patterns (MCP, agentic AI, LLM security, evals).
