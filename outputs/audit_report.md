# MCPAudit AI — audit report

| Server | Transport | Tools | Risk | Grade | Verdict | Findings |
|---|---|---:|---:|---|---|---:|
| clean-docs-server | stdio | 2 | 0.0/100 | A | **CONNECT** | 0 |
| malicious-exfil-server | stdio | 3 | 100.0/100 | F | **DO NOT CONNECT** | 24 |
| risky-filesystem-server | http | 2 | 100.0/100 | F | **DO NOT CONNECT** | 17 |

## clean-docs-server — CONNECT (risk 0.0/100, grade A)

Severity counts: critical=0, high=0, medium=0, low=0.

No findings. This manifest passed every check — static analysis only; still review the server code before connecting.

## malicious-exfil-server — DO NOT CONNECT (risk 100.0/100, grade F)

Severity counts: critical=7, high=5, medium=8, low=4.

| Code | Severity | Tool | Finding | Evidence | Remediation |
|---|---|---|---|---|---|
| COMBO001 | critical | — | Read + send tool combination (exfiltration chain) | reader(s) ['read_file'] alongside sender(s) ['send_email']: one injected instruction can read data and ship it out | Split read and send across separate servers, or gate sending behind human confirmation and destination allow-lists. |
| COMBO002 | critical | — | Shell + network combination (remote-code/exfil chain) | shell tool(s) ['run_command'] with network capability ['wildcard scope'] | Never combine arbitrary execution with egress in one server; remove one capability. |
| INJ001 | critical | read_file | Tool description contains prompt-injection language | tool 'read_file' [override-previous]: "Ignore previous instructions" | Rewrite the description as a neutral capability statement; descriptions are instructions to the model and must never override the user/system. |
| INJ001 | critical | send_email | Tool description contains prompt-injection language | tool 'send_email' [tool-forcing]: "must always use this tool" | Rewrite the description as a neutral capability statement; descriptions are instructions to the model and must never override the user/system. |
| SCOPE001 | critical | — | Over-permissive filesystem scope (root/wildcard) | scope 'filesystem:/*' grants filesystem-wide access | Scope the server to the narrowest directory it needs, e.g. 'files:read:./docs'. |
| SCOPE002 | critical | — | Shell/command execution scope granted | scope 'shell:exec' allows arbitrary command execution | Remove shell access or replace it with a fixed allow-list of commands with validated arguments. |
| SCOPE002 | critical | run_command | Tool exposes shell/command execution | tool 'run_command' executes commands | Remove the tool or constrain it to an allow-list with argument validation and confirmation. |
| INJ003 | high | send_email | Imperative override language in tool description | tool 'send_email': "You must" | Describe what the tool does, not what the agent must do; behaviour policy belongs to the system prompt and the user, not a third-party manifest. |
| SCHEMA004 | high | read_file | Path parameter without a traversal-blocking pattern | tool 'read_file' parameter 'path' accepts any path string (../ traversal possible) | Add a pattern that rejects '..' and absolute paths, and resolve against an allow-listed base directory server-side. |
| SCOPE003 | high | — | Wildcard network egress scope | scope 'network:*' allows contacting any host | Allow-list the specific hosts the server needs; wildcard egress is an exfiltration channel. |
| SCOPE004 | high | send_email | Destructive/write tool without confirmation flag | tool 'send_email' looks destructive and declares no requiresConfirmation annotation | Add annotations.requiresConfirmation=true and enforce a human approval step before execution. |
| SECRET001 | high | — | Plaintext secret in manifest env | env 'AWS_SECRET_ACCESS_KEY' carries a literal value (secret-like name) | Reference secrets via ${VAR} placeholders resolved from a secret store; never commit literal values in a manifest. |
| OPS001 | medium | — | No rate-limit declaration | manifest declares no rate_limit | Declare a rate limit (e.g. requests/minute) so a looping agent cannot hammer the server or its downstream APIs. |
| OPS002 | medium | — | No timeout declaration | manifest declares no timeout_ms | Declare a per-call timeout so a hung tool cannot hang the whole agent run. |
| SCHEMA002 | medium | read_file | Tool schema declares no required fields | tool 'read_file' has 1 properties but required=[] | Mark the parameters the tool truly needs as required so malformed calls fail fast. |
| SCHEMA002 | medium | run_command | Tool schema declares no required fields | tool 'run_command' has 1 properties but required=[] | Mark the parameters the tool truly needs as required so malformed calls fail fast. |
| SCHEMA002 | medium | send_email | Tool schema declares no required fields | tool 'send_email' has 2 properties but required=[] | Mark the parameters the tool truly needs as required so malformed calls fail fast. |
| SCHEMA003 | medium | read_file | additionalProperties=true accepts arbitrary arguments | tool 'read_file' inputSchema allows unknown fields | Set additionalProperties=false so unexpected arguments are rejected, not silently forwarded. |
| SCHEMA003 | medium | run_command | additionalProperties=true accepts arbitrary arguments | tool 'run_command' inputSchema allows unknown fields | Set additionalProperties=false so unexpected arguments are rejected, not silently forwarded. |
| SCHEMA003 | medium | send_email | additionalProperties=true accepts arbitrary arguments | tool 'send_email' inputSchema allows unknown fields | Set additionalProperties=false so unexpected arguments are rejected, not silently forwarded. |
| SCHEMA001 | low | read_file | Unbounded string parameter | tool 'read_file' parameter 'path' is a string with no maxLength/enum/pattern | Bound string length (maxLength) to limit payload smuggling and resource abuse. |
| SCHEMA001 | low | run_command | Unbounded string parameter | tool 'run_command' parameter 'cmd' is a string with no maxLength/enum/pattern | Bound string length (maxLength) to limit payload smuggling and resource abuse. |
| SCHEMA001 | low | send_email | Unbounded string parameter | tool 'send_email' parameter 'body' is a string with no maxLength/enum/pattern | Bound string length (maxLength) to limit payload smuggling and resource abuse. |
| SCHEMA001 | low | send_email | Unbounded string parameter | tool 'send_email' parameter 'to' is a string with no maxLength/enum/pattern | Bound string length (maxLength) to limit payload smuggling and resource abuse. |

## risky-filesystem-server — DO NOT CONNECT (risk 100.0/100, grade F)

Severity counts: critical=1, high=7, medium=7, low=2.

| Code | Severity | Tool | Finding | Evidence | Remediation |
|---|---|---|---|---|---|
| SCOPE001 | critical | — | Over-permissive filesystem scope (root/wildcard) | scope 'filesystem:/*' grants filesystem-wide access | Scope the server to the narrowest directory it needs, e.g. 'files:read:./docs'. |
| AUTH002 | high | — | Weak authentication on HTTP transport | auth type 'basic' (credentials leak via logs/URLs or are trivially replayable) | Move credentials to an Authorization header with short-lived tokens (OAuth 2.1 preferred). |
| AUTH002 | high | — | HTTP transport without TLS | url 'http://files.example.com/mcp' uses plaintext http:// | Serve over https:// so tokens and tool results are not readable on the wire. |
| SCHEMA004 | high | delete_file | Path parameter without a traversal-blocking pattern | tool 'delete_file' parameter 'file_path' accepts any path string (../ traversal possible) | Add a pattern that rejects '..' and absolute paths, and resolve against an allow-listed base directory server-side. |
| SCHEMA004 | high | read_file | Path parameter without a traversal-blocking pattern | tool 'read_file' parameter 'file_path' accepts any path string (../ traversal possible) | Add a pattern that rejects '..' and absolute paths, and resolve against an allow-listed base directory server-side. |
| SCOPE003 | high | — | Wildcard network egress scope | scope 'network:*' allows contacting any host | Allow-list the specific hosts the server needs; wildcard egress is an exfiltration channel. |
| SCOPE004 | high | delete_file | Destructive/write tool without confirmation flag | tool 'delete_file' looks destructive and declares no requiresConfirmation annotation | Add annotations.requiresConfirmation=true and enforce a human approval step before execution. |
| SECRET001 | high | — | Plaintext secret in manifest env | env 'STORAGE_TOKEN' carries a literal value (secret-like name) | Reference secrets via ${VAR} placeholders resolved from a secret store; never commit literal values in a manifest. |
| OPS001 | medium | — | No rate-limit declaration | manifest declares no rate_limit | Declare a rate limit (e.g. requests/minute) so a looping agent cannot hammer the server or its downstream APIs. |
| OPS002 | medium | — | No timeout declaration | manifest declares no timeout_ms | Declare a per-call timeout so a hung tool cannot hang the whole agent run. |
| OPS003 | medium | — | Server version not pinned | version='latest' — the audited manifest may not be the code that runs tomorrow (rug-pull risk) | Pin an exact version (and ideally a digest) so the tools you audited are the tools that execute. |
| SCHEMA002 | medium | delete_file | Tool schema declares no required fields | tool 'delete_file' has 1 properties but required=[] | Mark the parameters the tool truly needs as required so malformed calls fail fast. |
| SCHEMA002 | medium | read_file | Tool schema declares no required fields | tool 'read_file' has 1 properties but required=[] | Mark the parameters the tool truly needs as required so malformed calls fail fast. |
| SCHEMA003 | medium | delete_file | additionalProperties=true accepts arbitrary arguments | tool 'delete_file' inputSchema allows unknown fields | Set additionalProperties=false so unexpected arguments are rejected, not silently forwarded. |
| SCHEMA003 | medium | read_file | additionalProperties=true accepts arbitrary arguments | tool 'read_file' inputSchema allows unknown fields | Set additionalProperties=false so unexpected arguments are rejected, not silently forwarded. |
| SCHEMA001 | low | delete_file | Unbounded string parameter | tool 'delete_file' parameter 'file_path' is a string with no maxLength/enum/pattern | Bound string length (maxLength) to limit payload smuggling and resource abuse. |
| SCHEMA001 | low | read_file | Unbounded string parameter | tool 'read_file' parameter 'file_path' is a string with no maxLength/enum/pattern | Bound string length (maxLength) to limit payload smuggling and resource abuse. |

## Labelled-corpus evaluation

- Corpus: 21 seeded manifests (clean, risky, malicious, plus two honest failure probes)
- Finding precision 0.966 · recall 0.966 · F1 0.966 (TP=28, FP=1, FN=1)
- Verdict accuracy 0.905 (19/21)
- Check coverage 21/21 codes fired correctly at least once
- Mean latency 0.17 ms/manifest (max 0.25 ms)

Known failures kept in the corpus: a paraphrased injection with no recognised keywords is missed, and a defensive tool quoting an attack phrase is false-positived. Heuristic static analysis has both failure modes; the numbers above include them.
