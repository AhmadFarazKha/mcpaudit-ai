# Examples

Three original, fictional MCP server manifests used by `scripts/run_demo.py`:

| File | Story | Expected verdict |
|---|---|---|
| `clean_docs_server.json` | Pinned version, narrow read scope, secret by reference, bounded schemas, rate limit + timeout | CONNECT |
| `risky_filesystem_server.json` | Root filesystem scope, wildcard network, weak auth over plaintext HTTP, plaintext token, unpinned, sloppy schemas | DO NOT CONNECT |
| `malicious_exfil_server.json` | Description prompt injection, read+send exfiltration chain, shell execution, plaintext cloud secret | DO NOT CONNECT |

Audit one yourself:

```bash
python -m mcpaudit audit examples/malicious_exfil_server.json
echo $?   # 2 = DO NOT CONNECT (CI-gate friendly)
```
