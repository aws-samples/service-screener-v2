# AGENTS.md: Service Screener MCP server

Human guide: [README.md](README.md). Root guide: [../../AGENTS.md](../../AGENTS.md).

## Purpose

A local stdio MCP server. It lets an AI assistant list checks, start a scan of one account
and query the findings by service, pillar or severity.

## Prerequisites

- Service Screener installed in a venv (see the root `AGENTS.md`).
- Python 3.12 or newer.
- `mcp` 1.x, from `usecases/mcp/mcp_server/requirements.txt` (`mcp>=1.28.0,<2`). The
  server uses the 1.x decorator API (`@app.list_tools()`); `mcp` 2.x removed it and the
  server fails at import.
- AWS credentials for the account to scan, read-only (see the root `AGENTS.md`). The four
  metadata tools need no credentials.

## Steps

### 1. Install

From the repo root, inside the venv:

```bash
pip install -r usecases/mcp/mcp_server/requirements.txt
```

### 2. Register it with your MCP client

The server finds the repo root from its own file path, so no link or copy is needed and the
client may start it from any folder. Use absolute paths. `<venv>` is the venv folder,
`<repo>` is the clone.

```json
{
  "mcpServers": {
    "service-screener": {
      "command": "<venv>/bin/python",
      "args": ["<repo>/usecases/mcp/mcp_server/server.py"],
      "env": {
        "AWS_PROFILE": "<read-only profile>",
        "AWS_DEFAULT_REGION": "ap-southeast-1"
      }
    }
  }
}
```

The same block works for Kiro (`.kiro/settings/mcp.json`), Claude Desktop, Cursor and
other stdio MCP clients. On Windows the command is `<venv>\Scripts\python.exe` and the
path is `<repo>\usecases\mcp\mcp_server\server.py`.

### 3. Use it

Tools (14): `list_rules`, `get_rule_detail`, `list_supported_services`,
`list_supported_frameworks`, `run_scan`, `get_scan_status`, `get_findings`, `get_summary`,
`get_wa_score`, `get_security_risks`, `get_reliability_risks`, `get_operational_gaps`,
`get_performance_opportunities`, `get_cost_waste`.

- `run_scan` without `regions` scans the current AWS region: `AWS_REGION`,
  `AWS_DEFAULT_REGION` or the profile's region. With none of them set it returns
  `{"status": "error"}` and asks for regions. Pass `regions` when the user named them.
- `run_scan` always starts a fresh scan (`--resume 0`), so a cut-short or earlier scan never
  blocks the next one. The scan runs with no stdin, so it never waits on a prompt.
- `run_scan` returns at once. Poll `get_scan_status` until it is done.
- Results are read from `adminlte/aws/<account-id>/api-full.json` and cached in
  `.mcp_cache/` at the repo root.

## Verify

This script starts the server, lists the tools and calls one metadata tool. It needs no
AWS credentials. Run it from the repo root in the venv.

```bash
cat > "${TMPDIR:-/tmp}/ssv2-mcp-check.py" <<'EOF'
import asyncio, sys
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
async def main():
    p = StdioServerParameters(command=sys.executable, args=["usecases/mcp/mcp_server/server.py"])
    async with stdio_client(p) as (r, w):
        async with ClientSession(r, w) as s:
            await s.initialize()
            print("tools:", len((await s.list_tools()).tools))
            res = await s.call_tool("list_supported_frameworks", {})
            print(res.content[0].text[:200])
asyncio.run(main())
EOF
python "${TMPDIR:-/tmp}/ssv2-mcp-check.py"
```

Expect `tools: 14`, then JSON with `"total": 14` and a `frameworks` list that starts with
`"AAIL"`. The list also counts `helper`, which is a shared folder, not a framework (13 real
frameworks). `McpError: Connection closed` means the server could not start: run
`python usecases/mcp/mcp_server/server.py` by hand to see the error. An `AttributeError`
about `list_tools` means `mcp` 2.x is installed.

## Clean up

```bash
rm -rf .mcp_cache
rm -f "${TMPDIR:-/tmp}/ssv2-mcp-check.py"
```

`.mcp_cache/` is not in `.gitignore`; do not commit it. Remove the `service-screener`
entry from your MCP client config. A scan leaves the same files as a normal run
(`output.zip`, `adminlte/aws/<account-id>/`, `__fork/`, `logs/`) and the same `ssv2-*`
marker stack. Delete them when the user is done.

## Cost

The server is free. A scan costs the same as a normal run: under $0.01 in most accounts.

## Safety

- stdio only. It opens no network port. Do not wrap it in an HTTP bridge on a public address.
- Give it read-only credentials. `run_scan` is the one tool that is not read-only: it runs a
  scan, which creates the empty `ssv2-*` CloudFormation marker stack. The stack stays after
  the scan; see Clean up in the root `AGENTS.md`.
- One account only: the account of the credentials it inherits. Check it with
  `aws sts get-caller-identity` before the first `run_scan`.
- Findings name real resources. Do not paste them into public places.
