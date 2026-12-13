"""Measure what an MCP client pays for REA's tool list, per REA_MCP_TOOL_FAMILIES scope.

Spawns the locally installed `rea mcp` over stdio, sends initialize and tools/list,
and reports tool count and bytes of the serialized list. Tokens are ESTIMATED as
bytes / 4 (no tokenizer is bundled); treat the ratio, not the absolute number, as the result.
Nothing here touches the network. Usage: python tools/measure_tools.py [rea-command]
"""
import json
import os
import subprocess
import sys

SCOPES = {
    "full": None,
    "lean": "direct,session",
    "lean-web": "direct,session,browser,javascript-runtime",
    "native-only": "direct,native,session",
}


def tools_list(rea, families):
    env = dict(os.environ)
    env.pop("REA_MCP_TOOL_FAMILIES", None)
    if families:
        env["REA_MCP_TOOL_FAMILIES"] = families
    p = subprocess.Popen([rea, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, text=True, env=env)
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": {"name": "rea-shield-measure", "version": "0"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ]
    p.stdin.write("".join(json.dumps(m) + "\n" for m in msgs))
    p.stdin.flush()
    tools, cursor_msgs = [], 0
    try:
        for line in p.stdout:
            r = json.loads(line)
            if r.get("id") == 2:
                tools = r["result"]["tools"]
                if r["result"].get("nextCursor"):
                    cursor_msgs = 1
                break
    finally:
        p.kill()
    return tools, cursor_msgs


def main(argv):
    rea = argv[1] if len(argv) > 1 else "rea"
    rows = []
    for name, fam in SCOPES.items():
        tools, paged = tools_list(rea, fam)
        size = len(json.dumps(tools, separators=(",", ":")).encode())
        rows.append((name, fam or "(all)", len(tools), size, size // 4, paged))
    print("scope\tfamilies\ttools\tbytes\test_tokens\tmore_pages")
    for r in rows:
        print("\t".join(map(str, r)))


if __name__ == "__main__":
    main(sys.argv)
