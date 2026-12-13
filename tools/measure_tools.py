"""Measure what an MCP client pays for REA's tool list, per REA_MCP_TOOL_FAMILIES scope.

Spawns the locally installed `rea mcp` over stdio, sends initialize and tools/list
(following nextCursor until the last page), and reports tool count and bytes of the
serialized list. Tokens are ESTIMATED as bytes / 4 (no tokenizer is bundled); treat the
ratio, not the absolute number, as the result. Nothing here touches the network.

    python tools/measure_tools.py                     # table for the named scopes
    python tools/measure_tools.py --families direct   # one custom scope
    python tools/measure_tools.py --names lean        # tool names in a scope, one per line

Exit codes: 0 ok, 1 rea missing, failed, timed out or returned an error, 2 usage.
"""
import argparse
import json
import os
import queue
import subprocess
import sys
import threading
import time

SCOPES = {
    "full": None,
    "lean": "direct,session",
    "lean-web": "direct,session,browser,javascript-runtime",
    "native-only": "direct,native,session",
}


class MeasureError(Exception):
    pass


def _clean(s, limit=300):
    """Child text made safe for a log: non-ASCII and control characters escaped, length capped."""
    return ascii(str(s))[1:-1][:limit]


def _pump(stream, sink):
    for line in stream:
        sink(line)
    sink(None)


def tools_list(rea, families, timeout=60.0):
    """Every tool `rea mcp` advertises with REA_MCP_TOOL_FAMILIES=families (None = unset)."""
    env = dict(os.environ)
    env.pop("REA_MCP_TOOL_FAMILIES", None)
    if families:
        env["REA_MCP_TOOL_FAMILIES"] = families
    try:
        p = subprocess.Popen([rea, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, env=env)
    except FileNotFoundError:
        raise MeasureError(f"'{rea}' not found: install REA (morluto/rea) or pass its path with --rea")
    except PermissionError:
        raise MeasureError(f"'{rea}' is not executable")
    lines, err = queue.Queue(), []
    threading.Thread(target=_pump, args=(p.stdout, lines.put), daemon=True).start()
    threading.Thread(target=_pump, args=(p.stderr, lambda l: l is not None and err.append(l)),
                     daemon=True).start()
    deadline = time.monotonic() + timeout
    scope = families or "(all)"

    def fail(why):
        p.kill()
        p.wait()
        tail = "\n".join(_clean(line.rstrip("\r\n")) for line in err[-20:]).strip()
        return MeasureError(f"rea mcp ({scope}) {why}" + (f"\nrea stderr:\n{tail}" if tail else ""))

    def send(msg):
        try:
            p.stdin.write(json.dumps(msg) + "\n")
            p.stdin.flush()
        except (BrokenPipeError, OSError):
            pass  # the process died; the read below reports why

    def reply(want_id):
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise fail(f"timed out after {timeout:g} s")
            try:
                line = lines.get(timeout=left)
            except queue.Empty:
                raise fail(f"timed out after {timeout:g} s")
            if line is None:  # stdout closed; the process may still be running
                try:
                    p.wait(timeout=max(deadline - time.monotonic(), 0))
                except subprocess.TimeoutExpired:
                    raise fail(f"closed its output without answering and timed out after {timeout:g} s")
                time.sleep(0.05)  # let the stderr pump finish
                raise fail(f"exited with exit code {p.returncode} before answering")
            try:
                r = json.loads(line)
            except ValueError:
                continue  # not JSON-RPC (a log line on stdout); skip it
            if not isinstance(r, dict) or type(r.get("id")) is not int or r["id"] != want_id:
                continue  # valid JSON but not a JSON-RPC object, or another request's reply
            if r.get("jsonrpc") != "2.0":
                raise fail("sent a malformed reply (not JSON-RPC 2.0)")
            if "error" in r:
                e = r["error"]
                why = e.get("message", e) if isinstance(e, dict) else e
                raise fail(f"returned an error: {_clean(why)}")
            if not isinstance(r.get("result"), dict):
                raise fail("sent a malformed reply (no result object)")
            return r["result"]

    try:
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": {"name": "rea-shield-measure", "version": "0"}}})
        reply(1)
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools, cursor, req = [], None, 2
        while True:
            msg = {"jsonrpc": "2.0", "id": req, "method": "tools/list"}
            if cursor:
                msg["params"] = {"cursor": cursor}
            send(msg)
            result = reply(req)
            page = result.get("tools")
            named = isinstance(page, list) and all(
                isinstance(t, dict) and isinstance(t.get("name"), str) for t in page)
            if not named:
                raise fail("sent a malformed tools/list reply (no list of named tools)")
            tools.extend(page)
            cursor = result.get("nextCursor")
            if cursor is None:  # absent (or null): the last page
                return tools
            if not isinstance(cursor, str) or not cursor:
                raise fail("sent a malformed nextCursor (not a non-empty string)")
            req += 1
    finally:
        if p.poll() is None:
            p.kill()
            p.wait()


def _row(name, fam, tools):
    size = len(json.dumps(tools, separators=(",", ":")).encode())
    return (name, fam or "(all)", len(tools), size, size // 4)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Measure REA's MCP tool list per tool-family scope.")
    ap.add_argument("rea_pos", nargs="?", metavar="REA", help=argparse.SUPPRESS)
    ap.add_argument("--rea", default=None, help="rea command or path (default: rea)")
    ap.add_argument("--families", help="measure only this comma-separated family list")
    ap.add_argument("--names", metavar="SCOPE", choices=sorted(SCOPES),
                    help="print the tool names in a named scope, one per line")
    ap.add_argument("--timeout", type=float, default=60.0, help="seconds per scope (default 60)")
    a = ap.parse_args(argv)
    rea = a.rea or a.rea_pos or "rea"
    try:
        if a.names:
            for t in tools_list(rea, SCOPES[a.names], a.timeout):
                print(_clean(t["name"]))
            return 0
        scopes = {"custom": a.families} if a.families else SCOPES
        rows = [_row(n, f, tools_list(rea, f, a.timeout)) for n, f in scopes.items()]
    except MeasureError as e:
        print(f"measure_tools: {e}", file=sys.stderr)
        return 1
    print("scope\tfamilies\ttools\tbytes\test_tokens")
    for r in rows:
        print("\t".join(map(str, r)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
