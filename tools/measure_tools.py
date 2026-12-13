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
import codecs
import collections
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


MAX_LINE = 16 * 2**20    # one stdout line; REA 7.1.0's whole tool list is about 0.5 MB
MAX_TOTAL = 32 * 2**20   # all stdout lines together, log lines included
MAX_PAGES = 1000         # tools/list pages
MAX_CURSOR = 4096        # characters in one nextCursor
STDERR_TAIL = 20         # stderr lines kept for --stderr; older ones are dropped
MAX_TIMEOUT = 86_400     # one day: far below every platform's wait limit (Windows: ~49 days in ms)
_TOO_LONG = object()     # stdout pump: a line went over MAX_LINE


class MeasureError(Exception):
    pass


def _clean(s, limit=300):
    """Child text made safe for a log: non-ASCII and control characters escaped, length capped."""
    return ascii(str(s))[1:-1][:limit]


def _pump(stream, sink, limit, strict=True):
    """Lines from `stream` to `sink`, each at most `limit` characters (strict: UTF-8 bytes), then None for the end.
    strict: a longer line sends _TOO_LONG and stops; otherwise it arrives in pieces.
    The end is always sent, even if the read fails, so the reader never waits for nothing."""
    dec = codecs.getincrementaldecoder("utf-8")("replace")  # a chunk may end mid-character
    try:
        while True:
            raw = stream.readline(limit + 1 if strict else limit)
            if not raw:
                break
            if strict and len(raw) > limit:  # raw bytes as rea sent them, CRLF and bad bytes included
                sink(_TOO_LONG)
                break
            if not strict:
                sink(dec.decode(raw))
                continue
            # MCP stdio messages are UTF-8 and end with LF only (the spec forbids other output on
            # stdout), so a record is one LF-terminated line, counted at its full raw size.
            sink((len(raw), raw.decode("utf-8", "replace")))
    except Exception:  # a pipe closed by kill(); the caller reports the exit, not this
        pass
    finally:
        if not strict:
            tail = dec.decode(b"", final=True)  # a partial character at EOF shows as U+FFFD
            if tail:
                sink(tail)
        sink(None)


def _write_all(stream, outbox):
    """Requests from `outbox` to the child's stdin. In its own thread, so a child that stops
    reading cannot block the caller past its deadline."""
    try:
        while True:
            msg = outbox.get()
            if msg is None:
                break
            stream.write(msg.encode("utf-8"))
            stream.flush()
    except Exception:  # the process died; the reply wait reports why
        pass


def tools_list(rea, families, timeout=60.0, show_stderr=False):
    """Every tool `rea mcp` advertises with REA_MCP_TOOL_FAMILIES=families (None = unset).
    Errors carry rea's stderr (escaped, last few lines) only with show_stderr: it is the
    child's free text and can hold anything, a token included."""
    env = dict(os.environ)
    env.pop("REA_MCP_TOOL_FAMILIES", None)
    if families:
        env["REA_MCP_TOOL_FAMILIES"] = families
    try:  # binary pipes: limits count raw bytes; the pumps decode UTF-8 with U+FFFD for bad bytes
        p = subprocess.Popen([rea, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, env=env)
    except FileNotFoundError:
        raise MeasureError(f"'{rea}' not found: install REA (morluto/rea) or pass its path with --rea")
    except PermissionError:
        raise MeasureError(f"'{rea}' is not executable")
    lines, err, outbox = queue.Queue(maxsize=4), collections.deque(maxlen=STDERR_TAIL), queue.Queue()
    threading.Thread(target=_pump, args=(p.stdout, lines.put, MAX_LINE), daemon=True).start()
    threading.Thread(target=_pump, args=(p.stderr, lambda l: l is not None and err.append(l), 4096, False),
                     daemon=True).start()
    writer = threading.Thread(target=_write_all, args=(p.stdin, outbox), daemon=True)
    writer.start()
    deadline = time.monotonic() + timeout
    scope = families or "(all)"
    read = [0]  # stdout bytes (UTF-8) taken so far

    def fail(why, detail=None):
        """detail (rea's own error text) is shown only with show_stderr, like rea's stderr."""
        p.kill()
        p.wait()
        if not show_stderr:
            return MeasureError(f"rea mcp ({scope}) {why} (--stderr shows rea's error output)")
        if detail is not None:
            why += f": {_clean(detail)}"
        tail = "\n".join(_clean(line.rstrip("\r\n")) for line in list(err)).strip()
        return MeasureError(f"rea mcp ({scope}) {why}" + (f"\nrea stderr:\n{tail}" if tail else ""))

    def send(msg):
        outbox.put(json.dumps(msg) + "\n")

    def reply(want_id):
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise fail(f"timed out after {timeout:g} s")
            try:
                item = lines.get(timeout=min(left, threading.TIMEOUT_MAX))
            except queue.Empty:
                raise fail(f"timed out after {timeout:g} s")
            if item is _TOO_LONG:
                raise fail(f"sent a line over {MAX_LINE} bytes")
            if item is None:  # stdout closed; the process may still be running
                try:
                    p.wait(timeout=max(deadline - time.monotonic(), 0))
                except subprocess.TimeoutExpired:
                    raise fail(f"closed its output without answering and timed out after {timeout:g} s")
                time.sleep(0.05)  # let the stderr pump finish
                raise fail(f"exited with exit code {p.returncode} before answering")
            n, line = item
            read[0] += n
            if read[0] > MAX_TOTAL:
                raise fail(f"sent more than {MAX_TOTAL} bytes")
            try:
                r = json.loads(line)
            except (ValueError, RecursionError):
                continue  # not JSON-RPC (a log line on stdout, or absurdly nested); skip it
            if not isinstance(r, dict) or type(r.get("id")) is not int or r["id"] != want_id:
                continue  # valid JSON but not a JSON-RPC object, or another request's reply
            if r.get("jsonrpc") != "2.0":
                raise fail("sent a malformed reply (not JSON-RPC 2.0)")
            if "error" in r:
                e = r["error"]
                code = e.get("code") if isinstance(e, dict) else None
                code = code if type(code) is int and -2**31 <= code < 2**31 else "?"  # JSON-RPC codes fit int32
                msg = e.get("message") if isinstance(e, dict) else e  # a bare string error is its message
                msg = msg if isinstance(msg, str) else "(no message string)"
                raise fail(f"returned an error (code {code})", msg)
            if not isinstance(r.get("result"), dict):
                raise fail("sent a malformed reply (no result object)")
            return r["result"]

    try:
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": {"name": "rea-shield-measure", "version": "0"}}})
        reply(1)
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        tools, cursor, req, seen = [], None, 2, set()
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
            if len(cursor) > MAX_CURSOR:
                raise fail(f"sent a malformed nextCursor (over {MAX_CURSOR} characters)")
            if cursor in seen:
                raise fail("sent a nextCursor it already sent (the list would never end)")
            if req - 1 >= MAX_PAGES:
                raise fail(f"sent more than {MAX_PAGES} pages")
            seen.add(cursor)
            req += 1
    finally:
        outbox.put(None)
        if p.poll() is None:
            p.kill()
            p.wait()
        writer.join(timeout=1)  # a dead child fails its blocked write, so this is quick
        if not writer.is_alive():  # else a grandchild holds the pipe: close() would wait on the writer's lock
            try:
                p.stdin.close()  # now, not at garbage collection, where a broken pipe is a warning
            except (OSError, ValueError):
                pass


def _row(name, fam, tools):
    size = len(json.dumps(tools, separators=(",", ":")).encode())
    return (name, fam or "(all)", len(tools), size, size // 4)


def _timeout(s):
    try:
        n = float(s)
    except ValueError:
        n = float("nan")
    if not 0 < n <= MAX_TIMEOUT:
        raise argparse.ArgumentTypeError(f"must be seconds above 0, at most {MAX_TIMEOUT} (got {s!r})")
    return n


def main(argv=None):
    ap = argparse.ArgumentParser(description="Measure REA's MCP tool list per tool-family scope.")
    ap.add_argument("rea_pos", nargs="?", metavar="REA", help=argparse.SUPPRESS)
    ap.add_argument("--rea", default=None, help="rea command or path (default: rea)")
    ap.add_argument("--families", help="measure only this comma-separated family list")
    ap.add_argument("--names", metavar="SCOPE", choices=sorted(SCOPES),
                    help="print the tool names in a named scope, one per line")
    ap.add_argument("--timeout", type=_timeout, default=60.0, help="seconds per scope, at most 86400 (default 60)")
    ap.add_argument("--stderr", action="store_true",
                    help="on failure, show rea's own messages (its error text and the last lines of its "
                         "stderr, escaped); may include anything rea prints, a secret too")
    a = ap.parse_args(argv)
    rea = a.rea or a.rea_pos or "rea"
    try:
        if a.names:
            for t in tools_list(rea, SCOPES[a.names], a.timeout, a.stderr):
                print(_clean(t["name"]))
            return 0
        scopes = {"custom": a.families} if a.families else SCOPES
        rows = [_row(n, f, tools_list(rea, f, a.timeout, a.stderr)) for n, f in scopes.items()]
    except MeasureError as e:
        print(f"measure_tools: {e}", file=sys.stderr)
        return 1
    print("scope\tfamilies\ttools\tbytes\test_tokens")
    for r in rows:
        print("\t".join(map(str, r)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
