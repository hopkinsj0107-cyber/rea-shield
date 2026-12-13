"""tools/measure_tools.py against a fake `rea mcp` (no REA install needed)."""
import importlib.util
import os
import sys
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("measure_tools", ROOT / "tools" / "measure_tools.py")
mt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mt)

FAKE = textwrap.dedent('''
    import json, os, sys, time
    FAMILIES = {"direct", "session", "browser", "native", "javascript-runtime"}
    fam = os.environ.get("REA_MCP_TOOL_FAMILIES")
    if fam is not None and not set(fam.split(",")) <= FAMILIES:
        sys.stderr.write("REA configuration is invalid: REA_MCP_TOOL_FAMILIES bad id\\n")
        sys.exit(1)
    mode = os.environ.get("FAKE_MODE", "ok")
    names = ["alpha", "beta", "gamma"] if fam else ["alpha", "beta", "gamma", "delta", "epsilon"]
    for line in sys.stdin:
        m = json.loads(line)
        if "id" not in m:
            continue
        if mode == "hang":
            time.sleep(30)
        if mode == "close-stdout":  # closes its output but keeps running
            os.close(1)
            time.sleep(30)
        if mode == "non-object-lines":  # valid JSON that is not a JSON-RPC object
            print("[1, 2]", flush=True)
            print("null", flush=True)
        if m["method"] == "tools/list" and mode in ("no-result", "no-tools", "bad-tools",
                                                    "string-error", "number-name", "hostile-error",
                                                    "zero-cursor", "list-cursor", "no-version",
                                                    "bool-id"):
            reply = {"no-result": {}, "no-tools": {"result": {}},
                     "bad-tools": {"result": {"tools": "alpha"}},
                     "string-error": {"error": "plain string error"},
                     "hostile-error": {"error": {"message": "\\x1b]0;pwn\\x07 \\u202ehi"}},
                     "zero-cursor": {"result": {"tools": [{"name": "a"}], "nextCursor": 0}},
                     "list-cursor": {"result": {"tools": [{"name": "a"}], "nextCursor": []}},
                     "no-version": {"jsonrpc": "1.0", "result": {"tools": []}},
                     "bool-id": {"id": True, "result": {"tools": []}},
                     "number-name": {"result": {"tools": [{"name": 5}]}}}[mode]
            print(json.dumps({"jsonrpc": "2.0", "id": m["id"], **reply}), flush=True)
            continue
        if mode == "hostile-stderr":
            sys.stderr.write("\\x1b[2Jcleared \\u200bhidden\\n")
            sys.stderr.flush()
            sys.exit(3)
        if m["method"] == "initialize":
            r = {"protocolVersion": "2025-11-25", "capabilities": {}, "serverInfo": {"name": "fake"}}
        elif mode == "error":
            print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "error": {"code": -1, "message": "boom"}}), flush=True)
            continue
        else:  # two tools per page, paged with nextCursor
            start = int((m.get("params") or {}).get("cursor") or 0)
            page = [{"name": n, "inputSchema": {}} for n in names[start:start + 2]]
            r = {"tools": page}
            if start + 2 < len(names):
                r["nextCursor"] = str(start + 2)
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": r}), flush=True)
''')


@pytest.fixture
def rea(tmp_path, monkeypatch):
    script = tmp_path / "fake_rea.py"
    script.write_text(FAKE)
    exe = tmp_path / "rea"
    exe.write_text(f"#!{sys.executable}\nimport runpy, sys\nsys.argv = sys.argv[1:]\n"
                   f"runpy.run_path({str(script)!r}, run_name='__main__')\n")
    exe.chmod(0o755)
    monkeypatch.delenv("FAKE_MODE", raising=False)
    return str(exe)


def test_follows_next_cursor_to_get_every_page(rea):
    tools = mt.tools_list(rea, None)
    assert [t["name"] for t in tools] == ["alpha", "beta", "gamma", "delta", "epsilon"]


def test_table_for_all_scopes(rea, capsys):
    assert mt.main(["--rea", rea]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0].startswith("scope\tfamilies\ttools")
    assert out[1].split("\t")[:3] == ["full", "(all)", "5"]


def test_bad_family_id_fails_loudly_not_zero_tools(rea, capsys):
    assert mt.main(["--rea", rea, "--families", "direct,nonsense"]) == 1
    cap = capsys.readouterr()
    assert "REA configuration is invalid" in cap.err and "exit code 1" in cap.err
    assert "\t0\t" not in cap.out


def test_missing_rea_gives_a_clean_message(tmp_path, capsys):
    assert mt.main(["--rea", str(tmp_path / "no-such-rea")]) == 1
    err = capsys.readouterr().err
    assert "not found" in err and "Traceback" not in err


def test_hung_server_times_out(rea, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_MODE", "hang")
    assert mt.main(["--rea", rea, "--timeout", "1"]) == 1
    assert "timed out" in capsys.readouterr().err


def test_jsonrpc_error_is_reported(rea, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_MODE", "error")
    assert mt.main(["--rea", rea]) == 1
    assert "boom" in capsys.readouterr().err


def test_names_prints_one_tool_per_line(rea, capsys):
    assert mt.main(["--rea", rea, "--names", "lean"]) == 0
    assert capsys.readouterr().out == "alpha\nbeta\ngamma\n"


def test_closed_stdout_with_a_live_process_still_times_out(rea, monkeypatch, capsys):
    import time
    monkeypatch.setenv("FAKE_MODE", "close-stdout")
    t0 = time.monotonic()
    assert mt.main(["--rea", rea, "--timeout", "1"]) == 1
    assert time.monotonic() - t0 < 5
    assert "rea mcp" in capsys.readouterr().err


@pytest.mark.parametrize("mode", ["no-result", "no-tools", "bad-tools", "number-name"])
def test_malformed_tools_reply_is_an_error_not_zero_tools(rea, monkeypatch, capsys, mode):
    monkeypatch.setenv("FAKE_MODE", mode)
    assert mt.main(["--rea", rea, "--families", "direct"]) == 1
    cap = capsys.readouterr()
    assert "malformed" in cap.err and "\t0\t" not in cap.out


def test_error_member_that_is_not_an_object_is_reported_cleanly(rea, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_MODE", "string-error")
    assert mt.main(["--rea", rea, "--families", "direct"]) == 1
    err = capsys.readouterr().err
    assert "returned an error: plain string error" in err and "Traceback" not in err


def test_json_lines_that_are_not_objects_are_skipped_like_log_lines(rea, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_MODE", "non-object-lines")
    assert mt.main(["--rea", rea, "--names", "lean"]) == 0
    assert capsys.readouterr().out == "alpha\nbeta\ngamma\n"


def test_child_error_text_is_escaped_before_it_reaches_the_log(rea, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_MODE", "hostile-error")
    assert mt.main(["--rea", rea, "--families", "direct"]) == 1
    err = capsys.readouterr().err
    assert "\x1b" not in err and "\u202e" not in err
    assert "returned an error: \\x1b]0;pwn\\x07 \\u202ehi" in err


def test_child_stderr_tail_is_escaped(rea, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_MODE", "hostile-stderr")
    assert mt.main(["--rea", rea, "--families", "direct"]) == 1
    err = capsys.readouterr().err
    assert "\x1b" not in err and "\u200b" not in err and "\\x1b[2Jcleared \\u200bhidden" in err


@pytest.mark.parametrize("mode", ["zero-cursor", "list-cursor", "no-version"])
def test_bad_cursor_or_version_is_an_error_not_a_partial_count(rea, monkeypatch, capsys, mode):
    monkeypatch.setenv("FAKE_MODE", mode)
    assert mt.main(["--rea", rea, "--families", "direct"]) == 1
    assert "malformed" in capsys.readouterr().err


def test_a_boolean_id_is_not_taken_as_the_reply(rea, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_MODE", "bool-id")
    assert mt.main(["--rea", rea, "--families", "direct", "--timeout", "1"]) == 1
    assert "timed out" in capsys.readouterr().err
