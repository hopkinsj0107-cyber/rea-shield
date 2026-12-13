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
        if mode == "bad-bytes":  # invalid UTF-8 on stdout before every reply
            sys.stdout.flush()
            sys.stdout.buffer.write(b"\\xff\\xfe not utf-8\\n")
            sys.stdout.buffer.flush()
        if mode == "deep-json":  # nesting deep enough to raise RecursionError in json.loads
            print("[" * 200000 + "]" * 200000, flush=True)
        if mode == "wide-line":  # 600 characters, 1200 bytes
            sys.stdout.flush()
            sys.stdout.buffer.write(("\\u00e9" * 600 + "\\n").encode())
            sys.stdout.buffer.flush()
        if mode == "long-line":
            print("x" * 5000, flush=True)
        if mode == "log-flood":
            for _ in range(100):
                print("log " * 50, flush=True)
        if mode == "stderr-flood":
            for i in range(1000):
                sys.stderr.write("line%d\\n" % i)
            sys.stderr.flush()
            sys.exit(3)
        if m["method"] == "tools/list" and mode in ("repeat-cursor", "long-cursor"):
            cur = "same" if mode == "repeat-cursor" else "x" * 5000
            print(json.dumps({"jsonrpc": "2.0", "id": m["id"],
                              "result": {"tools": [{"name": "a"}], "nextCursor": cur}}), flush=True)
            continue
        if m["method"] == "tools/list" and mode == "stop-reading":  # pages forever, reads nothing
            if os.environ.get("FAKE_HELPER"):  # a grandchild that keeps this process's stdin open
                __import__("subprocess").Popen([sys.executable, "-c", "import time; time.sleep(8)"],
                                               stdout=-3, stderr=-3)
            i = m["id"]
            while True:
                print(json.dumps({"jsonrpc": "2.0", "id": i, "result": {
                    "tools": [{"name": "t%d" % i}], "nextCursor": "%d" % i + "x" * 4000}}), flush=True)
                i += 1
        if m["method"] == "tools/list" and mode in ("no-result", "no-tools", "bad-tools",
                                                    "string-error", "number-name", "hostile-error",
                                                    "zero-cursor", "list-cursor", "no-version",
                                                    "bool-id", "huge-code", "data-error"):
            reply = {"no-result": {}, "no-tools": {"result": {}},
                     "bad-tools": {"result": {"tools": "alpha"}},
                     "string-error": {"error": "plain string error"},
                     "hostile-error": {"error": {"message": "\\x1b]0;pwn\\x07 \\u202ehi"}},
                     "zero-cursor": {"result": {"tools": [{"name": "a"}], "nextCursor": 0}},
                     "list-cursor": {"result": {"tools": [{"name": "a"}], "nextCursor": []}},
                     "no-version": {"jsonrpc": "1.0", "result": {"tools": []}},
                     "bool-id": {"id": True, "result": {"tools": []}},
                     "huge-code": {"error": {"code": int("9" * 1000), "message": "m"}},
                     "data-error": {"error": {"code": 1, "data": "SECRET-DATA"}},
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
    assert mt.main(["--rea", rea, "--families", "direct,nonsense", "--stderr"]) == 1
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
    err = capsys.readouterr().err
    assert "returned an error (code -1)" in err and "boom" not in err
    assert mt.main(["--rea", rea, "--stderr"]) == 1
    assert "returned an error (code -1): boom" in capsys.readouterr().err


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
    assert mt.main(["--rea", rea, "--families", "direct", "--stderr"]) == 1
    err = capsys.readouterr().err
    assert "returned an error (code ?): plain string error" in err and "Traceback" not in err


def test_json_lines_that_are_not_objects_are_skipped_like_log_lines(rea, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_MODE", "non-object-lines")
    assert mt.main(["--rea", rea, "--names", "lean"]) == 0
    assert capsys.readouterr().out == "alpha\nbeta\ngamma\n"


def test_child_error_text_is_escaped_before_it_reaches_the_log(rea, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_MODE", "hostile-error")
    assert mt.main(["--rea", rea, "--families", "direct", "--stderr"]) == 1
    err = capsys.readouterr().err
    assert "\x1b" not in err and "\u202e" not in err
    assert "returned an error (code ?): \\x1b]0;pwn\\x07 \\u202ehi" in err


def test_child_stderr_tail_is_escaped(rea, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_MODE", "hostile-stderr")
    assert mt.main(["--rea", rea, "--families", "direct", "--stderr"]) == 1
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


def test_child_stderr_is_left_out_unless_asked_for(rea, capsys):
    assert mt.main(["--rea", rea, "--families", "direct,nonsense"]) == 1
    err = capsys.readouterr().err
    assert "exit code 1" in err and "--stderr shows" in err
    assert "REA configuration is invalid" not in err


def test_stderr_tail_keeps_only_the_last_lines(rea, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_MODE", "stderr-flood")
    assert mt.main(["--rea", rea, "--families", "direct", "--stderr"]) == 1
    tail = capsys.readouterr().err.split("rea stderr:\n", 1)[1].splitlines()
    assert tail == ["line%d" % i for i in range(1000 - mt.STDERR_TAIL, 1000)]


def test_invalid_utf8_on_stdout_is_skipped_not_a_hang(rea, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_MODE", "bad-bytes")
    assert mt.main(["--rea", rea, "--names", "lean", "--timeout", "10"]) == 0
    assert capsys.readouterr().out == "alpha\nbeta\ngamma\n"


def test_absurdly_nested_json_is_skipped_not_a_traceback(rea, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_MODE", "deep-json")
    assert mt.main(["--rea", rea, "--names", "lean", "--timeout", "20"]) == 0
    assert capsys.readouterr().out == "alpha\nbeta\ngamma\n"


def test_an_overlong_stdout_line_is_an_error(rea, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_MODE", "long-line")
    monkeypatch.setattr(mt, "MAX_LINE", 1000)
    assert mt.main(["--rea", rea, "--families", "direct", "--timeout", "10"]) == 1
    assert "sent a line over 1000 bytes" in capsys.readouterr().err


def test_stdout_total_is_capped_log_lines_included(rea, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_MODE", "log-flood")
    monkeypatch.setattr(mt, "MAX_TOTAL", 10000)
    assert mt.main(["--rea", rea, "--families", "direct", "--timeout", "10"]) == 1
    assert "sent more than 10000 bytes" in capsys.readouterr().err


@pytest.mark.parametrize("mode,msg", [("repeat-cursor", "already sent"), ("long-cursor", "over 4096")])
def test_repeated_or_huge_cursor_is_an_error(rea, monkeypatch, capsys, mode, msg):
    monkeypatch.setenv("FAKE_MODE", mode)
    assert mt.main(["--rea", rea, "--families", "direct", "--timeout", "10"]) == 1
    assert msg in capsys.readouterr().err


def test_a_child_that_stops_reading_cannot_block_past_the_page_cap(rea, monkeypatch, capsys):
    import time
    monkeypatch.setenv("FAKE_MODE", "stop-reading")
    monkeypatch.setattr(mt, "MAX_PAGES", 50)  # 50 requests of ~4 KB: more than a pipe buffer holds
    t0 = time.monotonic()
    assert mt.main(["--rea", rea, "--families", "direct", "--timeout", "20"]) == 1
    assert time.monotonic() - t0 < 15
    assert "more than 50 pages" in capsys.readouterr().err


def test_an_error_message_is_not_printed_by_default(rea, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_MODE", "hostile-error")
    assert mt.main(["--rea", rea, "--families", "direct"]) == 1
    err = capsys.readouterr().err
    assert "returned an error (code ?)" in err and "pwn" not in err


def test_the_line_and_total_limits_count_bytes_not_characters(rea, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_MODE", "wide-line")
    monkeypatch.setattr(mt, "MAX_LINE", 1000)  # 600 characters, 1200 bytes
    assert mt.main(["--rea", rea, "--families", "direct", "--timeout", "10"]) == 1
    assert "sent a line over 1000 bytes" in capsys.readouterr().err
    monkeypatch.setattr(mt, "MAX_LINE", 2000)
    monkeypatch.setattr(mt, "MAX_TOTAL", 1500)  # one 1200-byte line fits, two do not
    assert mt.main(["--rea", rea, "--families", "direct", "--timeout", "10"]) == 1
    assert "sent more than 1500 bytes" in capsys.readouterr().err


@pytest.mark.parametrize("bad", ["inf", "-inf", "nan", "0", "-1", "abc"])
def test_a_timeout_that_is_not_a_positive_finite_number_is_a_usage_error(rea, capsys, bad):
    with pytest.raises(SystemExit) as e:
        mt.main(["--rea", rea, f"--timeout={bad}"])
    err = capsys.readouterr().err
    assert e.value.code == 2 and "--timeout" in err and "Traceback" not in err


def test_cleanup_does_not_wait_for_a_grandchild_holding_stdin(rea, monkeypatch, capsys):
    import time
    monkeypatch.setenv("FAKE_MODE", "stop-reading")
    monkeypatch.setenv("FAKE_HELPER", "1")
    monkeypatch.setattr(mt, "MAX_PAGES", 75)
    t0 = time.monotonic()
    assert mt.main(["--rea", rea, "--families", "direct", "--timeout", "0.5"]) == 1
    assert time.monotonic() - t0 < 4
    capsys.readouterr()


def test_huge_error_code_is_not_printed(rea, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_MODE", "huge-code")
    assert mt.main(["--rea", rea, "--families", "direct"]) == 1
    err = capsys.readouterr().err
    assert "(code ?)" in err and "999" not in err


def test_error_without_message_never_prints_error_object(rea, monkeypatch, capsys):
    monkeypatch.setenv("FAKE_MODE", "data-error")
    assert mt.main(["--rea", rea, "--families", "direct", "--stderr"]) == 1
    assert "SECRET-DATA" not in capsys.readouterr().err


def test_line_cap_counts_raw_bytes_including_crlf():
    import io
    got = []
    mt._pump(io.BytesIO(b"x" * 100 + b"\r\n"), got.append, 101)  # 102 raw bytes
    assert got[0] is mt._TOO_LONG
    got = []
    mt._pump(io.BytesIO(b"x" * 99 + b"\r\n"), got.append, 101)   # 101 raw bytes
    assert got[0] == (101, "x" * 99 + "\r\n")


def test_huge_finite_timeout_is_capped_not_overflowing(rea, monkeypatch):
    monkeypatch.setenv("FAKE_MODE", "error")
    with pytest.raises(SystemExit) as e:
        mt.main(["--rea", rea, "--families", "direct", "--timeout", "1e100"])
    assert e.value.code == 2  # usage error, above MAX_TIMEOUT
    assert mt.main(["--rea", rea, "--families", "direct", "--timeout", "86400"]) == 1


def test_a_record_is_one_lf_line_counted_at_full_raw_size():
    # MCP stdio is LF-delimited: a bare CR does not split a record or reset its byte count
    import io
    got = []
    mt._pump(io.BytesIO(b'\rloading\r{"a":1}\n'), got.append, 1000)
    assert [t for t in got if t is not None] == [(17, '\rloading\r{"a":1}\n')]


def test_stderr_chunks_keep_utf8_split_across_a_boundary():
    import io
    got = []
    mt._pump(io.BytesIO(b"ab" + "\u00e9".encode() + b"\n"), got.append, 3, False)  # splits the e-acute
    assert "".join(t for t in got if t) == "ab\u00e9\n"


def test_stderr_partial_character_at_eof_is_not_dropped():
    import io
    got = []
    mt._pump(io.BytesIO(b"ab\xc3"), got.append, 4096, False)
    assert "".join(t for t in got if t) == "ab\ufffd"
