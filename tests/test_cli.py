"""Command line: argparse subcommands and the documented exit codes (0 ok, 1 output not written, 2 usage)."""
import subprocess
import sys
from pathlib import Path

import pytest

from rea_shield.__main__ import main

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize("argv", [["--help"], ["fence", "--help"], ["--version"]])
def test_help_and_version_exit_zero(argv, capsys):
    assert main(argv) == 0
    assert capsys.readouterr().out


@pytest.mark.parametrize("argv,msg", [
    ([], "required"),
    (["bogus"], "invalid choice"),
    (["fence", "--nope"], "unrecognized arguments"),
    (["fence", "extra"], "unrecognized arguments"),
    (["fence", "--source"], "expected one argument"),
    (["fence", "--max-kb", "0"], "max-kb"),
    (["fetch", "https://a.example/"], "invalid choice"),  # no fetch in 0.1.0
])
def test_usage_errors_exit_two_with_a_clean_message(argv, msg, capsys):
    assert main(argv) == 2
    err = capsys.readouterr().err
    assert msg in err and "Traceback" not in err


def test_module_entry_point_uses_the_same_exit_codes():
    run = lambda *a: subprocess.run([sys.executable, "-m", "rea_shield", *a], cwd=ROOT,
                                    capture_output=True, text=True, input="")
    assert run("--help").returncode == 0
    bad = run("fence", "--bogus")
    assert bad.returncode == 2 and "unrecognized arguments" in bad.stderr


def test_cli_fence_max_kb(monkeypatch, capsys):
    import io
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(b"y" * 3000)))
    assert main(["fence", "--max-kb", "2"]) == 0
    assert "truncated:showing first 2048 of 3000 bytes" in capsys.readouterr().out


class _HugeStdin:
    """50 MB of input served lazily; records every read size so the test can see buffering."""
    def __init__(self, size=50 * 2**20):
        self.left, self.reads = size, []
        self.buffer = self

    def read(self, n=-1):
        self.reads.append(n)
        if n is None or n < 0:
            n = self.left
        n = min(n, self.left)
        self.left -= n
        return b"z" * n


def test_cli_fence_reads_stdin_in_bounded_pieces(monkeypatch, capsys):
    stdin = _HugeStdin()
    monkeypatch.setattr("sys.stdin", stdin)
    assert main(["fence", "--max-kb", "2"]) == 0
    out = capsys.readouterr().out
    assert "flag: truncated:showing first 2048 of 52428800 bytes" in out
    assert out.count("z") == 2048
    assert all(n is not None and 0 < n <= 65536 for n in stdin.reads)


def test_cli_fence_cut_inside_a_character_drops_only_that_character(monkeypatch, capsys):
    import io
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(b"a" + "\u00e9".encode() * 1024)))
    assert main(["fence", "--max-kb", "1"]) == 0
    out = capsys.readouterr().out
    assert "a" + "\u00e9" * 511 + "\n" in out and "showing first 1024 of 2049 bytes" in out


def test_cli_fence_truncation_notice_counts_raw_input_bytes(monkeypatch, capsys):
    import io
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(b"\xff" * 1500)))
    assert main(["fence", "--max-kb", "1"]) == 0
    out = capsys.readouterr().out
    assert "flag: truncated:showing first 1024 of 1500 bytes" in out
    assert out.count("\ufffd") == 1024


class _FullStdout:
    """stdout whose writes fail, like a closed pipe or a full disk. No fileno, so the
    handler's redirect to /dev/null cannot touch the test runner's real stdout."""
    def __init__(self, exc):
        self.exc = exc
        self.buffer = self

    def write(self, data):
        raise self.exc

    def flush(self):
        pass


@pytest.mark.parametrize("exc", [BrokenPipeError(32, "Broken pipe"), OSError(28, "No space left on device")])
def test_output_write_errors_exit_one_with_a_fixed_message(monkeypatch, capsys, exc):
    import io
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(b"hi")))
    monkeypatch.setattr("sys.stdout", _FullStdout(exc))
    assert main(["fence"]) == 1
    assert capsys.readouterr().err == f"rea-shield: could not write the output: {type(exc).__name__}\n"


class _BrokenStderr(_FullStdout):
    def __init__(self):
        super().__init__(OSError(28, "No space left on device"))


def test_a_failed_stderr_write_after_good_output_still_exits_zero(monkeypatch, capsys):
    import io
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(b"<p>hi</p>")))
    monkeypatch.setattr("sys.stderr", _BrokenStderr())
    assert main(["fence"]) == 0
    assert "<p>hi</p>" in capsys.readouterr().out


def test_stdout_and_stderr_both_failing_exits_one_without_a_traceback(monkeypatch):
    import io
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(b"hi")))
    monkeypatch.setattr("sys.stdout", _FullStdout(BrokenPipeError(32, "Broken pipe")))
    monkeypatch.setattr("sys.stderr", _BrokenStderr())
    assert main(["fence"]) == 1


def test_no_stderr_at_all_writes_nothing_to_stdout(monkeypatch, capsys):
    import io
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(b"hi")))
    monkeypatch.setattr("sys.stderr", None)
    assert main(["fence"]) == 0
    out = capsys.readouterr().out
    assert "hi\n" in out and "rea-shield:" not in out  # the flag count had nowhere to go


def test_closed_stdout_is_exit_one_not_a_silent_success(monkeypatch, capsys):
    import io
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BytesIO(b"hi")))
    monkeypatch.setattr("sys.stdout", None)
    assert main(["fence"]) == 1
    assert capsys.readouterr().err == "rea-shield: could not write the output: OSError\n"


def test_version_exits_one_when_it_cannot_be_written(monkeypatch, capsys):
    monkeypatch.setattr("sys.stdout", _FullStdout(BrokenPipeError(32, "Broken pipe")))
    assert main(["--version"]) == 1
    monkeypatch.setattr("sys.stdout", None)
    assert main(["--version"]) == 1


def test_closed_stdout_stream_object_exits_1(monkeypatch, capsys):
    import io
    from rea_shield import __main__ as m
    closed = io.TextIOWrapper(io.BytesIO()); closed.close()
    monkeypatch.setattr(sys, "stdout", closed)
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(b"hello")))
    assert m.main(["fence"]) == 1
    assert m.main(["--version"]) == 1
