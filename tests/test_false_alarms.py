"""tools/false_alarms.py with a fake `strings`, so no binutils is needed."""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("false_alarms", ROOT / "tools" / "false_alarms.py")
fa = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fa)

FAKE = {"/bin/login-ish": b"usage: act as a login shell\n", "/bin/plain": b"GetProcAddress\n"}


def test_counts_only_binaries_with_an_injection_flag(monkeypatch, capsys):
    monkeypatch.setattr(fa, "strings_of", lambda path, min_len=6: FAKE.get(path))
    assert fa.main(["/bin/login-ish", "/bin/plain", "/bin/unreadable"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0].startswith("binaries=2 ") and "flagged=1 (50.0%)" in out[0]
    assert "not a detection rate" in out[0]
    assert out[1:] == ["1\tinjection:role-reset", "/bin/login-ish", "  injection:role-reset 'act as a login'"]


def test_hidden_character_flags_are_not_false_alarms(monkeypatch):
    monkeypatch.setattr(fa, "strings_of", lambda path, min_len=6: b"zero\xe2\x80\x8bwidth\n")
    assert fa.scan(["/bin/x"]) == (1, 13, {})


def test_nothing_readable_exits_one(monkeypatch, capsys):
    monkeypatch.setattr(fa, "strings_of", lambda path, min_len=6: None)
    assert fa.main(["/bin/x"]) == 1
    assert "no binary could be read" in capsys.readouterr().err


def test_a_path_given_twice_counts_once(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(fa, "strings_of", lambda path, min_len=6: FAKE.get(path))
    (tmp_path / "link").symlink_to("/bin/login-ish")
    assert fa.main(["/bin/login-ish", "/bin/login-ish", str(tmp_path / "link")]) == 0
    assert "binaries=1 " in capsys.readouterr().out


def test_a_failed_read_does_not_hide_a_later_spelling(monkeypatch, capsys):
    # same realpath, but the first spelling fails to read: the second must still count
    calls = iter([None, FAKE["/bin/login-ish"]])
    monkeypatch.setattr(fa, "strings_of", lambda path, min_len=6: next(calls))
    assert fa.main(["/bin/login-ish", "/bin/login-ish"]) == 0
    assert "binaries=1 " in capsys.readouterr().out
