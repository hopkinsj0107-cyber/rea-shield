"""The CI workflow must be valid YAML; GitHub rejects it before any job runs, with no test failing.

A plain (unquoted, single-line) scalar may not contain ": " or end in ":", or YAML reads a mapping.
This catches that without a YAML dependency; multi-line commands belong in a `|` block.
"""
import re
from pathlib import Path

WORKFLOWS = sorted((Path(__file__).resolve().parent.parent / ".github" / "workflows").glob("*.yml"))


def test_there_is_a_workflow():
    assert WORKFLOWS


def test_no_plain_scalar_holds_a_colon_space():
    bad = []
    for wf in WORKFLOWS:
        for n, line in enumerate(wf.read_text(encoding="utf-8").splitlines(), 1):
            m = re.match(r"\s*(?:- )?[\w-]+: (.+)$", line)
            if not m:
                continue
            value = m.group(1).split(" #")[0].rstrip()
            if value[:1] in "\"'|>[{&*!" or not value:
                continue
            if ": " in value or value.endswith(":"):
                bad.append(f"{wf.name}:{n}: {line.strip()}")
    assert not bad, "quote these or use a | block:\n" + "\n".join(bad)
