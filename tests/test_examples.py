"""examples/expected_output.txt is a real run on examples/hostile_strings.txt; keep them in step."""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EX = ROOT / "examples"
TAG = re.compile(r"untrusted-[0-9a-f]{8}")


def test_expected_output_matches_a_fresh_run():
    run = subprocess.run([sys.executable, "-m", "rea_shield", "fence", "--source", "hostile_strings.txt"],
                         cwd=ROOT, input=(EX / "hostile_strings.txt").read_bytes(), capture_output=True)
    assert run.returncode == 0
    want = (EX / "expected_output.txt").read_bytes().decode("utf-8")
    assert TAG.sub("untrusted-ID", run.stdout.decode("utf-8")) == TAG.sub("untrusted-ID", want)
    assert run.stderr.decode() == "rea-shield: %d flags\n" % want.count("\nflag: ")
