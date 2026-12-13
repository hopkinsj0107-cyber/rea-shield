"""Packaging metadata: the things a fresh `pip install` and PyPI-style tooling rely on."""
import re
from pathlib import Path

import pytest

import rea_shield

ROOT = Path(__file__).resolve().parent.parent
PYPROJECT = (ROOT / "pyproject.toml").read_text(encoding="utf-8")


def _toml():
    tomllib = pytest.importorskip("tomllib")  # Python 3.11+
    return tomllib.loads(PYPROJECT)


def test_version_matches_pyproject():
    m = re.search(r'^version\s*=\s*"([^"]+)"', PYPROJECT, re.M)
    assert m and rea_shield.__version__ == m.group(1) == "0.1.0"


def test_build_system_and_explicit_package_list():
    t = _toml()
    assert t["build-system"]["build-backend"] == "setuptools.build_meta"
    assert any(r.replace(" ", "").startswith("setuptools>=77") for r in t["build-system"]["requires"])
    assert t["tool"]["setuptools"]["packages"] == ["rea_shield"]


def test_project_metadata():
    p = _toml()["project"]
    assert p["license"] == "MIT" and p["license-files"] == ["LICENSE"]
    assert p["authors"] == [{"name": "Josh Hopkins"}]
    assert p["readme"] == "README.md" and p["requires-python"] == ">=3.9"
    assert not any(c.startswith("License ::") for c in p["classifiers"])  # PEP 639 forbids both
    assert "Programming Language :: Python :: 3.9" in p["classifiers"]
    assert all(u.startswith("https://github.com/hopkinsj0107-cyber/rea-shield") for u in p["urls"].values())
    assert p["scripts"] == {"rea-shield": "rea_shield.__main__:main"}


def test_python_sources_are_ascii_so_no_hidden_characters_hide_in_them():
    # Test inputs spell invisible characters as escapes; examples/hostile_strings.txt is the one
    # file that holds them literally, on purpose.
    bad = [f"{p.relative_to(ROOT)}:{n}" for d in ("rea_shield", "tests", "tools")
           for p in sorted((ROOT / d).glob("*.py"))
           for n, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1) if not line.isascii()]
    assert bad == []
