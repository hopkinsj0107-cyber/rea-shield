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
    # Bounded so an isolated source install cannot pick up a brand-new setuptools; the range
    # holds the version the CI lock builds with.
    assert t["build-system"]["requires"] == ["setuptools>=80,<81"]
    lock = (ROOT / "requirements-ci.txt").read_text(encoding="utf-8")
    assert re.search(r"^setuptools==80\.", lock, re.M)
    assert t["tool"]["setuptools"]["packages"] == ["rea_shield"]


def test_project_metadata():
    p = _toml()["project"]
    assert p["license"] == "MIT" and p["license-files"] == ["LICENSE"]
    assert p["authors"] == [{"name": "hopkinsj0107-cyber"}]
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


def test_ci_installs_only_hash_locked_tools():
    ci = (ROOT / ".github" / "workflows" / "test.yml").read_text(encoding="utf-8")
    assert "pip install --require-hashes --only-binary :all: -r requirements-ci.txt" in ci
    assert "--no-build-isolation" in ci  # the build backend comes from the lock, not a fresh resolve
    assert not re.search(r"pip install (?!--require-hashes)", ci.replace('smoke/bin/pip" install', ""))
    lock = (ROOT / "requirements-ci.txt").read_text(encoding="utf-8")
    reqs = re.findall(r"^([A-Za-z0-9_.-]+)==(\S+)", lock, re.M)
    assert ("pytest", "8.4.2") in reqs and ("setuptools", "80.9.0") in reqs
    blocks = re.split(r"\n(?=[A-Za-z])", lock.split("\n", 2)[2])
    assert blocks and all("--hash=sha256:" in b for b in blocks if b.strip())


@pytest.mark.parametrize("doc", ["README.md", ".agents/skills/rea-shield/SKILL.md"])
def test_git_install_lines_are_pinned_to_the_release_tag(doc):
    text = (ROOT / doc).read_text(encoding="utf-8")
    urls = re.findall(r"git\+https://\S+?(?=[`\s])", text)
    assert urls and all(u.endswith("@v" + rea_shield.__version__) for u in urls)
