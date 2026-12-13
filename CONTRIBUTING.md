# Contributing

Thanks for helping. A few rules keep this small project trustworthy:

1. **Evidence and tests.** Every behaviour change comes with a test that fails before it and
   passes after. A new injection pattern needs the sample text it catches and a check that it
   does not flag ordinary text (see `test_ordinary_text_not_flagged`). Claims in the docs, such
   as tool counts, come from a run you can show.
2. **Run the suite** before you open a pull request: `python -m pytest` (Python 3.9 or newer,
   pytest installed; the fetch tests also want `openssl` and skip without it).
3. **Conventional Commits**: `feat: ...`, `fix(fence): ...`, `docs: ...`, `test: ...`, and so on.
4. **Defensive only.** No offensive capability: nothing that helps a target evade analysis, no
   exploit code, no new ways to reach networks or run commands. The standard library is the only
   runtime dependency; please keep it that way.

Security bypasses: see [SECURITY.md](SECURITY.md).
