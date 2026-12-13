# Changelog

All notable changes to this project are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [0.1.0] - unreleased

First public release.

### Added

- `rea-shield fence`: wraps target text in a randomly named untrusted fence, strips hidden
  Unicode (every format character, bidi controls, zero-width characters, the tags block,
  variation selectors, Hangul fillers, U+034F, U+2028/U+2029) and terminal escapes, and flags
  common injection phrases, matched on NFKC text. Also strips private-use characters, the
  Mongolian variation selectors and bare carriage returns; an unterminated OSC/DCS escape no
  longer hides the text after it. A run of more than 30 combining marks (UAX #15's stream-safe
  limit, counted after NFKD) is cut to 30 and flagged `combining-overflow`, so Unicode
  normalization stays linear on hostile input. Flags go inside the fence, ended by an `end-of-flags:` line
  carrying the fence's random id, so target text that starts with `flag:` cannot pass as a
  finding; target text imitating `end-of-flags` or a fence id is flagged as `fence-marker`; every
  injection pattern runs in linear time on worst-case input up to the 200 KB cap (tested); stderr gets only a count. Input is read as bytes and decoded as UTF-8 with
  replacement; a cut at `--max-kb` drops only a character it splits. `--max-kb` caps how much
  of stdin is kept (and held in memory), not the output: fence lines, flags and U+FFFD for
  invalid bytes make the output larger. A closed or full stderr never becomes a traceback.
- Exit codes: 0 ok, 1 the output could not be written (closed pipe, full disk), 2 usage error.
  Any other failure, such as an error reading stdin, is a Python traceback (exit code 1).
- `tools/false_alarms.py`: false-alarm count on benign binaries (`strings -n 6`); 4 of 400
  macOS system binaries (1.0%) flagged.
- CI installs pytest and setuptools from a hash-locked `requirements-ci.txt`.
- `SKILL.md` rules for agents analysing untrusted targets.
- `profiles/lean.md` and `tools/measure_tools.py`: REA's tool list cut from 285 tools to 67
  with `REA_MCP_TOOL_FAMILIES=direct,session` (measured on REA 7.1.0).
  `measure_tools.py` checks JSON-RPC ids, version and `nextCursor`, and escapes any text from
  `rea mcp` before logging it. It reads the child as UTF-8 with replacement, caps line size,
  total output, pages and cursor length, refuses a repeated cursor, writes from its own thread
  so a child that stops reading cannot block it past the deadline, and shows rea's own messages
  (its JSON-RPC error text, and the last 20 stderr lines, escaped) only with `--stderr`;
  limits count UTF-8 bytes.
