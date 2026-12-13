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
  longer hides the text after it. Flags go inside the fence, ended by an `end-of-flags:` line
  carrying the fence's random id, so target text that starts with `flag:` cannot pass as a
  finding; target text imitating `end-of-flags` or a fence id is flagged as `fence-marker`; every
  injection pattern runs in linear time on worst-case input up to the 200 KB cap (tested); stderr gets only a count. Input is read as bytes and decoded as UTF-8 with
  replacement; a cut at `--max-kb` drops only a character it splits. `--max-kb` caps both
  output and how much of stdin is held in memory. A closed or full stderr never becomes a
  traceback.
- `rea-shield fetch`: https-only page fetch that checks and pins every redirect hop, refuses
  any host with a non-public address, using an explicit IANA special-purpose list that behaves
  the same on every supported Python (IPv6 only inside 2000::/3; mapped, NAT64, 6to4 and Teredo
  refused), and caps size, redirects and total time (one 30 s deadline across each DNS lookup,
  connect, TLS handshake and every read). Python's http.client frames the body; before it
  reads, ambiguous framing is refused (Transfer-Encoding with Content-Length, any coding but
  `chunked`, a bad or repeated Content-Length), and a short body or a TLS stream cut without
  close_notify is "incomplete response". Content-Type must be one well-formed field, parsed
  with plain string splits (no regex), not prefix-matched. Error messages are fixed text,
  and the source label is the origin only (scheme://host[:port]), so no path or query token
  can leak. Output is fenced.
- Exit codes: 0 ok, 1 fetch refused or failed (any failure) or the output could not be
  written (closed pipe, full disk), 2 usage error.
- CI installs pytest and setuptools from a hash-locked `requirements-ci.txt`.
- `SKILL.md` rules for agents analysing untrusted targets.
- `profiles/lean.md` and `tools/measure_tools.py`: REA's tool list cut from 285 tools to 67
  with `REA_MCP_TOOL_FAMILIES=direct,session` (measured on REA 7.1.0).
  `measure_tools.py` checks JSON-RPC ids, version and `nextCursor`, and escapes any text from
  `rea mcp` before logging it.
