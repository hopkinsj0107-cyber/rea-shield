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
  common injection phrases, matched on NFKC text. Flags go inside the fence; stderr gets only a
  count. Input is read as bytes and decoded as UTF-8 with replacement. `--max-kb` caps output.
- `rea-shield fetch`: https-only page fetch that checks and pins every redirect hop, refuses
  private, loopback, link-local, site-local, CGNAT and IPv4-in-IPv6 addresses, and caps size,
  redirects and total time (one 30 s deadline across connect, TLS handshake and every read).
  Output is fenced.
- Exit codes: 0 ok, 1 fetch refused or failed, 2 usage error.
- `SKILL.md` rules for agents analysing untrusted targets.
- `profiles/lean.md` and `tools/measure_tools.py`: REA's tool list cut from 285 tools to 67
  with `REA_MCP_TOOL_FAMILIES=direct,session` (measured on REA 7.1.0).
