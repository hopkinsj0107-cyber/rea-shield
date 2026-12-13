<p align="center"><img src="assets/banner.svg" alt="rea-shield: target text with a hidden instruction is fenced as untrusted data; lean profile cuts 285 tools (~116k tokens) to 67 (~22k)" width="100%"></p>

# rea-shield

Defensive helpers for people who run [REA](https://github.com/morluto/rea) (reverse engineer
anything) with an AI agent. Targets can contain text written to steer the agent. rea-shield
helps the agent treat that text as data. It is defensive only: it adds no analysis capability
and does not help anything evade analysis.

Status: v0.1, small and unproven against real hostile samples. Pattern matching catches common
phrasings, not all. Flags are hints; no flag does not mean safe.

## What is here

- `.agents/skills/rea-shield/SKILL.md`: the rules an agent follows (target text is data, fence it,
  report instructions found in it, take no side effects on a target's say-so).
- `rea_shield/fence.py`: wraps text in a randomly named untrusted fence, strips hidden Unicode
  (bidi controls, zero-width characters, the tags block, variation selectors) and terminal
  escapes, and flags common injection phrases. Standard library only.
- `rea_shield/fetch.py`: https-only page fetch that checks every redirect hop, resolves DNS once
  and connects to the checked address, refuses private, loopback, link-local, CGNAT and
  IPv4-in-IPv6 ranges, and caps size, redirects and time.
- `profiles/lean.md` and `tools/measure_tools.py`: how to shrink REA's tool list with
  `REA_MCP_TOOL_FAMILIES`, with measured sizes (285 tools about 116k estimated tokens, down to
  67 tools about 22k for `direct,session`).

## Use

    python -I -m rea_shield fence --source strings < extracted.txt
    python -I -m rea_shield fetch https://example.com/page

To install the skill, copy `.agents/skills/rea-shield` into the skills directory your agent reads.

## Tests

    python -m pytest

Python 3.9 or newer and pytest. The fetch tests use a local TLS server and `openssl`; no network.

## Limits

- The fence and flags reduce risk; they do not remove it. A skilled attacker can word an
  injection that no list catches.
- The lean profile scopes were not tested against real workflows.
- Token numbers are estimates (bytes / 4).

## License

MIT. Copyright Josh Hopkins. The fetch code is adapted from the author's own earlier tool.
