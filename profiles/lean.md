# Lean profile: a smaller REA tool list

REA already has the mechanism, so this profile is configuration only and adds no code.
Checked against REA 7.1.0 (installed locally; `rea mcp doctor` reports 285 tools).

## Mechanism

`REA_MCP_TOOL_FAMILIES` is a comma-separated list of tool family ids. The server then
advertises only tools in those families. Valid ids (from the package's own validation):
`direct, enhanced, native, artifact, managed, firmware, uefi, android, pcap, flutter, frida,
apktool, jeb, adb, browser, electron, javascript-runtime, application, session`.
An unknown id is rejected at startup. Unset means all tools. It is set in the MCP server's
environment, for example in the client's MCP config:

    "env": { "REA_MCP_TOOL_FAMILIES": "direct,session" }

A second setting, `REA_MCP_TOOL_CATALOG_PROFILE=hot-cold`, also exists. It needs a client that
refreshes its tool list on `notifications/tools/list_changed`, and it is not measured here.

## Measurement

`python tools/measure_tools.py` starts the local `rea mcp` over stdio, sends `tools/list`, and
sizes the result. Tokens are estimated as bytes / 4 (no tokenizer is bundled), so use the
ratios rather than the absolute numbers. Run on 2026-12-12, REA 7.1.0:

| scope | families | tools | bytes | est. tokens |
|---|---|---|---|---|
| full | all | 285 | 463,606 | ~115,900 |
| lean | direct,session | 67 | 86,336 | ~21,600 |
| lean-web | direct,session,browser,javascript-runtime | 81 | 118,061 | ~29,500 |
| native-only | direct,native,session | 117 | 165,901 | ~41,500 |

`lean` is about 81% smaller than the full list.

## Not verified

- Which families a given workflow actually needs. The named scopes are a starting guess from
  the family names; a task that needs a tool outside the scope will not see it. Confirm with
  your own targets before relying on a scope.
- Whether `direct,session` is enough for a useful session on its own.
- The real token count in any particular model's tokenizer.
