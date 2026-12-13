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

## `direct,session` is not read-only

Smaller is not the same as safe. The `lean` scope still holds tools that change things:

- `capture_process_scenario` runs a caller-chosen command under a PTY with your user's
  permissions. A hostile target that talks the agent into calling it gets code execution.
- Writes to the analysis database: `set_comment`, `set_inline_comment`, `set_address_name`,
  `set_addresses_names`, `set_bookmark`, `unset_bookmark`, `annotate_native_function`,
  `define_native_data_types`.
- Session and file effects: `open_binary`, `open_bundle_resources`, `close_binary`,
  `reset_investigation`, `export_evidence_bundle` (writes a file), `import_evidence_bundle`,
  `record_unknown`, `update_unknown`.

REA 7.1.0 marks only 3 of the 67 `readOnlyHint: true` (`get_evidence_bundle`, `list_unknowns`,
`verify_unknown_resolution`). Keep your client's approval prompts
on for these, and see rule 5 in the skill: no side effects on a target's say-so.

## The 67 tools in `direct,session`

Print them yourself (REA 7.1.0 gave this list):

    python tools/measure_tools.py --names lean

`address_name`, `address_to_file_offset`, `annotate_native_function`, `binary_session`, `build_call_path`, `capture_process_scenario`, `close_binary`, `comment`, `compare_artifacts`, `compare_bundles`, `compare_functions`, `compare_process_captures`, `correlate_static_and_runtime`, `current_address`, `current_document`, `current_procedure`, `define_native_data_types`, `export_evidence_bundle`, `find_changed_behavior`, `get_evidence_bundle`, `get_navigation_context`, `goto_address`, `import_evidence_bundle`, `inline_comment`, `inspect_address_context`, `inspect_native_data_type`, `inspect_native_instruction`, `inspect_native_load_image`, `list_bookmarks`, `list_documents`, `list_names`, `list_procedures`, `list_segments`, `list_strings`, `list_unknowns`, `match_native_functions`, `next_address`, `open_binary`, `open_bundle_resources`, `prev_address`, `procedure_address`, `procedure_assembly`, `procedure_callees`, `procedure_callers`, `procedure_info`, `procedure_pseudo_code`, `procedure_references`, `read_bytes`, `read_function_instructions`, `record_unknown`, `reset_investigation`, `resolve_containing_procedure`, `resolve_native_call_targets`, `search_bytes`, `search_instructions`, `search_procedures`, `search_strings`, `set_address_name`, `set_addresses_names`, `set_bookmark`, `set_comment`, `set_inline_comment`, `unset_bookmark`, `update_unknown`, `verify_reconstruction`, `verify_unknown_resolution`, `xrefs`.

## Not verified

- Which families a given workflow actually needs. The named scopes are a starting guess from
  the family names; a task that needs a tool outside the scope will not see it. Confirm with
  your own targets before relying on a scope.
- Whether `direct,session` is enough for a useful session on its own.
- The real token count in any particular model's tokenizer.
