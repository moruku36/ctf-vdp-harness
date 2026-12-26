# Dependency refresh acceptance — 2026-12-26

## Change

The official default branch and both installed harness checkouts were at `2e95e4dc2b3a7812da5f8980100b7777f1828008` before this change. The framework dependencies were behind the stable releases reported by PyPI on 2026-12-26:

| Dependency | Before | Updated pin |
|---|---|---|
| [FastMCP](https://pypi.org/project/fastmcp/) | 4.1.8 | 4.2.11 |
| [MCP Python SDK](https://pypi.org/project/mcp/) | 2.3.0 | 2.4.1 |
| [Pydantic](https://pypi.org/project/pydantic/) | 2.14.3 | 2.14.4 |

`jsonschema[format-nongpl]==4.26.0` and `pytest==9.2.0` were already current and remain pinned. This records the direct dependencies, not a claim that every optional analysis tool or historical target image is current.

## Candidate validation

A separate Linux virtual environment was installed from the existing source plus these three pin changes. The previous runtime environment, private state, and evidence were retained.

- `pip check`: exit 0, no broken requirements.
- Targeted pytest selection: **15 passed in 4.69 seconds**, exit 0:
  - `tests/unit/test_p0_mcp_diagnostics.py`
  - `tests/unit/test_vdp_cli_extensions.py`
  - `tests/integration/test_pr_a_manual_observation_mcp.py`
  - `tests/integration/test_p6_config_adapter_autowire.py::test_server_env_and_cli_autowire_and_fastmcp_tools_list`
  - `tests/integration/test_p2_static_inspector.py::test_p2_four_operations_end_to_end_via_fastmcp`

The first environment-bootstrap attempt lacked system `ensurepip`. Creating the candidate with `venv --without-pip` and managing it through pip's `--python` option succeeded without an OS package change.

These are synthetic harness compatibility checks. They do not establish a target vulnerability, production parity, or deployment to every connected MCP client. Windows installation and all optional adapters were not revalidated. Refresh the client session and verify the deployed environment separately as described in [Updates and VDP preflight](../docs/update-and-vdp-preflight.md).

## Attribution

Codex assisted with the dependency changes, validation, and maintenance instructions. The implementation commit carries the configured Codex co-author trailer; GitHub account linkage and generated contributor statistics require independent readback after publication.
