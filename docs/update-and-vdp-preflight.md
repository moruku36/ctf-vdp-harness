# Updates and VDP preflight

Check versions and harness readiness at the start of each VDP work session. Run maintenance on the operator host; do not enable guest Internet access to check for updates.

## Version checks

1. Compare the installed harness commit with the official repository's default branch or a newer stable release, if one exists. Record the check time, upstream commit, installed commit, and dirty working-tree state. Do not reset local changes or overwrite previous evidence.
2. Compare the exact dependency pins in `pyproject.toml` and the installed environment with current stable PyPI releases. Check dependencies actually used by the selected adapters as well. An unreachable registry means freshness is unverified.
3. Check the selected target's official stable release and current program scope, exclusions, and AI conditions. Preserve old pinned fixtures and evidence; use a separate versioned fixture for a newer target. Do not test an unsupported or ineligible target merely to exercise the harness.

## Staged updates

Keep the previous environment and configuration available for rollback. Update explicit pins in a separate candidate environment, run `pip check`, and run the MCP, configuration, static-inspection, and evidence-provenance checks affected by the changed dependencies. Check only relevant adapters; dependency maintenance does not authorize a new target scan or product test.

After validation, deploy the reviewed commit and candidate environment. Preserve the existing private database, vault, keys, scopes, and closed runs. Refresh the MCP client session when server dependencies or tool schemas change, and confirm the new connection. Record staged validation and deployed/live validation separately.

## Harness use for each VDP session

- Use `run.describe` to inspect the appropriate run's scope, expiry, state, budget, active actions, and supported target profiles before work. A closed historical run is not a current product-testing environment.
- Use a new bounded run when the date, target, or authorization changes. Start with static-only, network-disabled scope. Add only the specifically authorized operations required by a documented hypothesis.
- Keep the target commit, scanner/service image digests, paired allow/deny matrix, known-issue checks, test-versus-production setting differences, and private evidence references with the run.
- Use harness product tests only when a genuine registered target profile and the required isolation are available. Record outside-harness observations as manual provenance, with unknown conditions stated explicitly. Do not invent successful controls, cleanup, container digests, or harness verification for source-only work.
- If the harness is unavailable or lacks the required target adapter, record the reason and the narrower work actually performed. Do not claim that an availability check or a synthetic smoke check is a vulnerability finding.
- Respect the session deadline. At shutdown, inspect only actions started by that session, collect cleanup evidence, and close the appropriate run. No automatic external vulnerability submission is authorized by this workflow.
