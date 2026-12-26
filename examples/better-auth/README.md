# Better Auth HTTP / SQLite product profile

This example registers a genuine Better Auth **1.7.32** acceptance profile for the existing `direct_pytest` runner. It executes the official npm release using a frozen pnpm lockfile, the official Node HTTP handler, product migrations, normal email verification/sign-in/session resolution, and a real SQLite database. Organization membership is created through the product's invitation endpoints.

The four selectors cover environment readiness, an allowed owner update, a denied default-member update with a database readback, and a denied cross-organization read. They are profile integration controls, with no anomaly selector and no vulnerability claim. Dynamic access control, teams, secondary storage, other database adapters, browser behavior, and production parity are outside this acceptance coverage.

## Build on the operator's Linux Docker host

Use a separate clean reference checkout at `5ee18a9c2e01f481a444436ad7d6eee6181df87a`, corresponding to release 1.7.32. The container runs the published npm package; the clean checkout supplies the registered release-source reference. Check whether a newer stable release or program rule has superseded this version before each session.

Resolve an official Node 26 Bookworm repository digest and set `NODE_PIN` to that immutable reference. Set `DEADLINE` to the explicitly authorized ISO-8601 expiry, `CHECKOUT` to the clean source checkout, and `CONFIG` to the private harness executable configuration. Neither secrets nor private runtime configuration belong in this build context.

```sh
docker build \
  --build-arg NODE_IMAGE="${NODE_PIN:?set an official node@sha256 reference}" \
  --build-arg VDP_DEADLINE_UTC="${DEADLINE:?set the authorized expiry}" \
  --tag better-auth-vdp:1.7.32-local \
  examples/better-auth

IMAGE_ID=$(docker image inspect better-auth-vdp:1.7.32-local --format '{{.Id}}')
```

Dependency acquisition happens during operator-controlled image construction. Test execution uses `--network none`, no published ports, and explicit CPU/memory/time/output limits. The current generic runner starts its entrypoint as UID 0; the fixed `pytest-unprivileged` executable uses `setpriv` to drop to UID/GID 1000, remove bounding capabilities, and enable `no_new_privs` before pytest and Node. The environment test checks the actual UID and loopback-only network interfaces.

The expiry is also baked into the fixture. A later authorization requires a newly built image and a new profile revision/digest; old evidence and images remain historical records.

## Register the exact image and selectors

```sh
P=/src/profile_tests/test_product_profile.py
ctf-mcp-admin --config "${CONFIG:?set the private configuration}" register-vdp-profile \
  --profile-name better-auth-1.7.32 \
  --profile-revision better-auth-1.7.32-node-sqlite-r1 \
  --image-ref "$IMAGE_ID" --image-digest "$IMAGE_ID" \
  --source-commit 5ee18a9c2e01f481a444436ad7d6eee6181df87a \
  --checkout-dir "${CHECKOUT:?set the clean reference checkout}" \
  --network-mode none --runner-mode direct_pytest \
  --pytest-executable /opt/better-auth-profile/pytest-unprivileged \
  --allow-selector "$P::test_environment" \
  --allow-selector "$P::test_owner_update" \
  --allow-selector "$P::test_member_update_denied" \
  --allow-selector "$P::test_cross_org_read_denied" \
  --env-check-selector "$P::test_environment" \
  --positive-selector "$P::test_owner_update" \
  --defense-selector "$P::test_member_update_denied" \
  --defense-selector "$P::test_cross_org_read_denied" \
  --smoke-selector "$P::test_environment" \
  --smoke-selector "$P::test_owner_update" \
  --max-cpus 2 --max-memory-mb 2048 --max-timeout-seconds 180 \
  --max-output-bytes 262144 --expires-at "$DEADLINE" --dry-run
```

Review the dry-run result, repeat without `--dry-run` to register, then use `check-vdp-env --profile-name better-auth-1.7.32`. Create a separately authorized `vdp` run allowing only `vdp.test` / `dynamic`, with network and external submission disabled. Keep existing static-only scopes unchanged.

Through MCP, run `check_environment`, then `run_smoke`, then the registered `run_pytest` selectors. Use current optimistic run revisions and unique request IDs. Supply both the successful smoke and pytest evidence IDs to `run.verify(verifier_id="vdp.product_test")`; pytest evidence alone does not satisfy its smoke gate.

## Evidence and limitations

Cookies, passwords, and issued verification URLs remain in the fixture process. The synthetic mail callback delivers product-issued verification links to the owned fixture; the real verification endpoint processes them. User/role rows are never edited to grant authority. Sanitized results record response statuses, state checks, and server/database cleanup.

The local HTTP transport, ephemeral SQLite database, and synthetic mail delivery are declared setting differences. Do not claim `production_parity_confirmed`. The current generic verifier may also emit historical Celery/async limitations and `setting_diff_audit:legacy_absent`; retain those fields and assess applicability rather than interpreting a passed baseline verifier as complete production verification.

The generic `hypothesis_falsified` verdict for these expected defense controls means only that the listed controls held in this fixture. Build success, smoke success, and profile acceptance are not new vulnerability findings or independent reproductions of a report candidate. Any later security hypothesis needs its own source basis, paired controls, current program eligibility, and authorized selector/profile revision.
