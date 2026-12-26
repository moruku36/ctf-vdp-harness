# Better Auth profile acceptance — 2026-12-27

## Pins and isolation

- Product: official npm Better Auth 1.7.32, frozen existing pnpm lockfile.
- Clean reference source: `5ee18a9c2e01f481a444436ad7d6eee6181df87a`.
- Node base: `node@sha256:46b1474ea201f33d5e7e48161021d9951de265d886ec0e638ebfb430ac3e84be`.
- Accepted image: `sha256:ec4a8b444c264523dd71e06a59860c894c071a47b93e825f009f527649c38809`.
- Profile: `better-auth-1.7.32`, revision `better-auth-1.7.32-node-sqlite-r1`, `direct_pytest`, network `none`, no published ports, 2 CPUs / 2048 MiB / 180-second action cap.
- Authorization and fixture expiry: 2026-12-26T23:00:00Z. Rebuild and reauthorize for a later work window.

The container executes the official release package. The pinned clean source checkout is a separate release reference. This acceptance does not establish a rebuild of the entire monorepo from source.

## Actual harness results

Profile dry-run, registration, and environment checks succeeded. A dedicated bounded product run left the earlier static-only scope unchanged.

1. `run_pytest`: four collected, four passed, exit 0; approximately 11.8 seconds. The environment selector and three genuine HTTP/SQLite scenarios passed.
2. The first independent verification failed because only pytest evidence was supplied and the mandatory smoke receipt was absent. That failed verification remains part of the history.
3. `run_smoke`: two collected, two passed, exit 0; approximately 4.1 seconds.
4. Independent `vdp.product_test` verification using both actual receipts passed, with evidence integrity, source/image pin, smoke, and positive baseline checks.

Each of the three main scenarios performed 18 genuine product HTTP requests using verified synthetic accounts. Allowed owner writes persisted, denied member writes left the protected row unchanged, and another organization's authenticated owner could not read the private organization. The other organization's row remained unchanged. All three scenarios recorded UID 1000 and confirmed HTTP server closure, database closure, and deletion of the temporary database directory. Harness evidence confirmed external egress blocked, zero published ports, and container/process cleanup.

The additional smoke repeats an acceptance positive control to satisfy the verifier's required receipt; it is not a second independent reproduction of a vulnerability.

## Interpretation

This validates the [profile and its stated normal controls](../examples/better-auth/README.md). There is no anomaly selector and no new vulnerability/report candidate. The generic verdict `hypothesis_falsified` is interpreted only within these acceptance conditions.

Declared differences include loopback HTTP, ephemeral SQLite, and synthetic delivery of genuine verification URLs. No production-parity claim was made. The verifier retained `setting_diff_audit:legacy_absent` and its historical Celery/async limitation; those are not proof that this Node fixture runs Celery. Dynamic roles, teams, other adapters, distributed state, browser transport behavior, and new security hypotheses remain untested by this acceptance.
