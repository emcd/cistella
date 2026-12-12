## Why

Conduct-based operation-log tests couple GC and receipt assertions to a full conduct lifecycle (agent socket, manager startup, kill timing, external stop). The planted-orphan pattern (never-started unit, reloaded inactive, removable only by the gc under test) already covers the sibling-scoping and logger-fault contracts deterministically in the isolated exclusive control with a green lane. Retiring the two conduct duplicates keeps every product guarantee covered — scoping and fault behavior in the exclusive lane, real orphan formation in the one retained conduct test — while deleting the flake surface: fewer deterministic tests over many flaky ones, per standing operator preference. (Attribution note: prior seat-weather reds have multiple candidate mechanisms, not all established; this change removes flake surface without claiming a single root cause. Only the unwritable retirement shrinks the gating set (gating-live 91→90); the sibling retirement shrinks the informational roster (quarantined 2→1).)

## What Changes

- Retire `gc_with_unwritable_log_root_reaps_identically` (Quasar second opinion 2026-12-12, Tier-1 hold): a plain planted port in the parallel gating suite can pass vacuously — the fixture is reapable by unscoped peer gc under the same HOME before the scoped child runs, and exit-0 + absent-source then prove nothing about the logger-fault gc. No port, no new lane member, no new instrumentation. Coverage transfer (stated explicitly): the logger-fault contract is covered by the existing exclusive `gc_scope_isolates_stable_orphans` fault arm (same child, own planted orphan, blocker file, exit 0, fault in stderr, removes own fixture, leaves the other); the parallel gating suite no longer asserts logger-fault behavior.
- Retire `gc_scope_isolates_sibling_fixtures` (currently quarantined): it duplicates the planted stable control's scoping contract assertion-for-assertion. Removal includes dropping its name from the quarantine roster (roster returns to the single renamed stop test).
- Keep `gc_operation_log_reconstructs_reap` as the single real-conduct lifecycle case: it alone exercises the end-to-end orphan→gc→receipt path including kill semantics and external-stop convergence.
- Delete `make_orphan` if no test uses it after the retirements (confirm zero callers; compiler check).

## Capabilities

### New Capabilities

None — test-only change; no product capabilities are introduced.

### Modified Capabilities

None — no product requirement changes. GC, scoping, receipt, and teardown semantics are unchanged; the two retired gating assertions move to (or remain in) the exclusive lane, and the parallel gating suite no longer asserts sibling-scoping or logger-fault behavior (stated coverage transfer, Tier-1 accepted).

## Impact

- `tests/integration/operation_log.rs` only (two test retirements; no product code).
- `.auxiliary/configuration/cistella/test-exclusions.toml`: retire the sibling-fixtures line from `quarantined` (tier unchanged for the remaining stop test; roster proofs re-run at implementation).
- CI: the isolated lane keeps its stable control unchanged; the gating live-minus-roster selection shrinks by the retired unwritable test only (gating-live 91→90; sibling was already quarantined out). No workflow file changes (filters derive from the roster).
