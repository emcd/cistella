# Design: migrate op-log tests to planted fixtures

## Context

`tests/integration/operation_log.rs` has four live tests. One (`gc_scope_isolates_stable_orphans`)
already uses `plant_orphan`: a never-started Quadlet unit carrying the session label, reloaded so the
manager reports it inactive — no conduct, no container, no startup race, removable only by the gc under
test. The other three build orphans through a live conduct (`spawn_conduct` → `wait_active` → kill →
reap → external stop). The planted pattern is proven: the stable control runs seat-exclusive in the
isolated lane, green. Stakeholders: Tier-1 (test-change review), Quasar (fragility consult already
complete — plant-over-conduct is the directed shape), operator (fewer deterministic tests preferred).

## Goals / Non-Goals

Goals: the sibling-scoping and logger-fault contracts stay covered in the exclusive lane with identical
expectations; the only conduct-based op-log test left is the one whose contract needs a real conduct;
flake surface (socket, startup, kill timing) removed with the two retirements; quarantine roster synced
(one line removed). Non-goals: no product behavior change; no new test coverage beyond current assertions
(logger-fault leaves the parallel gating suite by design — stated transfer); no CI workflow
changes; no spec changes.

## Decisions

1. **Keep `gc_operation_log_reconstructs_reap` on conduct.** It is the only test whose contract includes
   real orphan formation (kill semantics, `--rm` container loss, external-stop convergence) feeding the
   gc→receipt chain. Alternative (plant everything): rejected — then no test would exercise formation,
   and a formation regression would go uncovered.
2. **Retire `gc_scope_isolates_sibling_fixtures` instead of planting it.** Its contract (sibling-scope
   isolation) is asserted assertion-for-assertion by the planted stable control. Planting it would create
   a second planted copy of the same contract — coverage-neutral duplication. Alternative (plant it):
   rejected as duplication; the quarantine row for the retired name is superseded by this change and the
   roster line is removed with it.
3. **Retire `gc_with_unwritable_log_root_reaps_identically` instead of porting it (Quasar second opinion
   2026-12-12, operator approval 2026-12-12).** A plain planted port in the parallel gating suite can pass
   vacuously: the fixture is reapable by unscoped peer gc under the same HOME before the scoped child
   runs, and exit-0 + absent-source then prove nothing about the logger-fault gc (Tier-1 hold, confirmed
   by Quasar against the scoping code). The logger-fault contract is covered by the existing exclusive
   fault arm of the stable control (same child, own planted orphan, blocker file, exit 0, fault in
   stderr, removes own fixture, leaves the other). The isolated-lane-port alternative adds lane membership
   plus seat-exclusive runtime for a duplicate — rejected per operator preference and Quasar advice.
   Stated cost: the parallel gating suite no longer asserts logger-fault behavior; that coverage lives in
   the exclusive lane. Alternative (keep conduct): rejected — preserves the startup/kill flake.
4. **Roster sync inside the same change.** Only the sibling-fixtures name leaves `quarantined`
   (quarantined 2→1; the unwritable test is currently gating, so its removal moves gating-live 91→90).
   Proofs (self-test, accounting, workflow identity) re-run at implementation. No tier change for the
   remaining stop-test entry. No new lane members, no new instrumentation, and no
   lock-across-gc (removals need no fixture discipline; the keeper already drops the lock before gc).
5. **No spec deltas.** Test-only change; product requirements untouched. The no-delta validation finding is
   carried as an explicit exception request in the Tier-1 re-request (operator: no OpenSpec deltas for
   test changes).

## Risks / Trade-offs

- [Planted orphan misses a real-formation edge the retired tests accidentally covered] → Mitigation: the
  retained conduct test (`reconstructs_reap`) is exactly the formation cover; its assertions are unchanged.
- [Blocker-file setup for the unwritable case differs subtly from the current file-as-XDG_STATE_HOME
  trick] → Retired as a risk with the test (path B): no port, no parity to verify. The exclusive fault
  arm carries the contract; its setup is already proven by the green lane.
- [`make_orphan` becomes dead code] → Mitigation: delete it in the same change if unused (file-local
  helper, no other callers); compiler warns if missed.

## Migration Plan

Single test-only commit: retire both conduct duplicates + `make_orphan` if unused, sync the one roster
line, re-run roster proofs + commit-hook suite. Review as a Tier-1 packet (test change in the live
suite). Rollback: revert the commit — roster and tests return atomically.

## Open Questions

- None blocking. For reviewers: should the retained conduct keeper gain any hardened waits while it is
  the last formation cover? Left to the Tier-1 packet, default no.
