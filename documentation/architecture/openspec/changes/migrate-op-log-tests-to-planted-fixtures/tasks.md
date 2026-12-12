## 1. Retire the unwritable-log test and state the coverage transfer

- [x] 1.1 Delete `gc_with_unwritable_log_root_reaps_identically` (path B: Quasar second opinion 2026-12-12, operator approval 2026-12-12 — plain planted port can pass vacuously in the parallel suite; no port, no new lane member)
- [x] 1.2 State the coverage transfer in the Tier-1 packet: logger-fault contract now covered exclusively by the `stable_orphans` fault arm; parallel gating suite no longer asserts it
- [x] 1.3 Confirm the named control is selected and runs with a real backend where required (isolated roster entry + lane receipts); cite the confirmation in the packet

## 2. Retire the quarantined duplicate and dead helper

- [x] 2.1 Delete `gc_scope_isolates_sibling_fixtures` (contract covered assertion-for-assertion by the planted stable control; Tier-1 retirement approval already held)
- [x] 2.2 Delete `make_orphan` if no test uses it after 1.1 and 2.1 (confirm zero callers; compiler check)
- [x] 2.3 Keep `gc_operation_log_reconstructs_reap` untouched as the single real-conduct lifecycle case (no hardened waits per Tier-1)

## 3. Sync the quarantine roster and prove it

- [x] 3.1 Remove the sibling-fixtures name from `quarantined` in test-exclusions.toml (one line; the unwritable test is gating, so no quarantined entry exists for it; tier unchanged for the remaining stop test)
- [x] 3.2 Re-run roster proofs: `--self-test`, full accounting (expect quarantined=1, gating-live=90, isolated-live=1, ordinary-preserved=895), both workflow identity checks
- [x] 3.3 Run the commit-hook suite (fmt, clippy, ordinary tier) green on the change

## 4. Review and land

- [x] 4.1 Send the Tier-1 packet (retirement delta per test, coverage-transfer statement, control-selection confirmation, roster proofs, Quasar second-opinion + operator retirement approval citations, explicit exception request for the no-delta validation finding per operator test-change rule)
- [ ] 4.2 Address findings with fixups held unsquashed; autosquash only on final approval
