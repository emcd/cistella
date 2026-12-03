//! Gc scope contract: parsing plus the visibility predicate.
//!
//! Backend-free pins for `CISTELLA_GC_SCOPE`: unset and blank
//! mean the legacy suite-wide scan, entries are trimmed with
//! empties dropped, and scoped runs observe only listed
//! sessions (empty ids never match). The full cross-test
//! isolation is demonstrated live; these tests pin the parsing
//! and predicate the live suite relies on.

use std::collections::{HashMap, HashSet};

use cistella::attestation::{Attestation, Incarnation};
use cistella::isolators::quadlet_gc::classify_candidate;
use cistella::isolators::quadlet_gc_scope::{
    FreshContainer, GC_SCOPE_ENV, LabelObservation, ScopedDecision, ScopedRm,
    decide_scoped_teardown, failed_scoped_removal_withholds_sweeps,
    is_full_container_id, parse_gc_scope, parse_inspect_full,
    quadlet_unit_candidates, read_unit_label, scope_allows, scope_from_env,
    scope_permits_reap, show_evidence_complete, unresolved_live_possible,
};

fn set(names: &[&str]) -> HashSet<String> {
    names.iter().map(|name| name.to_string()).collect()
}

#[test]
fn scope_env_name_is_stable() {
    // The child-process contract: helpers and gc agree on one
    // variable name, pinned here so a rename breaks loudly.
    assert_eq!(GC_SCOPE_ENV, "CISTELLA_GC_SCOPE");
}

#[test]
fn unset_scope_means_unscoped() {
    assert_eq!(parse_gc_scope(None), None);
    assert_eq!(scope_from_env(None), None);
}

#[test]
fn blank_explicit_scope_matches_nothing() {
    // Only absence authorizes the legacy sweep: an explicit
    // blank (or comma-only) setting matches nothing instead of
    // silently widening, so a misconfigured gc reaps nothing.
    for value in ["", "   ", ",,", " , , "] {
        assert_eq!(
            parse_gc_scope(Some(value)),
            Some(HashSet::new()),
            "blank scope must match nothing: {value:?}"
        );
        assert!(!scope_allows(&parse_gc_scope(Some(value)), "aaa"));
    }
    assert_eq!(scope_from_env(Some("".as_ref())), Some(HashSet::new()));
}

#[test]
fn unreadable_scope_matches_nothing() {
    // Non-Unicode variable bytes cannot name sessions; match
    // nothing rather than widen to the legacy sweep.
    use std::os::unix::ffi::OsStrExt;
    let raw = std::ffi::OsStr::from_bytes(b"\xff\xfe");
    assert_eq!(scope_from_env(Some(raw)), Some(HashSet::new()));
}

#[test]
fn scope_entries_trim_with_empties_dropped() {
    assert_eq!(
        parse_gc_scope(Some("  aaa, ,bbb ,,  ccc ")),
        Some(set(&["aaa", "bbb", "ccc"]))
    );
}

#[test]
fn single_entry_scope_parses() {
    assert_eq!(parse_gc_scope(Some("aaa")), Some(set(&["aaa"])));
}

#[test]
fn unscoped_sees_everything_including_empty() {
    assert!(scope_allows(&None, "aaa"));
    assert!(scope_allows(&None, ""));
}

#[test]
fn scoped_sees_only_listed_sessions() {
    let scope = parse_gc_scope(Some("aaa, bbb"));
    assert!(scope_allows(&scope, "aaa"));
    assert!(scope_allows(&scope, "bbb"));
    assert!(!scope_allows(&scope, "ccc"));
}

#[test]
fn empty_session_id_never_matches_scope() {
    // Unattributable candidates (no inspect id, no unit label)
    // stay untouched under scope: the run cannot prove they
    // are its own fixtures.
    let scope = parse_gc_scope(Some("aaa"));
    assert!(!scope_allows(&scope, ""));
    assert!(!scope_allows(&Some(HashSet::new()), "aaa"));
}

/// Inactive-unit property map: the orphan path with a readable
/// unit behind an absent container.
fn inactive_unit() -> HashMap<String, String> {
    let mut props = HashMap::new();
    props.insert("ActiveState".to_string(), "inactive".to_string());
    props.insert("LoadState".to_string(), "loaded".to_string());
    props
}

#[test]
fn scoped_reap_requires_resolved_member_identity() {
    let scope = parse_gc_scope(Some("aaa"));
    // In-scope resolved orphan reaps.
    let own =
        classify_candidate(None, Ok(false), Some(&inactive_unit()), "aaa");
    assert!(own.is_orphan_unit);
    assert!(scope_permits_reap(&scope, "aaa", &own));
    // Foreign resolved orphan never reaches mutation.
    let foreign =
        classify_candidate(None, Ok(false), Some(&inactive_unit()), "bbb");
    assert!(foreign.is_orphan_unit);
    assert!(!scope_permits_reap(&scope, "bbb", &foreign));
    // Exited container without a label: reap decision, empty
    // identity — stays put under scope despite the decision.
    let unlabeled = classify_candidate(Some("exited"), Ok(true), None, "");
    assert!(unlabeled.is_exited_container);
    assert!(!scope_permits_reap(&scope, "", &unlabeled));
    // Orphan unit with an unreadable id: same bar.
    let unreadable =
        classify_candidate(None, Ok(false), Some(&inactive_unit()), "");
    assert!(unreadable.is_orphan_unit);
    assert!(!scope_permits_reap(&scope, "", &unreadable));
    // Non-reap decisions never reach mutation either way.
    let live = classify_candidate(Some("running"), Ok(true), None, "aaa");
    assert!(!live.is_exited_container && !live.is_orphan_unit);
    assert!(!scope_permits_reap(&scope, "aaa", &live));
}

#[test]
fn unscoped_reap_keeps_legacy_behavior() {
    // Unscoped runs mutate exactly on the classification
    // decision, including unattributed identities.
    let exited = classify_candidate(Some("exited"), Ok(true), None, "");
    assert!(scope_permits_reap(&None, "", &exited));
    let orphan =
        classify_candidate(None, Ok(false), Some(&inactive_unit()), "");
    assert!(scope_permits_reap(&None, "", &orphan));
    let live = classify_candidate(Some("running"), Ok(true), None, "");
    assert!(!scope_permits_reap(&None, "", &live));
}

#[test]
fn empty_scope_set_reaps_nothing() {
    // Explicit-but-empty scope matches nothing, including on
    // the mutation path.
    let scope = Some(HashSet::new());
    let orphan =
        classify_candidate(None, Ok(false), Some(&inactive_unit()), "aaa");
    assert!(!scope_permits_reap(&scope, "aaa", &orphan));
}

#[test]
fn unresolved_withholds_dependent_sweeps() {
    // Running container without a resolved identity: liveness
    // uncertain, sweeps must stand down.
    let unknown_live = classify_candidate(Some("running"), Ok(true), None, "");
    assert_eq!(unknown_live.decision, "unresolved-no-session");
    assert!(unresolved_live_possible(&unknown_live));
    // Loaded/active unit behind an absent container with an
    // unreadable id: ambiguous either way (podman absence is
    // not unit death), sweeps must stand down.
    let mut active = HashMap::new();
    active.insert("ActiveState".to_string(), "active".to_string());
    active.insert("LoadState".to_string(), "loaded".to_string());
    let ambiguous = classify_candidate(None, Ok(false), Some(&active), "");
    assert_eq!(ambiguous.decision, "unresolved-no-session");
    assert!(unresolved_live_possible(&ambiguous));
    // Fully vanished backend still withholds: no abort behind
    // it, so the rule stays one shape (unresolved withholds).
    let absent_unknown = classify_candidate(None, Ok(false), None, "");
    assert!(unresolved_live_possible(&absent_unknown));
    // Exited containers are dead by status: sweeps unaffected.
    let exited = classify_candidate(Some("exited"), Ok(true), None, "");
    assert!(!unresolved_live_possible(&exited));
    // Resolved sessions are known, not uncertain.
    let live = classify_candidate(Some("running"), Ok(true), None, "aaa");
    assert!(!unresolved_live_possible(&live));
    let orphan =
        classify_candidate(None, Ok(false), Some(&inactive_unit()), "aaa");
    assert!(!unresolved_live_possible(&orphan));
    // Fail-closed aborts precede sweeps regardless.
    let failed = classify_candidate(None, Ok(true), None, "");
    assert!(!unresolved_live_possible(&failed));
}

#[test]
fn scoped_sweep_retains_out_of_scope_attestations() {
    fn sample(session: &str) -> Attestation {
        Attestation {
            session_id: session.to_string(),
            container_name: format!("cistella-{session}"),
            attempt_key: "key-1".to_string(),
            argv: vec!["sleep".to_string(), "infinity".to_string()],
            execution_handle: "exec-1".to_string(),
            incarnation: Some(Incarnation {
                container_id: "deadbeef".to_string(),
                started_at: "2026-10-20T00:00:00Z".to_string(),
            }),
        }
    }
    let dir = tempfile::tempdir().expect("tmpdir");
    let base = dir.path();
    let kept = sample("scopekept01");
    let out = sample("scopeout02");
    cistella::attestation::publish(base, &kept).expect("publish kept");
    cistella::attestation::publish(base, &out).expect("publish out");
    // Neither session is live; the scope names only the kept
    // one. The in-scope orphan reaps; the out-of-scope
    // attestation is retained despite missing from the live
    // set — the sweep never observes it.
    let scope = parse_gc_scope(Some("scopekept01"));
    let reaped = cistella::attestation::reap_orphans_scoped(
        base,
        &std::collections::HashSet::new(),
        scope.as_ref(),
    );
    assert_eq!(reaped.len(), 1, "exactly the in-scope orphan reaps");
    assert!(
        reaped[0].contains("scopekept01"),
        "reaped name attributes the in-scope session: {reaped:?}"
    );
    let retained = cistella::attestation::read(base, "scopeout02")
        .expect("read")
        .expect("out-of-scope attestation survives");
    assert_eq!(retained, out);
}

#[test]
fn incomplete_show_never_defaults_to_reapable() {
    use std::collections::HashMap;
    let mut full = HashMap::new();
    full.insert("LoadState".to_string(), "inactive".to_string());
    full.insert("ActiveState".to_string(), "inactive".to_string());
    // Loaded plus active: adequate observed state.
    assert!(show_evidence_complete(true, true, &Some(full)));
    // Explicit not-found is adequate on its own: absence proof
    // needs no ActiveState.
    let mut gone = HashMap::new();
    gone.insert("LoadState".to_string(), "not-found".to_string());
    assert!(show_evidence_complete(true, true, &Some(gone)));
    // Loaded without ActiveState would default to inactive and
    // reap: incomplete, never assumed.
    let mut partial = HashMap::new();
    partial.insert("LoadState".to_string(), "loaded".to_string());
    assert!(!show_evidence_complete(true, true, &Some(partial)));
    // Blank values are not observations: a blank LoadState or a
    // blank ActiveState with a loaded unit never counts.
    let mut blank_load = HashMap::new();
    blank_load.insert("LoadState".to_string(), String::new());
    blank_load.insert("ActiveState".to_string(), "inactive".to_string());
    assert!(!show_evidence_complete(true, true, &Some(blank_load)));
    let mut blank_active = HashMap::new();
    blank_active.insert("LoadState".to_string(), "loaded".to_string());
    blank_active.insert("ActiveState".to_string(), String::new());
    assert!(!show_evidence_complete(true, true, &Some(blank_active)));
    // Whitespace-only values are as meaningless as empty ones:
    // the query preserves raw strings.
    let mut space_load = HashMap::new();
    space_load.insert("LoadState".to_string(), "   ".to_string());
    space_load.insert("ActiveState".to_string(), "inactive".to_string());
    assert!(!show_evidence_complete(true, true, &Some(space_load)));
    // Failed or empty show despite the unit file: incomplete.
    assert!(!show_evidence_complete(true, true, &Some(HashMap::new())));
    assert!(!show_evidence_complete(true, true, &None));
    // Nothing attempted: complete by vacuity.
    assert!(show_evidence_complete(false, true, &None));
    assert!(show_evidence_complete(true, false, &None));
    assert!(show_evidence_complete(false, false, &None));
}

#[test]
fn incomplete_enumeration_marks_evidence() {
    // Missing root reads as incomplete, not empty-and-fine.
    let (names, incomplete) = quadlet_unit_candidates(Some(
        std::path::Path::new("/definitely/not/here/cistella-test"),
    ));
    assert!(names.is_empty());
    assert!(incomplete, "missing dir must flag incomplete");
    // Unresolvable root cannot enumerate at all: incomplete.
    let (names, incomplete) = quadlet_unit_candidates(None);
    assert!(names.is_empty());
    assert!(incomplete, "unresolvable root must flag incomplete");
    // Populated root: cistella units listed, others skipped,
    // evidence complete.
    let dir = tempfile::tempdir().expect("tmpdir");
    std::fs::write(dir.path().join("cistella-aaa.container"), "[Unit]\n")
        .expect("plant unit");
    std::fs::write(dir.path().join("other.txt"), "junk").expect("plant");
    std::fs::write(dir.path().join("cistella-noext"), "junk").expect("plant");
    let (names, incomplete) = quadlet_unit_candidates(Some(dir.path()));
    assert!(!incomplete, "readable dir is complete");
    assert_eq!(
        names,
        std::collections::HashSet::from(["cistella-aaa".to_string()])
    );
}
#[test]
fn unit_reader_distinguishes_absence_from_unresolved() {
    use LabelObservation::{Absent, Labeled, Unresolved};
    let dir = tempfile::tempdir().expect("tmpdir");
    // Missing path is positive absence.
    assert!(matches!(
        read_unit_label(dir.path(), "cistella-gone"),
        Absent
    ));
    // Labeled file reads through.
    std::fs::write(
        dir.path().join("cistella-aaa.container"),
        "[Unit]\n[Container]\nLabel=cistella.id=aaa\n",
    )
    .expect("plant unit");
    assert!(matches!(
        read_unit_label(dir.path(), "cistella-aaa"),
        Labeled(label) if label == "aaa"
    ));
    // Present but unlabeled file is unresolved, never absence.
    std::fs::write(
        dir.path().join("cistella-bbb.container"),
        "[Unit]\n[Container]\nImage=example\n",
    )
    .expect("plant unit");
    assert!(matches!(
        read_unit_label(dir.path(), "cistella-bbb"),
        Unresolved
    ));
    // Dangling symlink: the link exists but the unit does not —
    // NotFound on read is not proof the path itself is missing.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        symlink(
            dir.path().join("nowhere-target"),
            dir.path().join("cistella-dangle.container"),
        )
        .expect("plant link");
        assert!(matches!(
            read_unit_label(dir.path(), "cistella-dangle"),
            Unresolved
        ));
    }
    // Non-file at the unit path is anomalous, not absent.
    std::fs::create_dir(dir.path().join("cistella-dir.container"))
        .expect("plant dir");
    assert!(matches!(
        read_unit_label(dir.path(), "cistella-dir"),
        Unresolved
    ));
}

#[test]
fn inspect_full_parses_id_status_and_label() {
    // Full rendering: all three fields.
    let (id, status, label) = parse_inspect_full(
        "deadbeefcafef00ddeadbeefcafef00ddeadbeefcafef00ddeadbeefcafef00d running aaa\n",
    );
    assert_eq!(
        id.as_deref(),
        Some(
            "deadbeefcafef00ddeadbeefcafef00ddeadbeefcafef00ddeadbeefcafef00d"
        )
    );
    assert_eq!(status.as_deref(), Some("running"));
    assert_eq!(label.as_deref(), Some("aaa"));
    // Missing label marker parses to no label, id and status intact.
    let (id, status, label) =
        parse_inspect_full("deadbeef01 exited <no value>\n");
    assert_eq!(id.as_deref(), Some("deadbeef01"));
    assert_eq!(status.as_deref(), Some("exited"));
    assert_eq!(label, None);
    // Empty rendering parses to nothing.
    let (id, status, label) = parse_inspect_full("\n");
    assert_eq!(id, None);
    assert_eq!(status, None);
    assert_eq!(label, None);
    // Empty id never verifies: no immutable target.
    let (id, status, label) = parse_inspect_full("  \n");
    assert_eq!(id, None);
    assert_eq!(status, None);
    assert_eq!(label, None);
}

#[test]
fn full_container_id_requires_64_hex() {
    assert!(is_full_container_id(&"ab".repeat(32)));
    assert!(is_full_container_id(&"AB".repeat(32)));
    assert!(!is_full_container_id("deadbeef01"));
    assert!(!is_full_container_id(""));
    assert!(!is_full_container_id(&"zz".repeat(32)));
    assert!(!is_full_container_id(&"ab".repeat(33)));
}

#[test]
fn scoped_teardown_binds_verified_identity_only() {
    use LabelObservation::{Absent, Labeled, Unresolved};
    let full_a =
        "deadbeefcafef00ddeadbeefcafef00ddeadbeefcafef00ddeadbeefcafef00d";
    let full_b =
        "feedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedfacefeedface";
    let labeled_a = Labeled("aaa".to_string());
    let present_a = FreshContainer {
        present: Some(true),
        id: Some(full_a.to_string()),
        status: Some("exited".to_string()),
        label: Some("aaa".to_string()),
    };
    let absent = FreshContainer {
        present: Some(false),
        id: None,
        status: None,
        label: None,
    };
    // Orphan path: verified absence proceeds without an id.
    assert_eq!(
        decide_scoped_teardown("aaa", true, None, Absent, &absent),
        ScopedDecision::Proceed(ScopedRm::SkipAbsent)
    );
    assert_eq!(
        decide_scoped_teardown("aaa", true, None, labeled_a.clone(), &absent),
        ScopedDecision::Proceed(ScopedRm::SkipAbsent)
    );
    // Absent-to-present arrival: without a classified id
    // nothing binds the newcomer — withhold, do not reap.
    let arrived = FreshContainer {
        present: Some(true),
        id: Some(full_a.to_string()),
        status: Some("created".to_string()),
        label: Some("aaa".to_string()),
    };
    assert_eq!(
        decide_scoped_teardown("aaa", true, None, Absent, &arrived),
        ScopedDecision::Withhold
    );
    // Unknown presence withholds even with a classified id.
    let unknown = FreshContainer {
        present: None,
        id: None,
        status: None,
        label: None,
    };
    assert_eq!(
        decide_scoped_teardown(
            "aaa",
            false,
            Some(full_a),
            labeled_a.clone(),
            &unknown
        ),
        ScopedDecision::Withhold
    );
    // Exited path: the same full id, still exited, still
    // labeled — proceeds by that id.
    assert_eq!(
        decide_scoped_teardown(
            "aaa",
            false,
            Some(full_a),
            labeled_a.clone(),
            &present_a
        ),
        ScopedDecision::Proceed(ScopedRm::ById(full_a.to_string()))
    );
    // Benign same-label replacement: same label, different
    // full id — withhold, never substitute the new id.
    let replaced = FreshContainer {
        present: Some(true),
        id: Some(full_b.to_string()),
        status: Some("exited".to_string()),
        label: Some("aaa".to_string()),
    };
    assert_eq!(
        decide_scoped_teardown(
            "aaa",
            false,
            Some(full_a),
            labeled_a.clone(),
            &replaced
        ),
        ScopedDecision::Withhold
    );
    // Abbreviated ids never qualify, even matching.
    let short = FreshContainer {
        present: Some(true),
        id: Some("deadbeef01".to_string()),
        status: Some("exited".to_string()),
        label: Some("aaa".to_string()),
    };
    assert_eq!(
        decide_scoped_teardown(
            "aaa",
            false,
            Some("deadbeef01"),
            labeled_a.clone(),
            &short
        ),
        ScopedDecision::Withhold
    );
    // Present but relabeled, or no longer exited: withhold.
    let relabeled = FreshContainer {
        present: Some(true),
        id: Some(full_a.to_string()),
        status: Some("exited".to_string()),
        label: Some("bbb".to_string()),
    };
    assert_eq!(
        decide_scoped_teardown(
            "aaa",
            false,
            Some(full_a),
            labeled_a.clone(),
            &relabeled
        ),
        ScopedDecision::Withhold
    );
    let restarted = FreshContainer {
        present: Some(true),
        id: Some(full_a.to_string()),
        status: Some("running".to_string()),
        label: Some("aaa".to_string()),
    };
    assert_eq!(
        decide_scoped_teardown(
            "aaa",
            false,
            Some(full_a),
            labeled_a.clone(),
            &restarted
        ),
        ScopedDecision::Withhold
    );
    // Unreadable or mismatched unit withholds everything,
    // including the otherwise-proven orphan path.
    assert_eq!(
        decide_scoped_teardown("aaa", true, None, Unresolved, &absent),
        ScopedDecision::Withhold
    );
    assert_eq!(
        decide_scoped_teardown(
            "aaa",
            false,
            Some(full_a),
            Labeled("bbb".to_string()),
            &present_a
        ),
        ScopedDecision::Withhold
    );
    // Present container, missing classified id, no label to
    // bind: withhold.
    assert_eq!(
        decide_scoped_teardown("aaa", false, None, labeled_a, &present_a),
        ScopedDecision::Withhold
    );
}

#[test]
fn failed_scoped_byid_removal_withholds_sweeps() {
    let full_a =
        "deadbeefcafef00ddeadbeefcafef00ddeadbeefcafef00ddeadbeefcafef00d";
    let by_id = ScopedRm::ById(full_a.to_string());
    // Production outcome: a failed scoped `ById` removal leaves
    // absence unconfirmed, so the dependent sweeps withhold.
    assert!(failed_scoped_removal_withholds_sweeps(Some(&by_id), false));
    // A confirmed removal withholds nothing.
    assert!(!failed_scoped_removal_withholds_sweeps(Some(&by_id), true));
    // Skip-absent needs no removal: its `rm_ok=false` is the
    // proven-absent path, never a failure.
    assert!(!failed_scoped_removal_withholds_sweeps(
        Some(&ScopedRm::SkipAbsent),
        false
    ));
    // Legacy unset runs keep their own behavior: no sweep
    // withholding from this helper either way.
    assert!(!failed_scoped_removal_withholds_sweeps(None, false));
    assert!(!failed_scoped_removal_withholds_sweeps(None, true));
}
