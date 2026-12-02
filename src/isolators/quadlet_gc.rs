//! Quadlet orphan reaping: the global gc scan.
//!
//! Scan-and-teardown under the held creation-window lock, with
//! per-target operation-log records. Extracted from `quadlet.rs`
//! (unit mechanics stay there); the public paths are unchanged.

use std::process::Command;

use crate::error::{CistellaError, Result};
use crate::isolators::quadlet::{
    container_exists, quadlet_dir, query_unit_props, systemd_user_available,
    teardown_inner_with_parent,
};
use crate::lock::LockGuard;
use crate::operation_log;
use crate::registry::unit_file_label;
use crate::session::LABEL_ID;

/// Environment variable scoping one gc invocation to a set of
/// sessions: comma-separated session ids. Unset means unscoped
/// (legacy suite-wide behavior); an explicit empty value
/// matches nothing. The operation-log tests scope each gc to
/// their own fixtures; production leaves it unset. Set per
/// child process only, never in shared process state.
pub const GC_SCOPE_ENV: &str = "CISTELLA_GC_SCOPE";

/// Parses a scope variable value into the allowed session set:
/// comma-separated, whitespace-trimmed, empties dropped. `None`
/// (variable absent) means unscoped. An explicit-but-empty value
/// matches nothing — only absence authorizes the legacy sweep,
/// so a blank setting fails safe instead of silently widening.
/// Pure so unit tests pin it without process env.
#[must_use]
pub fn parse_gc_scope(
    value: Option<&str>,
) -> Option<std::collections::HashSet<String>> {
    let value = value?;
    Some(
        value
            .split(',')
            .map(|entry| entry.trim().to_string())
            .filter(|entry| !entry.is_empty())
            .collect(),
    )
}

/// Resolves the scope from the raw process variable: absent
/// means the legacy suite-wide scan; present-but-unreadable
/// (non-Unicode) matches nothing rather than widening. Pure
/// over the `var_os` read so unit tests pin the invalid-input
/// path.
#[must_use]
pub fn scope_from_env(
    value: Option<&std::ffi::OsStr>,
) -> Option<std::collections::HashSet<String>> {
    match value?.to_str() {
        None => Some(std::collections::HashSet::new()),
        Some(text) => parse_gc_scope(Some(text)),
    }
}

/// Whether a resolved session id is visible to this gc run:
/// everything is visible unscoped; scoped runs see only listed
/// sessions. Empty ids never match, so unattributable
/// candidates stay untouched under scope.
#[must_use]
pub fn scope_allows(
    scope: &Option<std::collections::HashSet<String>>,
    sid: &str,
) -> bool {
    match scope {
        None => true,
        Some(allowed) => !sid.is_empty() && allowed.contains(sid),
    }
}

/// Enumerates Quadlet unit candidates from a directory root:
/// candidate names plus whether enumeration was complete.
/// Missing/unreadable roots and entry errors mark the evidence
/// incomplete rather than silently yielding fewer names. Pure
/// over the injected root so unit tests pin it with tempdirs.
pub fn quadlet_unit_candidates(
    dir: Option<&std::path::Path>,
) -> (std::collections::HashSet<String>, bool) {
    let mut names = std::collections::HashSet::new();
    let Some(dir) = dir else {
        // No root to enumerate: not positive absence.
        return (names, true);
    };
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(_) => return (names, true),
    };
    let mut listed = Vec::new();
    let mut incomplete = false;
    for e in entries {
        match e {
            Ok(entry) => listed.push(entry),
            Err(_) => incomplete = true,
        }
    }
    for e in listed {
        let fname = e.file_name().to_string_lossy().to_string();
        if fname.starts_with("cistella-") && fname.ends_with(".container") {
            names.insert(fname.trim_end_matches(".container").to_string());
        }
    }
    (names, incomplete)
}

/// Whether a unit-properties query left manager evidence
/// complete: no unit file or no manager means nothing was
/// attempted (complete by vacuity); otherwise the map must
/// carry an explicit not-found LoadState or adequate observed
/// state (non-blank LoadState plus non-blank ActiveState). A
/// partial or blank reply must never fall through to the
/// classification defaults, which would read a missing
/// ActiveState as inactive. Pure for unit tests.
#[must_use]
pub fn show_evidence_complete(
    unit_file_present: bool,
    systemd_managed: bool,
    props: &Option<std::collections::HashMap<String, String>>,
) -> bool {
    if !unit_file_present || !systemd_managed {
        return true;
    }
    let map = match props.as_ref() {
        None => return false,
        Some(map) => map,
    };
    let load = map.get("LoadState").map(String::as_str).unwrap_or("");
    // Whitespace-only is as meaningless as empty: query_unit_props
    // preserves raw strings, so trim before judging.
    if load.trim().is_empty() {
        return false;
    }
    if load.trim() == "not-found" {
        return true;
    }
    map.get("ActiveState")
        .is_some_and(|active| !active.trim().is_empty())
}
/// Whether a classified candidate may proceed to teardown
/// under scope: the classification must select reaping AND, for
/// scoped runs, the session must be positively identified as a
/// member. Uncertain identities (empty sid) and foreign
/// sessions never reach mutation under scope — an exited
/// container without a label, or an orphan unit with an
/// unreadable id, keeps its legacy record but stays put.
/// Unscoped runs keep legacy behavior. Pure so unit tests pin
/// the classification-to-mutation path without a backend.
#[must_use]
pub fn scope_permits_reap(
    scope: &Option<std::collections::HashSet<String>>,
    sid: &str,
    classification: &CandidateClassification,
) -> bool {
    if !(classification.is_exited_container || classification.is_orphan_unit) {
        return false;
    }
    scope_allows(scope, sid)
}

/// What a mutation-time identity re-read observed on one
/// surface: confirmed absence imposes nothing (the teardown
/// tolerates absence); anything else must name the classified
/// session, or the mutation withholds. Present-but-unreadable
/// and present-without-label are unresolved, never verified
/// absence — the readers below must not normalize them away.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LabelObservation {
    /// Target gone (no file, no such container).
    Absent,
    /// Target present but identity unreadable or unlabeled.
    Unresolved,
    /// Target present with this session label.
    Labeled(String),
}

/// Whether both mutation surfaces are compatible with the
/// classified session: confirmed absence imposes nothing (the
/// teardown tolerates absence); anything present must match.
/// Unresolved or conflicting evidence withholds the mutation —
/// and, via the caller, the dependent sweeps — instead of
/// acting by mutable name. Pure over the observations so unit
/// tests pin the observation-to-decision path, not just option
/// pairs.
#[must_use]
pub fn mutation_identity_verified(
    sid: &str,
    unit: LabelObservation,
    container: LabelObservation,
) -> bool {
    fn compatible(sid: &str, observed: &LabelObservation) -> bool {
        match observed {
            LabelObservation::Absent => true,
            LabelObservation::Unresolved => false,
            LabelObservation::Labeled(label) => label == sid,
        }
    }
    compatible(sid, &unit) && compatible(sid, &container)
}

/// Reads one unit file's session label from an explicit root:
/// `Absent` when the path itself is missing, `Unresolved` when
/// it cannot be a regular readable file with an id (symlink,
/// directory, lookup error, missing or blank label — a
/// dangling link's NotFound is not positive absence),
/// `Labeled` with the read value otherwise. Takes the root so
/// unit tests drive it against tempdirs; production passes the
/// Quadlet directory.
pub fn read_unit_label(dir: &std::path::Path, name: &str) -> LabelObservation {
    use LabelObservation::{Absent, Labeled, Unresolved};
    let path = dir.join(format!("{name}.container"));
    match std::fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Absent;
        },
        Err(_) => return Unresolved,
        Ok(meta) if !meta.is_file() => return Unresolved,
        Ok(_) => {},
    }
    match unit_file_label(&path, LABEL_ID) {
        Ok(Some(label)) if !label.is_empty() => Labeled(label),
        // Vanished between the check and the read: absent now.
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Absent,
        Ok(_) | Err(_) => Unresolved,
    }
}

/// Re-reads the unit file's session label for a mutation
/// target: unresolvable roots never verify. Production passes
/// the Quadlet directory.
fn current_unit_label(name: &str) -> LabelObservation {
    match quadlet_dir() {
        Some(dir) => read_unit_label(&dir, name),
        None => LabelObservation::Unresolved,
    }
}

/// Parses one `inspect --format` label rendering: blank and
/// `<no value>`-style markers mean unreadable, never a label.
/// Pure so unit tests pin the reader half without a backend.
#[must_use]
pub fn parse_inspect_label(stdout: &str) -> Option<String> {
    let label = stdout.trim().to_string();
    if label.is_empty() || label.starts_with('<') {
        None
    } else {
        Some(label)
    }
}

/// Decision half of the container re-read: only exit-1 absence
/// is absence; errors and unreadable labels are unresolved.
/// Pure over the strict existence result plus the parsed label
/// so unit tests pin reader-to-decision behavior.
#[must_use]
pub fn observe_container_label(
    exists: Option<bool>,
    label: Option<String>,
) -> LabelObservation {
    use LabelObservation::{Absent, Labeled, Unresolved};
    match (exists, label) {
        (None, _) => Unresolved,
        (Some(false), _) => Absent,
        (Some(true), Some(label)) => Labeled(label),
        (Some(true), None) => Unresolved,
    }
}

/// Re-reads the live container's session label for a mutation
/// target through the strict existence primitive: only exit 1
/// proves absence; every other unclear path withholds. Never
/// substring-matches stderr.
fn current_container_label(name: &str) -> LabelObservation {
    let exists = container_exists(name).ok();
    let label = if exists == Some(true) {
        let out = match Command::new("podman")
            .args([
                "inspect",
                "--format",
                &format!("{{{{index .Config.Labels \"{LABEL_ID}\"}}}}"),
                name,
            ])
            .output()
        {
            Ok(out) => out,
            Err(_) => return LabelObservation::Unresolved,
        };
        if !out.status.success() {
            return LabelObservation::Unresolved;
        }
        parse_inspect_label(&String::from_utf8_lossy(&out.stdout))
    } else {
        None
    };
    observe_container_label(exists, label)
}

/// Whether this classification leaves liveness uncertain in a
/// way that could belong to a live session: an unresolved
/// identity with no abort behind it. Exited containers are dead
/// by status and aborts precede sweeps regardless, so only the
/// unresolved decision withholds. Podman absence is not unit
/// death — a loaded/active unit with an unreadable id is
/// ambiguous either way. Pure so unit tests pin it through the
/// real classification mapping.
#[must_use]
pub fn unresolved_live_possible(
    classification: &CandidateClassification,
) -> bool {
    classification.decision == "unresolved-no-session"
}

/// GC result.
#[derive(Debug, Clone)]
pub struct GcResult {
    /// Reaped container names plus removed orphaned slice dirs.
    pub reaped: Vec<String>,
}

/// How one candidate's scan ends: keep classifying, or stop the
/// whole scan. The abort variants carry no decision inputs; their
/// receipts still record the observed values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbortKind {
    /// The exists query itself failed: nothing is known.
    QueryFailed,
    /// The container exists but is uninspectable: fail closed.
    FailClosed,
}

/// One candidate's classification: the decision inputs plus the
/// observed values exactly as they go into the receipt. Produced by
/// [`classify_candidate`], the gc's only classification path, so
/// unit tests driving that function pin the production recording.
#[derive(Debug, Clone)]
pub struct CandidateClassification {
    /// Inspect saw an exited container.
    pub is_exited_container: bool,
    /// The unit is absent from podman with an inactive, failed, or
    /// not-found unit behind it.
    pub is_orphan_unit: bool,
    /// Container-exists disposition: `present`, `absent`, or
    /// `query-failed`.
    pub exists: &'static str,
    /// Exists-query failure, if the query failed.
    pub exists_err: Option<String>,
    /// Observed unit ActiveState: never queried, queried but
    /// missing, or observed.
    pub unit_active: operation_log::Observed,
    /// Observed unit LoadState: never queried, queried but missing,
    /// or observed.
    pub unit_load: operation_log::Observed,
    /// Classification decision.
    pub decision: &'static str,
    /// Set on the two paths where the gc stops the whole scan
    /// instead of continuing to the next candidate.
    pub abort: Option<AbortKind>,
}

/// Classifies one gc candidate from its raw observations. Pure: no
/// I/O, no podman, no filesystem — the gc reads everything first
/// and passes it here, then records exactly what comes back.
/// `status` is the inspect status when inspect succeeded; `exists`
/// is the `container exists` result (`Err` carries the query error
/// text); `unit_props` is `Some` only on the path that actually
/// read the unit; `sid` is the session id known so far.
#[must_use]
pub fn classify_candidate(
    status: Option<&str>,
    exists: std::result::Result<bool, String>,
    unit_props: Option<&std::collections::HashMap<String, String>>,
    sid: &str,
) -> CandidateClassification {
    match status {
        Some(status) => {
            let exited = status == "exited";
            CandidateClassification {
                is_exited_container: exited,
                is_orphan_unit: false,
                exists: "present",
                exists_err: None,
                unit_active: operation_log::Observed::NotQueried,
                unit_load: operation_log::Observed::NotQueried,
                decision: if exited {
                    "reap-exited-container"
                } else if sid.is_empty() {
                    "unresolved-no-session"
                } else {
                    "live"
                },
                abort: None,
            }
        },
        None => match exists {
            Err(error) => CandidateClassification {
                is_exited_container: false,
                is_orphan_unit: false,
                exists: "query-failed",
                exists_err: Some(error),
                unit_active: operation_log::Observed::NotQueried,
                unit_load: operation_log::Observed::NotQueried,
                decision: "aborted-query-failed",
                abort: Some(AbortKind::QueryFailed),
            },
            Ok(true) => CandidateClassification {
                is_exited_container: false,
                is_orphan_unit: false,
                exists: "present",
                exists_err: None,
                unit_active: operation_log::Observed::NotQueried,
                unit_load: operation_log::Observed::NotQueried,
                decision: "aborted-fail-closed",
                abort: Some(AbortKind::FailClosed),
            },
            Ok(false) => {
                let mut orphan = false;
                let mut unit_active = operation_log::Observed::NotQueried;
                let mut unit_load = operation_log::Observed::NotQueried;
                if let Some(props) = unit_props {
                    // Recorded exactly as queried: a missing key or
                    // an empty value is Missing, never the decision
                    // default below.
                    unit_active = operation_log::Observed::queried(
                        props.get("ActiveState").map(String::as_str),
                    );
                    unit_load = operation_log::Observed::queried(
                        props.get("LoadState").map(String::as_str),
                    );
                    // The decision keeps its historical decision
                    // defaults; only the record distinguishes missing
                    // from observed.
                    let active = props
                        .get("ActiveState")
                        .cloned()
                        .unwrap_or_else(|| "inactive".to_string());
                    let load = props
                        .get("LoadState")
                        .cloned()
                        .unwrap_or_else(|| "not-found".to_string());
                    if load == "not-found"
                        || active == "inactive"
                        || active == "failed"
                    {
                        orphan = true;
                    }
                }
                CandidateClassification {
                    is_exited_container: false,
                    is_orphan_unit: orphan,
                    exists: "absent",
                    exists_err: None,
                    unit_active,
                    unit_load,
                    decision: if orphan {
                        "reap-orphan-unit"
                    } else if sid.is_empty() {
                        "unresolved-no-session"
                    } else {
                        "live"
                    },
                    abort: None,
                }
            },
        },
    }
}

/// Reaps orphaned cistella units and stray non-systemd containers.
///
/// Under Quadlet `--rm` a stopped/crashed service has no `podman ps` entry,
/// so GC enumerates BOTH `~/.config/containers/systemd/cistella-*.container`
/// files and `podman ps --all` `cistella.id` labels. For each candidate: if
/// `ActiveState` is inactive/failed/not-found the shared teardown runs;
/// active units are left. Holds the creation-window lock around the whole
/// scan-and-teardown so a concurrent `conduct` install is never reaped.
/// Fail-closed on any inspect error.
///
/// # Errors
///
/// Returns `CistellaError::Runtime` if podman list fails; on inspect error
/// returns empty Ok (fail-closed).
pub fn gc_exited() -> Result<GcResult> {
    let _guard = LockGuard::acquire()?;
    gc_exited_locked()
}

/// Lock-held half of `gc_exited` for the creation-window test, which holds
/// the guard to prove a concurrent `gc` reaps nothing.
///
/// Opens the gc operation log; the inner scan classifies and the
/// outer close records success or error, so every exit path leaves
/// an outcome. Logging failures never change the decision.
///
/// # Errors
///
/// Returns `CistellaError::Runtime` if podman list fails.
pub fn gc_exited_locked() -> Result<GcResult> {
    operation_log::scoped("gc", None, gc_exited_locked_inner)
}

/// Lists gc candidates from `program ps --all` (production:
/// `podman`). The program path is a parameter so tests drive the
/// spawn-failure path with a nonexistent executable without any
/// backend: a spawn failure records the abort scan receipt with
/// the actual invocation error before propagating it unchanged,
/// exactly as a spawned-but-failed run does.
///
/// # Errors
///
/// Returns `CistellaError::Runtime` when the listing cannot be
/// spawned or exits nonzero; the abort receipt is recorded first
/// in both cases.
pub fn ps_candidate_names(
    op: &mut Option<operation_log::Operation>,
    program: &str,
) -> Result<std::collections::HashSet<String>> {
    let out = match Command::new(program)
        .args([
            "ps",
            "--all",
            "--filter",
            "label=cistella.id",
            "--format",
            "{{.Names}}",
        ])
        .output()
    {
        Ok(out) => out,
        Err(error) => {
            let detail = format!("podman ps: {error}");
            operation_log::record_gc_scan(op, "aborted-ps-failed", &detail);
            return Err(CistellaError::Runtime(detail));
        },
    };
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        operation_log::record_gc_scan(op, "aborted-ps-failed", &stderr);
        return Err(CistellaError::Runtime(format!("ps failed: {stderr}")));
    }
    let mut candidates = std::collections::HashSet::new();
    for n in String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        candidates.insert(n);
    }
    Ok(candidates)
}

/// Scans and reaps under the held creation lock. Records what the
/// scan observed (never more); any logging failure is silent.
fn gc_exited_locked_inner(
    op: &mut Option<operation_log::Operation>,
) -> Result<GcResult> {
    let mut reaped = Vec::new();
    let systemd = systemd_user_available();
    // Fixture isolation: a scoped run never observes other
    // sessions' candidates at any phase. Unset means the legacy
    // suite-wide scan; an explicit empty or unreadable value
    // matches nothing rather than widening.
    let scope = scope_from_env(std::env::var_os(GC_SCOPE_ENV).as_deref());
    // Enumerate candidates from both sources: unit files + podman ps.
    // Directory or entry read errors are tracked, not swallowed:
    // under scope they withhold dependent sweeps (below) instead
    // of letting an incomplete enumeration read as absence.
    let mut candidates = ps_candidate_names(op, "podman")?;
    let (unit_candidates, unit_dir_incomplete) =
        quadlet_unit_candidates(quadlet_dir().as_deref());
    candidates.extend(unit_candidates);
    // Phase 1: classify every candidate before mutating anything. Any
    // inspect/exists failure aborts here with zero teardowns, so "fail
    // closed on any inspect error" holds regardless of HashSet order.
    // Each entry is (container name, session id, reap-as-orphan-unit). The
    // session id comes from the SAME inspect call as the status (plus the
    // unit file for absent containers): no second inspect whose failure
    // could be silently swallowed.
    let mut to_reap: Vec<(String, String, bool)> = Vec::new();
    // Session ids of units still present after this run (running
    // or otherwise not selected): tmpdir-orphan eligibility skips
    // them. A failed unit scan aborts the whole gc before any
    // mutation (above), so this set never reads failure as
    // absence — failed scan is not "no unit".
    let mut live_sessions: std::collections::HashSet<String> =
        std::collections::HashSet::new();
    // Unresolved candidates: liveness knowledge is incomplete,
    // and the missing id could belong to a live session the
    // sweeps below would then treat as absence. Same for
    // incomplete directory or manager evidence: never default
    // the unknown to reapable or sweepable under scope.
    let mut unresolved_present = false;
    // Incomplete directory or manager evidence: never default
    // the unknown to reapable or sweepable under scope. Seeded
    // from enumeration; the classify loop and phase 2 add more.
    let mut evidence_incomplete = unit_dir_incomplete;
    let mut ordered: Vec<String> = candidates.into_iter().collect();
    ordered.sort();
    for name in ordered {
        let mut unit_file_present = false;
        // Absence primitive is `podman container exists`: exit 0 present,
        // exit 1 absent, anything else a typed error that reaps nothing.
        // A failed `inspect` alone must never read as absence (fail closed).
        let insp = Command::new("podman")
            .args([
                "inspect",
                "--format",
                "{{.State.Status}} {{index .Config.Labels \"cistella.id\"}}",
                &name,
            ])
            .output();
        let (inspected, inspect_err) = match insp {
            Ok(o) if o.status.success() => (
                Some(String::from_utf8_lossy(&o.stdout).trim().to_string()),
                String::new(),
            ),
            Ok(o) => (None, String::from_utf8_lossy(&o.stderr).to_string()),
            Err(e) => (None, e.to_string()),
        };
        // Status and id ride one call: `<status> <id>`, with `<no value>`
        // (whitespace-split) when the container carries no `cistella.id`
        // label. Minted ids never contain whitespace, so parts[1] alone is
        // exact; anything starting with `<` is podman's missing marker.
        let (status, mut sid) = match inspected.as_deref() {
            Some(out) => {
                let parts: Vec<&str> = out.split_whitespace().collect();
                let status = parts.first().unwrap_or(&"").to_string();
                let sid = match parts.get(1) {
                    Some(id) if !id.starts_with('<') => id.to_string(),
                    _ => String::new(),
                };
                (Some(status), sid)
            },
            None => (None, String::new()),
        };
        // Reads for this candidate: the present-container path never
        // queries the unit; the absent-container path reads the unit
        // file (for the session id) and the unit properties only
        // when a unit file exists. Classification itself is the pure
        // `classify_candidate` mapping, recorded exactly as returned.
        let mut unit_props: Option<std::collections::HashMap<String, String>> =
            None;
        let exists_result: std::result::Result<bool, String> = match status
            .as_deref()
        {
            Some(_) => Ok(true),
            None => match container_exists(&name) {
                Ok(present) => {
                    if !present {
                        // Expected absence under Quadlet --rm: a unit file behind
                        // it means orphan candidacy. The session id comes from
                        // the unit file (pure fs read, no podman): the only
                        // source for `--rm`'d orphans.
                        if let Some(dir) = quadlet_dir() {
                            let path = dir.join(format!("{name}.container"));
                            // Legacy presence shape (follow-links; all
                            // errors read as absent) drives
                            // classification exactly as before.
                            let present = path.exists();
                            if scope.is_some() {
                                // A lookup error is not positive
                                // absence even so: distinguish it for
                                // the scoped evidence gate.
                                match std::fs::symlink_metadata(&path) {
                                    Ok(_) => {},
                                    Err(error)
                                        if error.kind()
                                            == std::io::ErrorKind::NotFound =>
                                    {
                                    },
                                    Err(_) => {
                                        evidence_incomplete = true;
                                        continue;
                                    },
                                }
                            }
                            if present {
                                unit_file_present = true;
                                if sid.is_empty() {
                                    sid = unit_file_label(&path, LABEL_ID)
                                        .ok()
                                        .flatten()
                                        .unwrap_or_default();
                                }
                                if systemd {
                                    let service = format!("{name}.service");
                                    unit_props =
                                        Some(query_unit_props(&service));
                                }
                            }
                        }
                    }
                    Ok(present)
                },
                Err(error) => {
                    let classification = classify_candidate(
                        None,
                        Err(error.to_string()),
                        None,
                        &sid,
                    );
                    operation_log::record_gc_classify(
                        op,
                        &operation_log::Classify {
                            name: name.clone(),
                            sid: sid.clone(),
                            inspect_ok: false,
                            inspect_err: inspect_err.clone(),
                            status: None,
                            exists: classification.exists.to_string(),
                            exists_err: classification.exists_err,
                            unit_active: classification.unit_active,
                            unit_load: classification.unit_load,
                            decision: classification.decision.to_string(),
                        },
                    );
                    return Err(error);
                },
            },
        };
        let classification = classify_candidate(
            status.as_deref(),
            exists_result,
            unit_props.as_ref(),
            &sid,
        );
        // Incomplete manager evidence must never default to
        // reapable state: a failed or partial `show` leaves the
        // map without LoadState even though the unit file exists.
        // Scoped runs refuse the candidate outright and withhold
        // dependent sweeps; unscoped runs keep legacy behavior.
        if scope.is_some()
            && !show_evidence_complete(unit_file_present, systemd, &unit_props)
        {
            evidence_incomplete = true;
            continue;
        }
        // Scoped runs skip demonstrably foreign candidates: a
        // resolved session id outside the scope gets no classify
        // record, no reap, no live-set entry. Uncertain identity
        // (empty sid) keeps the legacy fail-closed path below, so
        // an uninspectable present container still aborts the scan
        // instead of vanishing silently.
        if !sid.is_empty() && !scope_allows(&scope, &sid) {
            continue;
        }
        // Unresolved candidates leave liveness knowledge
        // incomplete; the dependent sweeps must not treat that
        // absence as death.
        if unresolved_live_possible(&classification) {
            unresolved_present = true;
        }
        if classification.abort == Some(AbortKind::FailClosed) {
            // Present but uninspectable: a real invocation failure,
            // not Quadlet `--rm` absence. Fail closed, with the
            // receipt written before the abort.
            operation_log::record_gc_classify(
                op,
                &operation_log::Classify {
                    name: name.clone(),
                    sid: sid.clone(),
                    inspect_ok: false,
                    inspect_err: inspect_err.clone(),
                    status: None,
                    exists: classification.exists.to_string(),
                    exists_err: classification.exists_err,
                    unit_active: classification.unit_active,
                    unit_load: classification.unit_load,
                    decision: classification.decision.to_string(),
                },
            );
            return Err(CistellaError::Runtime(format!(
                "podman inspect {name} failed while container exists: {inspect_err}"
            )));
        }
        // Scoped mutation requires positive identity membership:
        // the classification selects reaping AND the session is
        // resolved inside the scope. Uncertain identities keep
        // their legacy record below but never reach teardown, so
        // an exited container without a label, or an orphan unit
        // with an unreadable id, stays put under scope — and the
        // dependent sweeps never treat that unresolved state as
        // absence through the live set (only resolved sessions
        // enter it, in both modes).
        if scope_permits_reap(&scope, &sid, &classification) {
            to_reap.push((
                name.clone(),
                sid.clone(),
                classification.is_orphan_unit,
            ));
        } else if !sid.is_empty() {
            live_sessions.insert(sid.clone());
        }
        operation_log::record_gc_classify(
            op,
            &operation_log::Classify {
                name: name.clone(),
                sid: sid.clone(),
                inspect_ok: inspected.is_some(),
                inspect_err: inspect_err.clone(),
                status: status.clone(),
                exists: classification.exists.to_string(),
                exists_err: classification.exists_err,
                unit_active: classification.unit_active,
                unit_load: classification.unit_load,
                decision: classification.decision.to_string(),
            },
        );
    }
    // Phase 2: teardown only classified orphans. A teardown failure still
    // propagates, but every candidate was classified before the first
    // mutation, so no inspect error can follow a deletion.
    // The gc operation id, borrowed for the child teardown's
    // parent link. Recomputed per iteration because `op` moves
    // across the scoped call boundary below.
    for (name, sid, is_orphan_unit) in to_reap {
        // Mutation-time identity, scoped runs only (legacy
        // unscoped runs keep exact legacy behavior): re-resolve
        // both surfaces and require compatibility with the
        // classified session. A same-name replacement that
        // arrived between classify and mutate — or an
        // unreadable surface — withholds the mutation instead
        // of acting by mutable name, for the unit teardown and
        // the container removal alike. The creation lock is the
        // existing mutual exclusion; this check is consistency,
        // not a sandbox.
        if scope.is_some()
            && !mutation_identity_verified(
                &sid,
                current_unit_label(&name),
                current_container_label(&name),
            )
        {
            operation_log::record_gc_scan(
                op,
                "withheld-identity-changed",
                &format!(
                    "{name} identity unreadable or changed before teardown"
                ),
            );
            evidence_incomplete = true;
            continue;
        }
        if systemd {
            let parent = op.as_ref().map(|op| op.id().to_string());
            teardown_inner_with_parent(&name, &sid, parent.as_deref())?;
        }
        // Try podman rm for stray non-systemd containers; for Quadlet orphans there is no container so this is no-op.
        let rm = Command::new("podman").args(["rm", "-f", &name]).output();
        let rm_ok = matches!(&rm, Ok(output) if output.status.success());
        if rm_ok || is_orphan_unit {
            reaped.push(name.clone());
        }
        operation_log::record_gc_reap(
            op,
            &name,
            &sid,
            is_orphan_unit,
            rm_ok,
            &rm.map(|output| {
                String::from_utf8_lossy(&output.stderr).to_string()
            })
            .unwrap_or_default(),
        );
    }
    // Phase 3: tmpdir orphans attributable to dead sessions. Unit
    // teardowns above converged (any failure propagated instead),
    // so sessions absent from the live set are dead — orphans with
    // live leases or live guest groups still skip inside. Under
    // scope only the run's own sessions are eligible; anything
    // else stays for its owner. When liveness knowledge is
    // incomplete — unresolved identities, incomplete
    // directory/manager evidence, or a mutation withheld on
    // changed identity — the sweeps stand down outright instead
    // of reading that absence as death (unit reaps above already
    // required positive identity, so they are unaffected).
    let sweeps_permitted =
        scope.is_none() || !(unresolved_present || evidence_incomplete);
    if !sweeps_permitted {
        let mut reasons = Vec::new();
        if unresolved_present {
            reasons.push("unresolved session identity");
        }
        if evidence_incomplete {
            reasons.push("incomplete directory/manager evidence");
        }
        operation_log::record_gc_scan(
            op,
            "withheld-uncertain-evidence",
            &format!("dependent sweeps withheld: {}", reasons.join(", ")),
        );
    }
    let tmpdir_reaped = if sweeps_permitted {
        crate::cleanup::reap_tmpdir_orphans_scoped(
            &live_sessions,
            scope.as_ref(),
        )
    } else {
        Vec::new()
    };
    operation_log::record_gc_phase(op, "tmpdir", &tmpdir_reaped);
    reaped.extend(tmpdir_reaped);
    // Phase 3b: attestation orphans (sessions with no live unit:
    // crashed conducts, pre-teardown kills). Same live-set gate,
    // additionally scope-bound like the tmpdir sweep — and
    // likewise withheld on unresolved liveness, so an allowed
    // live session's attestation is never deleted for missing
    // from the incomplete set. Reaped names report alongside
    // containers.
    let attestation_reaped = if sweeps_permitted {
        crate::attestation::reap_orphans_scoped(
            &crate::lock::runtime_base(),
            &live_sessions,
            scope.as_ref(),
        )
    } else {
        Vec::new()
    };
    operation_log::record_gc_phase(op, "attestation", &attestation_reaped);
    reaped.extend(attestation_reaped);
    Ok(GcResult { reaped })
}
