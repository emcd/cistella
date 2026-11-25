//! Scoped gc: fixture isolation for shared-HOME suites.
//!
//! The scope allowlist, same-name identity re-verification and
//! sweep-withholding predicates live here, so the gc hub below
//! the line-count gate stays a reviewable scan. Extracted from
//! `quadlet_gc.rs` with no behavior change; the public paths
//! are unchanged.

use std::process::Command;

use super::quadlet::container_exists;
use super::quadlet_gc::CandidateClassification;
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

/// Fresh container state re-inspected at mutation time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FreshContainer {
    /// Strict existence: `None` is unknown, only exit 1 proves
    /// absence.
    pub present: Option<bool>,
    /// Immutable container id when listed.
    pub id: Option<String>,
    /// Backend status when listed.
    pub status: Option<String>,
    /// Session label when readable.
    pub label: Option<String>,
}

/// Re-inspects one container for a scoped mutation: strict
/// existence first, then a single id/status/label inspect.
/// Anything unclear stays unknown — never substring-matched,
/// never defaulted.
pub(crate) fn reinspect_container(name: &str) -> FreshContainer {
    let present = match container_exists(name) {
        Ok(present) => Some(present),
        Err(_) => {
            return FreshContainer {
                present: None,
                id: None,
                status: None,
                label: None,
            };
        },
    };
    if present != Some(true) {
        return FreshContainer {
            present,
            id: None,
            status: None,
            label: None,
        };
    }
    let out = match Command::new("podman")
        .args([
            "inspect",
            "--format",
            &format!(
                "{{{{.Id}} {{.State.Status}} {{index .Config.Labels \"{LABEL_ID}\"}}}}"
            ),
            name,
        ])
        .output()
    {
        Ok(out) if out.status.success() => out,
        _ => {
            return FreshContainer {
                present,
                id: None,
                status: None,
                label: None,
            };
        },
    };
    let (id, status, label) =
        parse_inspect_full(&String::from_utf8_lossy(&out.stdout));
    FreshContainer {
        present,
        id,
        status,
        label,
    }
}

/// How a verified scoped teardown removes the container, if at
/// all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopedRm {
    /// Proven absent: nothing to remove.
    SkipAbsent,
    /// Remove exactly this container id.
    ById(String),
}

/// Whether a scoped mutation target verified end to end:
/// proceed carries the `rm` plan; withhold stops teardown and
/// `rm` alike and withholds dependent sweeps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopedDecision {
    Proceed(ScopedRm),
    Withhold,
}

/// Gates the named teardown before any side effect: the unit
/// surface must name the session (absence is handled by the
/// teardown's own already-absent path; anything unreadable or
/// mismatched withholds), and a fresh container re-inspection
/// must match the classified absence or full id, still exited
/// and labeled. A newly resolved id is never substituted; the
/// teardown and the `rm` that follows it both rest on this one
/// verification. Pure over re-read observations so unit tests
/// pin the observation-to-decision path, including the benign
/// same-label/different-id and absent-to-present cases.
#[must_use]
pub fn decide_scoped_teardown(
    sid: &str,
    classified_absent: bool,
    classified_id: Option<&str>,
    unit: LabelObservation,
    fresh: &FreshContainer,
) -> ScopedDecision {
    use LabelObservation::{Labeled, Unresolved};
    match unit {
        Unresolved => return ScopedDecision::Withhold,
        Labeled(label) if label != sid => return ScopedDecision::Withhold,
        _ => {},
    }
    if classified_absent {
        // Orphan path: the container must still be absent
        // (verified, not assumed). Any arrival withholds —
        // without a classified id nothing can bind it.
        return match fresh.present {
            Some(false) => ScopedDecision::Proceed(ScopedRm::SkipAbsent),
            _ => ScopedDecision::Withhold,
        };
    }
    // Exited path: the same full immutable id, still exited,
    // still labeled for this session.
    let classified = match classified_id {
        Some(id) if is_full_container_id(id) => id,
        _ => return ScopedDecision::Withhold,
    };
    match (&fresh.present, &fresh.id, &fresh.status, &fresh.label) {
        (Some(true), Some(id), Some(status), Some(label))
            if id == classified && label == sid && status == "exited" =>
        {
            ScopedDecision::Proceed(ScopedRm::ById(classified.to_string()))
        },
        _ => ScopedDecision::Withhold,
    }
}

/// Whether a scoped removal outcome leaves absence unconfirmed:
/// a failed `ById` removal proves nothing about the container,
/// so the dependent sweeps withhold. Skip-absent needs no
/// removal and legacy unset runs keep their own behavior —
/// neither withholds here. Pure over the production outcome so
/// unit tests pin it without a backend.
#[must_use]
pub fn failed_scoped_removal_withholds_sweeps(
    rm: Option<&ScopedRm>,
    rm_ok: bool,
) -> bool {
    matches!(rm, Some(ScopedRm::ById(_))) && !rm_ok
}

/// Parses one `inspect --format "{{.Id}} {{.State.Status}}
/// {{index ...}}"` rendering into the immutable container id,
/// the backend status, and the parsed session label. Pure so
/// unit tests pin it without podman.
#[must_use]
pub fn parse_inspect_full(
    stdout: &str,
) -> (Option<String>, Option<String>, Option<String>) {
    let mut parts = stdout.split_whitespace();
    let id = parts
        .next()
        .filter(|s| !s.is_empty() && !s.starts_with('<'));
    let status = parts
        .next()
        .filter(|s| !s.is_empty() && !s.starts_with('<'));
    let label = parts
        .next()
        .filter(|label| !label.is_empty() && !label.starts_with('<'));
    (
        id.map(str::to_string),
        status.map(str::to_string),
        label.map(str::to_string),
    )
}

/// Whether an id is a full immutable container id: 64 hex
/// characters, the form podman always renders for `.Id`.
/// Abbreviated prefixes never qualify as removal targets.
#[must_use]
pub fn is_full_container_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Runs `podman rm -f` against one target and reports the
/// outcome for the receipt.
pub(crate) fn run_rm(target: &str) -> (bool, String) {
    let rm = Command::new("podman").args(["rm", "-f", target]).output();
    let rm_ok = matches!(&rm, Ok(output) if output.status.success());
    let rm_stderr = rm
        .map(|output| String::from_utf8_lossy(&output.stderr).to_string())
        .unwrap_or_default();
    (rm_ok, rm_stderr)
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
