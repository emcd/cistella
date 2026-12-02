//! Scoped gc: fixture isolation for shared-HOME suites.
//!
//! The scope allowlist, same-name identity re-verification and
//! sweep-withholding predicates live here, so the gc hub below
//! the line-count gate stays a reviewable scan. Extracted from
//! `quadlet_gc.rs` with no behavior change; the public paths
//! are unchanged.

use std::process::Command;

use super::quadlet::{container_exists, quadlet_dir};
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
pub(crate) fn current_unit_label(name: &str) -> LabelObservation {
    match quadlet_dir() {
        Some(dir) => read_unit_label(&dir, name),
        None => LabelObservation::Unresolved,
    }
}

/// Parses one `inspect --format "{{.Id}} {{index ...}}"`
/// rendering into the immutable container id plus the parsed
/// session label. Pure so unit tests pin it without podman.
#[must_use]
pub fn parse_inspect_identity(
    stdout: &str,
) -> (Option<String>, Option<String>) {
    let mut parts = stdout.split_whitespace();
    let id = parts
        .next()
        .filter(|s| !s.is_empty() && !s.starts_with('<'));
    let label = parts
        .next()
        .filter(|label| !label.is_empty() && !label.starts_with('<'));
    (id.map(str::to_string), label.map(str::to_string))
}

/// Immutable-id target for a scoped container removal: absent
/// targets need no `rm`; present targets go by the
/// classify-time id only, and only when a fresh re-inspection
/// shows that same id with the session label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RmPlan {
    /// Proven absent (exit 1): nothing to remove.
    SkipAbsent,
    /// Remove exactly this container id.
    ById(String),
    /// Identity unknown or changed: withhold the removal.
    Withhold,
}

/// Whether an id is a full immutable container id: 64 lowercase
/// hex characters, the form podman always renders for `.Id`.
/// Abbreviated prefixes are never accepted as removal targets.
#[must_use]
pub fn is_full_container_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Pure decision half of scoped container removal: only exit-1
/// absence skips; a present container is removed by the
/// classify-time immutable id and only when a fresh
/// re-inspection shows that same full id with the session
/// label. A newly resolved id is never substituted, and
/// abbreviated ids never qualify. Unit tests pin the matrix
/// without podman.
#[must_use]
pub fn plan_container_removal(
    present: Option<bool>,
    classified_id: Option<&str>,
    fresh_id: Option<&str>,
    label: Option<&str>,
    sid: &str,
) -> RmPlan {
    // Verified absence needs no removal and no identity.
    if present == Some(false) {
        return RmPlan::SkipAbsent;
    }
    // A present target needs the classify-time full id; the
    // fresh re-inspection must show that same id with the
    // session label. Unknown presence withholds.
    let classified = match classified_id {
        Some(id) if is_full_container_id(id) => id,
        _ => return RmPlan::Withhold,
    };
    match (present, fresh_id, label) {
        (Some(true), Some(fresh), Some(found))
            if fresh == classified && found == sid =>
        {
            RmPlan::ById(classified.to_string())
        },
        _ => RmPlan::Withhold,
    }
}

/// Resolves what, if anything, a scoped `rm` may touch:
/// absent targets need no removal; present targets are removed
/// by the classify-time immutable id only when a fresh
/// re-inspection shows that same id with the session label.
/// Never substring-matches diagnostics and never removes by
/// mutable name.
pub(crate) fn resolve_rm_target(
    name: &str,
    sid: &str,
    classified_id: Option<&str>,
) -> RmPlan {
    let present = container_exists(name).ok();
    if present != Some(true) {
        return plan_container_removal(
            present,
            classified_id,
            None,
            None,
            sid,
        );
    }
    let out = match Command::new("podman")
        .args([
            "inspect",
            "--format",
            &format!("{{{{.Id}} {{index .Config.Labels \"{LABEL_ID}\"}}}}"),
            name,
        ])
        .output()
    {
        Ok(out) if out.status.success() => out,
        _ => {
            return plan_container_removal(
                present,
                classified_id,
                None,
                None,
                sid,
            );
        },
    };
    let (id, label) =
        parse_inspect_identity(&String::from_utf8_lossy(&out.stdout));
    plan_container_removal(
        present,
        classified_id,
        id.as_deref(),
        label.as_deref(),
        sid,
    )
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
pub(crate) fn current_container_label(name: &str) -> LabelObservation {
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
