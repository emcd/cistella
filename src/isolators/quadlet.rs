//! Quadlet unit mechanics for the Podman isolator.
//!
//! Unit-content generation, install/start/stop/remove
//! handling, shared teardown, GC, and journal logs. The trait impl in
//! [`super::podman`] drives these; the `runtime` module re-exports
//! the unchanged paths.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;
use std::time::Duration;

use crate::error::{CistellaError, Result};
use crate::lock::LockGuard;
use crate::operation_log;
use crate::session::{
    LABEL_COMMAND, LABEL_DIRECTORY, LABEL_ID, LABEL_IDENTITY, LABEL_IMAGE,
    LABEL_LANDLOCK, LABEL_PROFILE, LABEL_PROFILE_DIGEST,
    LABEL_RECONCILIATION_KEY, Session, command_label, ensure_minted_id,
    ensure_no_injection, ensure_session_field, validate_generic_label,
};

/// Quotes a value for a Quadlet `Label=` or `Environment=` directive.
///
/// Wraps in double quotes and escapes `%` as `%%` plus `"`/`\` with a
/// backslash. Quadlet unquotes these directives when parsing the unit and
/// re-quotes for the generated `ExecStart`, and systemd expands `%`
/// specifiers (`%h`, `%o`, ...) at start time — so a bare `%h` in argv
/// arrives as `/home/me` unless doubled (verified live: unit
/// `...%h...` yields podman-side `/home/me`).
///
/// `Image=`, `Volume=`, and `Tmpfs=` must stay RAW (see `escape_percent`):
/// Quadlet escapes those for `ExecStart` itself (verified against
/// generated units), so quoting them double-escapes — a quoted `Image=`
/// fails with `invalid reference format` and a quoted `Volume=` keeps
/// literal quotes in the mount.
#[must_use]
pub fn quote_systemd(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '%' => out.push_str("%%"),
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            },
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Escapes `%` as `%%` for RAW directives (`Image=`, `Volume=`, `Tmpfs=`).
///
/// These values pass through Quadlet to `ExecStart` unquoted, where
/// systemd would otherwise expand `%` specifiers at start time (a host
/// path like `/tmp/100%hoff` would mount the expanded path). Doubling is
/// honored there (verified live: `Volume=/tmp/pct100%%:...` mounts
/// `/tmp/pct100%`), while wrapping or backslash-escaping breaks them.
#[must_use]
pub fn escape_percent(value: &str) -> String {
    value.replace('%', "%%")
}

/// Reverses `quote_systemd` when reading unit files back.
///
/// Parses one `"..."` string with `%%`/`\"`/`\\` escapes and stops at the
/// closing quote; anything else is returned as-is (tolerating unquoted
/// values).
#[must_use]
pub fn unquote_systemd(value: &str) -> String {
    if !value.starts_with('"') {
        return value.to_string();
    }
    let mut out = String::new();
    let mut chars = value[1..].chars();
    loop {
        match chars.next() {
            None => break,
            Some('%') => match chars.next() {
                // `%%` is a literal percent; a bare `%` followed by anything
                // else only occurs in unquoted legacy values, keep both chars.
                Some('%') => out.push('%'),
                Some(c) => {
                    out.push('%');
                    out.push(c);
                },
                None => out.push('%'),
            },
            Some('\\') => match chars.next() {
                None => out.push('\\'),
                Some(c) => out.push(c),
            },
            Some('"') => break,
            Some(c) => out.push(c),
        }
    }
    out
}

/// Whether an image reference is fully qualified: its first
/// path component names a registry (contains `.` or `:`) or is
/// `localhost`. Short names depend on unqualified-search
/// configuration that varies by seat and silently change
/// meaning; the generated unit must pin exactly what conduct
/// resolved, so short names are refused at conduct time rather
/// than failing as unresolvable ExecStarts after a reboot.
#[must_use]
pub fn is_fully_qualified_image(image: &str) -> bool {
    match image.split_once('/') {
        Some((host, _)) => {
            host == "localhost" || host.contains('.') || host.contains(':')
        },
        None => false,
    }
}

/// Resolves an image tag or digest to the digest recorded in `cistella.image`.
///
/// A reference already containing `@` is used as-is when present locally;
/// a tag is resolved via `podman image inspect`. Nothing is pulled: a tag
/// that does not resolve locally is a typed refusal naming the image.
/// Short (unqualified) names are refused before any backend call:
/// they resolve against seat-varying search configuration, so
/// accepting one bakes an ambiguous reference into the unit.
///
/// # Errors
///
/// Returns `CistellaError::Runtime` when the image is not present locally.
pub fn resolve_image_digest(image: &str) -> Result<String> {
    ensure_no_injection(image, "image")?;
    if !is_fully_qualified_image(image) {
        return Err(CistellaError::Runtime(format!(
            "image {image} is not fully qualified: use a localhost/ or \
             registry-qualified reference"
        )));
    }
    let exists = Command::new("podman")
        .args(["image", "exists", image])
        .output()
        .map_err(|e| {
            CistellaError::Runtime(format!("podman image exists: {e}"))
        })?;
    if !exists.status.success() {
        return Err(CistellaError::Runtime(format!(
            "image {image} not present locally: pull it, or run check"
        )));
    }
    if image.contains('@') {
        return Ok(image.to_string());
    }
    let out = Command::new("podman")
        .args(["image", "inspect", "--format", "{{.Digest}}", image])
        .output()
        .map_err(|e| {
            CistellaError::Runtime(format!("podman image inspect: {e}"))
        })?;
    if !out.status.success() {
        return Err(CistellaError::Runtime(format!(
            "image {image} not present locally: pull it, or run check"
        )));
    }
    let digest = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if digest.is_empty() || digest.contains('\n') {
        return Err(CistellaError::Runtime(format!(
            "image {image} has no digest: pull it, or run check"
        )));
    }
    Ok(format!("{image}@{digest}"))
}

/// Generates a Quadlet `.container` unit for the session.
///
/// The unit uses systemd to own the container, not `podman run --rm`.
/// Removal is `teardown`'s job. All interpolated values are validated to
/// prevent Quadlet directive injection (`\n`/`\r`/`\0` rejected).
/// The reconciliation key (when present) is baked in as a
/// `cistella.reconciliation-key` label BEFORE install, so a crash
/// between install and handle registration still leaves a durable
/// key→resource binding a replacement peer can scan for.
///
/// Quadlet manpage: `Container` section with `Image`, `ContainerName`,
/// `Label`, `Volume`, `Environment`, `UserNS`, `RunInit`.
///
/// # Errors
///
/// Returns `CistellaError::Runtime` if any interpolated value is invalid.
pub fn generate_quadlet_unit(
    session: &Session,
    volumes: &[String],
    env_extra: &[String],
    generic_labels: &[(String, String)],
    reconciliation_key: Option<&str>,
    landlock_hooked: bool,
) -> Result<String> {
    ensure_minted_id(&session.id)?;
    ensure_session_field(&session.profile, "profile")?;
    ensure_session_field(&session.identity, "identity")?;
    ensure_no_injection(&session.directory, "directory")?;
    if !session.directory.starts_with('/') {
        return Err(CistellaError::Runtime(
            "directory must be absolute".to_string(),
        ));
    }
    ensure_no_injection(&session.profile_digest, "profile-digest")?;
    ensure_no_injection(&session.image, "image")?;
    let command = command_label(&session.command);
    ensure_no_injection(&command, "command")?;
    for (key, value) in generic_labels {
        validate_generic_label(key, value).map_err(CistellaError::Runtime)?;
    }
    let container_home =
        crate::mount::canonicalize_container_target(&session.container_home);
    // Env keys are [A-Z_][A-Z0-9_]*, values newline-free.
    for e in env_extra {
        ensure_no_injection(e, "env")?;
        if let Some((k, _)) = e.split_once('=')
            && (k.is_empty()
                || !k
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_uppercase() || c == '_')
                || !k.chars().all(|c| {
                    c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'
                }))
        {
            return Err(CistellaError::Runtime(format!(
                "env key must match [A-Z_][A-Z0-9_]*: {k}"
            )));
        }
    }
    for v in volumes {
        ensure_no_injection(v, "volume")?;
        // Volumes must not contain '=' which would inject Quadlet directives; host:container:mode has no '='.
        if v.contains('=') {
            return Err(CistellaError::Runtime(format!(
                "volume must not contain '=': {v}"
            )));
        }
    }
    let mut out = String::new();
    out.push_str("[Unit]\n");
    out.push_str(&format!("Description=Cistella session {}\n", session.id));
    out.push_str("After=network-online.target\n");
    // Bound crash-looping at the unit: a bad image or config
    // must fail into the failed state, never pin the manager
    // with unbounded restarts. Healthy sessions never restart
    // (clean stop exits 143, tolerated below), so five crashes
    // in five minutes already means the seat needs attention,
    // not another retry storm.
    out.push_str("StartLimitIntervalSec=300\nStartLimitBurst=5\n\n");
    out.push_str("[Container]\n");
    // Image stays raw (but %-escaped): Quadlet escapes it for ExecStart
    // itself and a quoted Image fails with `invalid reference format`
    // (verified live).
    out.push_str(&format!("Image={}\n", escape_percent(&session.image)));
    out.push_str(&format!("ContainerName={}\n", session.container_name()));
    out.push_str("UserNS=keep-id\n");
    // Podman's minimal init as PID 1 via the declarative key (observed
    // as `podman-init`): forwards SIGTERM to
    // `sleep infinity` (bare PID 1 ignores it by default disposition,
    // stalling stop for the full StopTimeout before the SIGKILL fallback)
    // and reaps zombies. Validated against this fleet's Quadlet
    // (podman 4.9.3): the generator accepts `RunInit`, PID 1 arrives as
    // `podman-init`, stop completes in ~0.25 s.
    out.push_str("RunInit=true\n");
    // Generic labels first, driver-owned `cistella.*` last as defense in
    // depth: only the driver emits the reserved prefix.
    for (key, value) in generic_labels {
        out.push_str(&format!("Label={key}={}\n", quote_systemd(value)));
    }
    out.push_str(&format!(
        "Label={}={}\n",
        LABEL_ID,
        quote_systemd(&session.id)
    ));
    out.push_str(&format!(
        "Label={}={}\n",
        LABEL_DIRECTORY,
        quote_systemd(&session.directory)
    ));
    out.push_str(&format!(
        "Label={}={}\n",
        LABEL_PROFILE,
        quote_systemd(&session.profile)
    ));
    out.push_str(&format!(
        "Label={}={}\n",
        LABEL_PROFILE_DIGEST,
        quote_systemd(&session.profile_digest)
    ));
    out.push_str(&format!(
        "Label={}={}\n",
        LABEL_IDENTITY,
        quote_systemd(&session.identity)
    ));
    out.push_str(&format!(
        "Label={}={}\n",
        LABEL_COMMAND,
        quote_systemd(&command)
    ));
    out.push_str(&format!(
        "Label={}={}\n",
        LABEL_IMAGE,
        quote_systemd(&session.image)
    ));
    if landlock_hooked {
        out.push_str(&format!("Label={LABEL_LANDLOCK}=hooked\n"));
    }
    if let Some(key) = reconciliation_key {
        ensure_no_injection(key, "reconciliation-key")?;
        out.push_str(&format!(
            "Label={}={}\n",
            LABEL_RECONCILIATION_KEY,
            quote_systemd(key)
        ));
    }
    // HOME is static and belongs in the unit; closed TERM env is forwarded at exec time (transport spec), not baked.
    out.push_str(&format!(
        "Environment=HOME={}\n",
        quote_systemd(&container_home)
    ));
    for e in env_extra {
        if let Some((k, v)) = e.split_once('=') {
            out.push_str(&format!("Environment={k}={}\n", quote_systemd(v)));
        } else {
            out.push_str(&format!("Environment={e}\n"));
        }
    }
    // Volumes: session-home tmpfs + triples + SSH agent
    // Flat list [flag, value, ...] from mount::podman_volume_args: Tmpfs uses dedicated key.
    // Canonicalize container_home for Tmpfs rendering to prevent traversal injection.
    let mut i = 0;
    while i + 1 < volumes.len() {
        let flag = &volumes[i];
        let val = &volumes[i + 1];
        // Tmpfs/Volume stay raw (but %-escaped): Quadlet quotes them for
        // ExecStart itself (a raw `Volume=/tmp/my dir:/work:rw` arrives
        // intact, verified live); quoting here would keep literal quotes
        // in the mount, while a bare `%` would expand at start time.
        if flag == "--tmpfs" {
            out.push_str(&format!(
                "Tmpfs={}\n",
                escape_percent(&container_home)
            ));
        } else if flag == "--volume" {
            out.push_str(&format!("Volume={}\n", escape_percent(val)));
        }
        i += 2;
    }
    out.push_str("Exec=sleep infinity\n\n");
    out.push_str("[Service]\nRestart=on-failure\nSuccessExitStatus=143\n\n");
    // No [Install] section by design: cistella starts units
    // directly and never enables them, so an Install section is
    // dead weight that turns any stray enablement into
    // login-time resurrection of dead sessions. A unit without
    // installation config cannot be enabled; enablement
    // attempts fail instead of silently arming a future flood.
    Ok(out)
}

/// Returns the Quadlet unit directory (`~/.config/containers/systemd/`).
#[must_use]
pub fn quadlet_dir() -> Option<PathBuf> {
    std::env::var("HOME").ok().map(|home| {
        std::path::Path::new(&home).join(".config/containers/systemd")
    })
}

/// Writes a Quadlet unit to `~/.config/containers/systemd/` and reloads.
///
/// Callers must hold the creation-window lock before any unit-file or
/// unit-file creation; this function only writes.
///
/// # Errors
///
/// Returns `CistellaError::Runtime` on IO or systemctl failure when systemd is available.
pub fn install_quadlet(unit_name: &str, content: &str) -> Result<PathBuf> {
    let Some(dir) = quadlet_dir() else {
        return Err(CistellaError::Runtime("HOME not set".to_string()));
    };
    std::fs::create_dir_all(&dir).map_err(|e| {
        CistellaError::Runtime(format!("create {}: {e}", dir.display()))
    })?;
    let path = dir.join(unit_name);
    std::fs::write(&path, content).map_err(|e| {
        CistellaError::Runtime(format!("write {}: {e}", path.display()))
    })?;
    if systemd_user_available() {
        let out = systemctl_user().args(["daemon-reload"]).output().map_err(
            |e| {
                CistellaError::Runtime(format!("systemctl daemon-reload: {e}"))
            },
        )?;
        if !out.status.success() {
            return Err(CistellaError::Runtime(format!(
                "daemon-reload failed: {}",
                String::from_utf8_lossy(&out.stderr)
            )));
        }
    }
    Ok(path)
}

/// Builds `systemctl --user` with a pinned D-Bus timeout.
///
/// sd-bus method calls time out at 25 s by default; pinning
/// `SYSTEMD_BUS_TIMEOUT` explicitly documents the bound so no
/// driver-spawned call holds the creation-window lock past it.
fn systemctl_user() -> Command {
    let mut command = Command::new("systemctl");
    command.arg("--user").env("SYSTEMD_BUS_TIMEOUT", "25s");
    command
}

/// Starts a Quadlet unit.
///
/// Uses `--no-block` and polls `ActiveState` with a 60 s deadline, so a
/// hung start cannot hold the creation-window lock (freezing
/// `gc`/`terminate` fleet-wide) forever. The invocation itself is bounded
/// by the pinned bus timeout (see `systemctl_user`). On any bound breach
/// the caller tears down.
///
/// # Errors
///
/// Returns `CistellaError::Runtime` if systemctl fails, the invocation
/// hangs, the service enters `failed`, or the deadline expires.
pub fn start_quadlet(unit_name: &str) -> Result<()> {
    use std::time::Instant;
    let service = unit_name.replace(".container", ".service");
    let out = systemctl_user()
        .args(["start", "--no-block", &service])
        .output()
        .map_err(|e| {
            CistellaError::Runtime(format!("systemctl start: {e}"))
        })?;
    if !out.status.success() {
        return Err(CistellaError::Runtime(format!(
            "start {service} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let props = query_unit_props(&service);
        match props.get("ActiveState").map(|s| s.as_str()) {
            Some("active") => return Ok(()),
            Some("failed") => {
                return Err(CistellaError::Runtime(format!(
                    "start {service} entered failed"
                )));
            },
            _ => {},
        }
        if Instant::now() > deadline {
            return Err(CistellaError::Runtime(format!(
                "start {service} timed out after 60s"
            )));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// Reports whether a systemd user manager is running.
#[must_use]
pub fn systemd_user_available() -> bool {
    // `systemctl --user show-environment` succeeds only when user systemd is running.
    systemctl_user()
        .args(["show-environment"])
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Queries `LoadState`/`ActiveState` for a user service.
pub(crate) fn query_unit_props(service: &str) -> HashMap<String, String> {
    let out = systemctl_user()
        .args(["show", "-p", "LoadState", "-p", "ActiveState", service])
        .output();
    let mut map = HashMap::new();
    if let Ok(o) = out
        && o.status.success()
    {
        for line in String::from_utf8_lossy(&o.stdout).lines() {
            if let Some((k, v)) = line.split_once('=') {
                map.insert(k.to_string(), v.to_string());
            }
        }
    }
    map
}

/// Checked service-state query: manager failure and unexpected
/// shapes are observation errors, never silent absence. Unlike
/// [`query_unit_props`] (best-effort for hot paths), this refuses
/// when systemctl itself fails or omits `LoadState` — absence proof
/// must rest on explicit terminal states, never on swallowed
/// failures.
///
/// # Errors
///
/// Returns `CistellaError::Runtime` on spawn failure, nonzero
/// systemctl exit, or a response missing `LoadState`.
pub(crate) fn query_unit_props_checked(
    service: &str,
) -> Result<HashMap<String, String>> {
    let out = systemctl_user()
        .args(["show", "-p", "LoadState", "-p", "ActiveState", service])
        .output()
        .map_err(|e| {
            CistellaError::Runtime(format!("systemctl show {service}: {e}"))
        })?;
    if !out.status.success() {
        return Err(CistellaError::Runtime(format!(
            "systemctl show {service} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    let mut map = HashMap::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    if !map.contains_key("LoadState") {
        return Err(CistellaError::Runtime(format!(
            "systemctl show {service}: unexpected shape (no LoadState)"
        )));
    }
    Ok(map)
}

/// Checked unit-file absence: distinguishes absent (`NotFound`)
/// from unreadable (permissions, IO faults), which is an
/// observation error. [`unit_file_present`] stays for hot paths;
/// absence proof uses this.
///
/// # Errors
///
/// Returns `CistellaError::Runtime` when the quadlet dir is
/// unavailable or metadata fails for any reason other than
/// `NotFound`.
pub(crate) fn unit_file_absent_checked(unit_name: &str) -> Result<bool> {
    let Some(dir) = quadlet_dir() else {
        return Err(CistellaError::Runtime(
            "quadlet dir unavailable for absence proof".to_string(),
        ));
    };
    match std::fs::symlink_metadata(dir.join(unit_name)) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(CistellaError::Runtime(format!(
            "unit metadata {unit_name}: {error}"
        ))),
    }
}

/// Stops a unit and settles it (stop + wait for inactive/failed).
///
/// Under systemd this is `systemctl stop` plus the settle loop; without
/// a user manager it falls back to `podman stop --time <grace>`. The
/// grace bounds the no-systemd stop; under systemd the unit's own
/// `StopTimeout` governs (RunInit stops arrive in ~0.25 s).
///
/// # Errors
///
/// Returns `CistellaError::Runtime` on stop failure for a present unit.
pub(crate) fn stop_settle(
    container_name: &str,
    grace: Duration,
) -> Result<()> {
    let service = format!("{container_name}.service");
    if systemd_user_available() {
        let out = systemctl_user().args(["stop", &service]).output().map_err(
            |e| CistellaError::Runtime(format!("systemctl stop: {e}")),
        )?;
        if !out.status.success() {
            let props = query_unit_props(&service);
            let not_found =
                props.get("LoadState").is_some_and(|v| v == "not-found");
            if !not_found {
                return Err(CistellaError::Runtime(format!(
                    "systemctl stop {service} failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                )));
            }
            return Ok(());
        }
        // Wait for service to reach inactive/failed before file removal + reset-failed
        for _ in 0..20 {
            let p = query_unit_props(&service);
            let a = p
                .get("ActiveState")
                .map(|s| s.as_str())
                .unwrap_or("inactive");
            if a == "inactive"
                || a == "failed"
                || p.get("LoadState").is_some_and(|v| v == "not-found")
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        return Ok(());
    }
    // Fallback for environments without systemd user instance (tests)
    let secs = grace.as_secs().max(2).to_string();
    let out = Command::new("podman")
        .args(["stop", "--time", &secs, container_name])
        .output()
        .map_err(|e| CistellaError::Runtime(format!("podman stop: {e}")))?;
    if !out.status.success() {
        return Err(CistellaError::Runtime(format!(
            "stop {container_name} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(())
}

/// Outcome of one unit-file removal: whether this call unlinked
/// the file (and therefore reloaded) or found absence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnlinkOutcome {
    /// True when this call unlinked the file (and reloaded).
    /// False means the file was already absent: converged,
    /// no reload issued by this call.
    pub unlinked: bool,
}

/// Removes the unit file, reloads, and resets failure state (systemd path).
///
/// Absent files succeed without reloading: removing an absent unit is
/// the converged state, never an error. Concurrent removers converge:
/// a `NotFound` on unlink means the peer already unlinked, so this
/// caller made no filesystem change, issued no reload, and reports
/// `unlinked: false`. The reload outcome is the call's own: no
/// inference from a pre-check, which a concurrent remover could
/// invalidate between check and unlink.
///
/// # Errors
///
/// Returns `CistellaError::Runtime` on removal or reload failure.
/// `NotFound` on unlink is converged absence, never an error.
pub(crate) fn remove_unit_file(
    container_name: &str,
    unit_name: &str,
) -> Result<UnlinkOutcome> {
    if !systemd_user_available() {
        return Ok(UnlinkOutcome { unlinked: false });
    }
    let service = format!("{container_name}.service");
    // Drop any enablement symlink first: a stopped unit with a
    // live wants-symlink resurrects at the next login. Best
    // effort — the file unlink below is the load-bearing step —
    // matching the reset-failed handling at the end.
    let _ = systemctl_user().args(["disable", &service]).output();
    if let Some(dir) = quadlet_dir() {
        let path = dir.join(unit_name);
        if unlink_unit_file(&path)? {
            let out = systemctl_user()
                .args(["daemon-reload"])
                .output()
                .map_err(|e| {
                    CistellaError::Runtime(format!(
                        "systemctl daemon-reload: {e}"
                    ))
                })?;
            if !out.status.success() {
                return Err(CistellaError::Runtime(format!(
                    "daemon-reload failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                )));
            }
            let _ = systemctl_user().args(["reset-failed", &service]).output();
            return Ok(UnlinkOutcome { unlinked: true });
        }
    }
    let _ = systemctl_user().args(["reset-failed", &service]).output();
    Ok(UnlinkOutcome { unlinked: false })
}

/// Unlinks one unit file without any pre-check.
///
/// Returns `Ok(true)` when this call unlinked the file (the caller
/// owns `daemon-reload`), `Ok(false)` when the file was already
/// absent — the converged state, never an error. Calling `remove_file`
/// directly (instead of guarding with `exists()`) removes the
/// check/remove race and surfaces stat/permission errors instead of
/// misreading them as absence.
///
/// # Errors
///
/// Returns `CistellaError::Runtime` on any unlink failure other than
/// `NotFound` (permissions, IO faults).
pub fn unlink_unit_file(path: &std::path::Path) -> Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Ok(false)
        },
        Err(error) => Err(CistellaError::Runtime(format!(
            "remove {}: {error}",
            path.display()
        ))),
    }
}

/// Shared teardown: stops the unit, waits for it to settle, removes the
/// unit file, reloads, and resets failure state.
///
/// Acquires the creation-window lock; callers that already hold it (like
/// `gc`) use `teardown_inner` instead (nested `flock` on the same path in
/// one process deadlocks).
///
/// # Errors
///
/// Returns `CistellaError::Runtime` on systemctl or IO failure (fails
/// closed unless the unit is already `not-found`).
pub fn teardown(container_name: &str, session_id: &str) -> Result<()> {
    let _guard = LockGuard::acquire()?;
    teardown_inner(container_name, session_id)
}

/// Lock-held half of `teardown` for callers holding the creation-window
/// lock across scan-and-teardown.
///
/// # Errors
///
/// Returns `CistellaError::Runtime` on systemctl or IO failure.
pub fn teardown_inner(container_name: &str, session_id: &str) -> Result<()> {
    teardown_inner_with_parent(container_name, session_id, None)
}

/// Shared teardown with an explicit parent operation id, so a
/// caller-owned operation (for example gc's) connects to the
/// teardown it triggers. `None` opens a top-level operation.
pub fn teardown_inner_with_parent(
    container_name: &str,
    session_id: &str,
    parent: Option<&str>,
) -> Result<()> {
    operation_log::scoped("teardown", parent, |op| {
        teardown_inner_impl(container_name, session_id, op)
    })
}

/// Shared teardown body: records each step it took; any logging
/// failure is silent and the business outcome is unchanged.
fn teardown_inner_impl(
    container_name: &str,
    session_id: &str,
    op: &mut Option<operation_log::Operation>,
) -> Result<()> {
    let unit = format!("{container_name}.container");
    if systemd_user_available() {
        stop_settle(container_name, Duration::from_secs(10))?;
        operation_log::record_step(
            op,
            serde_json::json!({
                "step": "stop-settled",
                "container": container_name,
            }),
        );
        // The reload claim comes from the call's own outcome,
        // never from a pre-check a concurrent remover could
        // invalidate: `unlinked` means this call removed and
        // reloaded, `already-absent` means a peer won the unlink
        // and issued no reload here.
        match remove_unit_file(container_name, &unit) {
            Ok(outcome) => operation_log::record_step(
                op,
                serde_json::json!({
                    "step": "unit-removed",
                    "container": container_name,
                    "reload": if outcome.unlinked { "ok" } else { "not-required" },
                }),
            ),
            Err(error) => {
                operation_log::record_step(
                    op,
                    serde_json::json!({
                        "step": "unit-remove-failed",
                        "container": container_name,
                        "detail": operation_log::cap_str(&error.to_string(), 500),
                    }),
                );
                return Err(error);
            },
        }
    } else {
        // Fallback for environments without systemd user instance (tests)
        stop_settle(container_name, Duration::from_secs(2))?;
    }
    if !session_id.is_empty() {
        // Declared cleanup roots reap post-convergence: litter
        // reports without failing teardown (the unit is gone
        // either way — removal failure is litter, never residue).
        let mut litter_count = 0usize;
        for litter in crate::cleanup::reap_cleanup(
            &crate::lock::runtime_base(),
            session_id,
        ) {
            litter_count += 1;
            eprintln!("warning: cleanup litter: {litter}");
        }
        // Launch attestation reaps AFTER the unit file is gone
        // (removed above): record-gone dominates stale residue by
        // structure, never by check order.
        crate::attestation::reap(&crate::lock::runtime_base(), session_id);
        operation_log::record_step(
            op,
            serde_json::json!({
                "step": "attestation-reaped",
                "session": session_id,
                "litter": litter_count,
            }),
        );
    }
    Ok(())
}

/// Reports whether teardown residue is gone: the unit file is absent.
///
/// Lets `conduct` tell a benign race (another `terminate` reaped
/// everything concurrently) from a real teardown failure that must fail
/// the invocation even when the harness itself succeeded.
#[must_use]
pub fn residue_gone(container_name: &str) -> bool {
    residue_gone_for_paths(
        &quadlet_dir()
            .map(|dir| dir.join(format!("{container_name}.container")))
            .unwrap_or_default(),
    )
}

/// Pure half of `residue_gone` over an explicit path (unit-testable).
#[must_use]
pub fn residue_gone_for_paths(unit_file: &std::path::Path) -> bool {
    unit_file.as_os_str().is_empty() || !unit_file.exists()
}

/// Returns container logs. Under Quadlet systemd ownership `podman logs` is
/// empty because Quadlet adds `--rm`; the post-mortem is
/// `journalctl --user -u <service>`.
///
/// # Errors
///
/// Returns `CistellaError::Runtime` when the journal is unavailable under
/// systemd, or when both journal and podman fail without systemd.
pub fn logs_container(name: &str) -> Result<String> {
    let service = format!("{name}.service");
    let jout = Command::new("journalctl")
        .args(["--user", "-u", &service, "--no-pager", "-n", "500"])
        .output();
    if let Ok(o) = jout
        && o.status.success()
        && !o.stdout.is_empty()
    {
        return Ok(String::from_utf8_lossy(&o.stdout).to_string());
    }
    if systemd_user_available() {
        return Err(CistellaError::Runtime(format!(
            "journal unavailable for {service}: journalctl --user -u {service}"
        )));
    }
    let out = Command::new("podman")
        .args(["logs", name])
        .output()
        .map_err(|e| CistellaError::Runtime(format!("podman logs: {e}")))?;
    if !out.status.success() {
        return Err(CistellaError::Runtime(format!(
            "logs {name} failed: {} / journal fallback empty",
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Whether the container exists (exit 0 present, exit 1 absent).
///
/// The absence primitive for GC and inspect: any other exit is a typed
/// error that reaps nothing (a failed query never reads as absence).
/// Strict codes flow through [`container_exists_code`].
///
/// # Errors
///
/// Returns `CistellaError::Runtime` on spawn failure or any exit
/// code other than 0/1.
pub(crate) fn container_exists(name: &str) -> Result<bool> {
    Ok(container_exists_code(name)? == 0)
}

/// `podman container exists` exit code (0 present, 1 absent).
/// Strict: any other code is an observation error, never absence —
/// callers needing absence proof must accept ONLY 1.
///
/// # Errors
///
/// Returns `CistellaError::Runtime` on spawn failure or any exit
/// code other than 0/1 (command/storage errors must fail
/// observation, not prove cleanup).
pub(crate) fn container_exists_code(name: &str) -> Result<i32> {
    let exists = Command::new("podman")
        .args(["container", "exists", name])
        .output()
        .map_err(|e| {
            CistellaError::Runtime(format!("podman container exists: {e}"))
        })?;
    match exists.status.code() {
        Some(code @ (0 | 1)) => Ok(code),
        _ => Err(CistellaError::Runtime(format!(
            "podman container exists {name}: {}",
            String::from_utf8_lossy(&exists.stderr)
        ))),
    }
}
