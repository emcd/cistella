//! Quadlet generation, minting, labels, and selectors.

use cistella::registry::{SessionRecord, resolve_exact};
use cistella::runtime::{
    generate_quadlet_unit, is_fully_qualified_image, quote_systemd,
    resolve_image_digest, unquote_systemd,
};
use cistella::session::{
    MINTED_ID_LEN, Session, command_label, mint_session_id, parse_cli_label,
    parse_command_label, validate_generic_label,
};

fn test_session() -> Session {
    Session {
        id: mint_session_id(),
        directory: "/tmp/work".to_string(),
        profile: "default".to_string(),
        profile_digest: "abc123".to_string(),
        identity: "alice".to_string(),
        command: vec!["sleep".to_string(), "infinity".to_string()],
        image: "localhost/cistella/opencode:example".to_string(),
        container_home: "/home/cistella".to_string(),
    }
}

fn test_record(id: &str, directory: &str) -> SessionRecord {
    SessionRecord {
        id: id.to_string(),
        container_name: format!("cistella-{id}"),
        directory: directory.to_string(),
        profile: "default".to_string(),
        identity: "alice".to_string(),
        image: "img".to_string(),
        active_state: "active".to_string(),
        container_present: true,
        generic_labels: vec![(
            "agentmux.session".to_string(),
            "s1".to_string(),
        )],
        hooked: Some(false),
    }
}

#[test]
fn quadlet_uses_tmpfs_key() {
    let sess = test_session();
    let volumes = vec![
        "--tmpfs".to_string(),
        "/home/cistella".to_string(),
        "--volume".to_string(),
        "/tmp/a:/work:rw".to_string(),
    ];
    let unit =
        generate_quadlet_unit(&sess, &volumes, &[], &[], None, false).unwrap();
    assert!(
        unit.contains("Tmpfs=/home/cistella"),
        "Tmpfs stays raw (Quadlet quotes it for ExecStart itself), got {unit}"
    );
    assert!(
        !unit.contains("Volume=/home/cistella:tmpfs"),
        "wrong Volume tmpfs syntax"
    );
    assert!(unit.contains("Image=localhost/cistella/opencode:example"));
    assert!(unit.contains("UserNS=keep-id"));
    assert!(unit.contains("Environment=HOME=\"/home/cistella\""));
    // Closed env not baked
    assert!(!unit.contains("Environment=TERM="));
}

#[test]
fn quadlet_bakes_reconciliation_key_label_before_install() {
    let sess = test_session();
    let unit =
        generate_quadlet_unit(&sess, &[], &[], &[], Some("key-abc123"), false)
            .unwrap();
    assert!(
        unit.contains("Label=cistella.reconciliation-key=\"key-abc123\""),
        "key label baked pre-mutation for crash recovery, got {unit}"
    );
    let unit =
        generate_quadlet_unit(&sess, &[], &[], &[], None, false).unwrap();
    assert!(
        !unit.contains("cistella.reconciliation-key"),
        "no key label without a key"
    );
}

#[test]
fn quadlet_runs_container_under_init() {
    let sess = test_session();
    let unit =
        generate_quadlet_unit(&sess, &[], &[], &[], None, false).unwrap();
    // Scoped to the [Container] section: podman's minimal init as PID 1 forwards SIGTERM
    // to `sleep infinity` (bare PID 1 ignores it, stalling stop for the
    // full StopTimeout) and reaps zombies.
    let container = unit
        .split("[Container]")
        .nth(1)
        .expect("Container section")
        .split("[Service]")
        .next()
        .expect("Service section follows");
    assert!(
        container.lines().any(|l| l == "RunInit=true"),
        "RunInit=true missing from [Container], got {unit}"
    );
}

#[test]
fn quadlet_has_no_install_section_and_bounds_restarts() {
    let sess = test_session();
    let unit =
        generate_quadlet_unit(&sess, &[], &[], &[], None, false).unwrap();
    // Units are conduct-managed and never enabled, while the
    // Quadlet generator manufactures runtime wants from
    // [Install] on every reload: any such section resurrects
    // dead sessions at each login.
    assert!(
        !unit.contains("[Install]"),
        "no [Install] section, got {unit}"
    );
    assert!(!unit.contains("WantedBy="), "no WantedBy, got {unit}");
    // A bad image or config must fail loudly once (at most five
    // starts per five minutes, then the failed state holds),
    // never pin the manager with unbounded restarts.
    assert!(
        unit.contains("StartLimitIntervalSec=300"),
        "restart interval pinned at 300s, got {unit}"
    );
    assert!(
        unit.contains("StartLimitBurst=5"),
        "restart burst pinned at 5, got {unit}"
    );
}

#[test]
fn image_names_must_be_fully_qualified() {
    assert!(is_fully_qualified_image(
        "localhost/cistella/opencode:example"
    ));
    assert!(is_fully_qualified_image(
        "localhost/cistella/opencode@sha256:abc"
    ));
    assert!(is_fully_qualified_image("quay.io/org/image:tag"));
    assert!(is_fully_qualified_image("registry.example:5000/org/image"));
    assert!(!is_fully_qualified_image("cistella/opencode:local"));
    assert!(!is_fully_qualified_image("opencode:example"));
    assert!(!is_fully_qualified_image("opencode"));
    assert!(!is_fully_qualified_image(""));
    // Short names are refused before any backend call, so this
    // pin holds on seats without podman or systemd.
    assert!(resolve_image_digest("cistella/opencode:local").is_err());
}

#[test]
fn quadlet_labels_present() {
    let sess = test_session();
    let unit =
        generate_quadlet_unit(&sess, &[], &[], &[], None, false).unwrap();
    assert!(unit.contains(&format!("Label=cistella.id=\"{}\"", sess.id)));
    assert!(unit.contains("Label=cistella.directory=\"/tmp/work\""));
    assert!(unit.contains("Label=cistella.profile=\"default\""));
    assert!(unit.contains("Label=cistella.identity=\"alice\""));
    assert!(unit.contains(
        "Label=cistella.command=\"[\\\"sleep\\\",\\\"infinity\\\"]\""
    ));
    assert!(unit.contains("Label=cistella.image="));
    assert!(unit.contains(&format!("ContainerName=cistella-{}", sess.id)));
}

#[test]
fn quadlet_driver_labels_last() {
    let sess = test_session();
    let generic = vec![("agentmux.session".to_string(), "s1".to_string())];
    let unit =
        generate_quadlet_unit(&sess, &[], &[], &generic, None, false).unwrap();
    let generic_pos =
        unit.find("Label=agentmux.session=").expect("generic label");
    let driver_pos = unit.find("Label=cistella.id=").expect("driver label");
    assert!(generic_pos < driver_pos, "driver-owned labels render last");
}

#[test]
fn systemd_quote_round_trip() {
    for value in [
        "plain",
        "/tmp/my dir",
        "a=b c\"d'e",
        "back\\slash",
        "[\"sleep\",\"infinity\"]",
        "echo \"x=y z\"; sleep 300",
        "100% %h %%",
        "%o %t %N",
    ] {
        assert_eq!(
            unquote_systemd(&quote_systemd(value)),
            value,
            "round-trip {value:?}"
        );
    }
    // Unquoted legacy values pass through untouched.
    assert_eq!(unquote_systemd("abc123"), "abc123");
}

#[test]
fn systemd_percent_escapes() {
    assert_eq!(quote_systemd("100% %h"), "\"100%% %%h\"");
    assert_eq!(unquote_systemd("\"100%% %%h\""), "100% %h");
    assert_eq!(
        cistella::runtime::escape_percent("/tmp/pct100%"),
        "/tmp/pct100%%"
    );
}

#[test]
fn quadlet_command_label_survives_quoting() {
    // The registry reads the unit file with the same unquoting Quadlet
    // applies, so the JSON must parse back to the exact argv.
    let mut sess = test_session();
    sess.command = vec![
        "sh".to_string(),
        "-c".to_string(),
        "echo \"a=b c'd\" > /tmp/edge_probe; sleep 60".to_string(),
    ];
    let unit =
        generate_quadlet_unit(&sess, &[], &[], &[], None, false).unwrap();
    let line = unit
        .lines()
        .find(|l| l.starts_with("Label=cistella.command="))
        .expect("command label line");
    let stored =
        unquote_systemd(line.strip_prefix("Label=cistella.command=").unwrap());
    assert_eq!(parse_command_label(&stored).unwrap(), sess.command);
}

#[test]
fn quadlet_rejects_injection() {
    let mut sess = test_session();
    sess.identity = "a\n[Service]\nExec=bad".to_string();
    assert!(generate_quadlet_unit(&sess, &[], &[], &[], None, false).is_err());
}

#[test]
fn quadlet_rejects_reserved_generic_label() {
    let sess = test_session();
    let generic = vec![("cistella.id".to_string(), "spoof".to_string())];
    assert!(
        generate_quadlet_unit(&sess, &[], &[], &generic, None, false).is_err()
    );
}

#[test]
fn mint_is_fixed_lowercase_time_sortable() {
    let first = mint_session_id();
    assert_eq!(first.len(), MINTED_ID_LEN, "minted id: {first}");
    assert!(
        first
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit()),
        "minted id charset: {first}"
    );
    std::thread::sleep(std::time::Duration::from_millis(3));
    let second = mint_session_id();
    assert!(second > first, "{second} should sort after {first}");
    assert_ne!(first, second);
}

#[test]
fn command_json_round_trip_lossless() {
    let argv = vec![
        "opencode".to_string(),
        "--model".to_string(),
        "x y=z\"q".to_string(),
    ];
    let label = command_label(&argv);
    assert_eq!(parse_command_label(&label).unwrap(), argv);
}

#[test]
fn generic_label_rules() {
    assert!(validate_generic_label("agentmux.session", "s1").is_ok());
    assert!(validate_generic_label("cistella.id", "spoof").is_err());
    assert!(validate_generic_label("agentmux.session", "a=b").is_err());
    assert!(validate_generic_label("agentmux.session", "a\nb").is_err());
    assert!(parse_cli_label("k=v").is_ok());
    assert!(parse_cli_label("novalue").is_err());
    assert!(parse_cli_label("cistella.id=spoof").is_err());
}

#[test]
fn residue_gone_for_paths() {
    let dir = tempfile::tempdir().unwrap();
    let unit = dir.path().join("cistella-abc.container");
    // Nothing exists: gone.
    assert!(cistella::runtime::residue_gone_for_paths(&unit));
    // Unit file present: residue.
    std::fs::write(&unit, "x").unwrap();
    assert!(!cistella::runtime::residue_gone_for_paths(&unit));
    std::fs::remove_file(&unit).unwrap();
    assert!(cistella::runtime::residue_gone_for_paths(&unit));
}

#[test]
fn resolve_exact_single_prefix() {
    let records = vec![
        test_record("aaa111", "/tmp/a"),
        test_record("bbb222", "/tmp/b"),
    ];
    let found = resolve_exact(&records, Some("aaa"), None, &[]).unwrap();
    assert_eq!(found.id, "aaa111");
}

#[test]
fn resolve_exact_rejects_mixed_and_ambiguous() {
    let records = vec![
        test_record("aaa111", "/tmp/a"),
        test_record("aaa222", "/tmp/a"),
    ];
    // Mixed forms are usage error.
    assert!(
        resolve_exact(&records, Some("aaa"), Some("/tmp/a"), &[]).is_err()
    );
    // Ambiguous prefix lists candidates.
    let err = resolve_exact(&records, Some("aaa"), None, &[]).unwrap_err();
    assert!(err.to_string().contains("ambiguous"));
    // Empty match names the registry.
    let err = resolve_exact(&records, Some("zzz"), None, &[]).unwrap_err();
    assert!(err.to_string().contains("no session"));
    // Directory selector matches both -> ambiguous.
    let err = resolve_exact(&records, None, Some("/tmp/a"), &[]).unwrap_err();
    assert!(err.to_string().contains("ambiguous"));
    // Label selector ANDs across entries.
    let labels = vec![("agentmux.session".to_string(), "s1".to_string())];
    assert!(resolve_exact(&records, None, None, &labels).is_err());
    let solo = vec![test_record("aaa111", "/tmp/a")];
    assert!(resolve_exact(&solo, None, None, &labels).is_ok());
}

#[test]
fn harness_exec_pins_workdir_before_container() {
    let args = cistella::transport::exec_harness_args(
        "cistella-abc",
        "/home/me/src/cistella",
        &["true".to_string()],
    );
    let workdir = args
        .iter()
        .position(|a| a == "--workdir")
        .expect("workdir flag");
    assert_eq!(args[workdir + 1], "/home/me/src/cistella");
    assert_eq!(args[workdir + 2], "cistella-abc");
    assert!(args.contains(&"-i".to_string()));
    assert!(args.contains(&"-t".to_string()));
}

use cistella::prepare::{preparation_authorized, preparation_candidates};

fn targets(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[test]
fn preparation_candidates_walk_and_dedupe() {
    // Multi-level chain unions ancestors, sorted, de-duplicated; the
    // walk stops at the tmpfs home, so /home is not a candidate.
    let got = preparation_candidates(
        &targets(&["/home/cistella/.config/deep/nest"]),
        "/home/cistella",
    );
    assert_eq!(
        got,
        vec!["/home/cistella/.config", "/home/cistella/.config/deep"]
    );
}

#[test]
fn preparation_candidates_exclude_mountpoints_and_root() {
    // Targets, the tmpfs home itself, and `/` never appear; nested
    // triples share segments without crossing each other's mount roots.
    let got = preparation_candidates(
        &targets(&["/work/x", "/work/x/y", "/home/cistella/.config/agentmux"]),
        "/home/cistella",
    );
    assert!(!got.contains(&"/".to_string()), "root excluded: {got:?}");
    assert!(
        !got.contains(&"/work/x".to_string()),
        "mount root excluded: {got:?}"
    );
    assert!(
        !got.contains(&"/work/x/y".to_string()),
        "mount root excluded: {got:?}"
    );
    assert!(
        !got.contains(&"/home/cistella".to_string()),
        "tmpfs home root excluded: {got:?}"
    );
    assert!(
        got.contains(&"/work".to_string()),
        "container-local ancestor kept: {got:?}"
    );
    assert!(
        got.contains(&"/home/cistella/.config".to_string()),
        "beneath-home kept: {got:?}"
    );
}

#[test]
fn preparation_candidates_drop_beneath_bind() {
    // A candidate beneath a known bind target is dropped lexically; the
    // runtime proof handles what strings cannot (symlinks).
    let got = preparation_candidates(
        &targets(&["/tree", "/tree/deep/leaf"]),
        "/home/cistella",
    );
    assert!(
        !got.iter().any(|p| p == "/tree/deep"),
        "beneath-bind dropped: {got:?}"
    );
}

#[test]
fn preparation_authorized_binds_win() {
    let binds = targets(&["/work", "/tree"]);
    assert!(!preparation_authorized("/", &binds, &[]), "root denied");
    assert!(
        !preparation_authorized("/work", &binds, &[]),
        "mount root denied"
    );
    assert!(
        !preparation_authorized("/work/deep", &binds, &[]),
        "beneath-bind denied"
    );
    assert!(
        !preparation_authorized("/tree/deep", &binds, &[]),
        "nested-RO descendant denied"
    );
    assert!(
        preparation_authorized("/home/cistella/.config", &binds, &[]),
        "tmpfs-home descendant eligible"
    );
    assert!(
        preparation_authorized("/home/me/stray", &binds, &[]),
        "container-local overlay path eligible"
    );
}

#[test]
fn preparation_authorized_managed_space() {
    // Managed bind targets (declared cleanup roots) exempt nested
    // user binds from the offender search; every non-managed
    // cover still refuses.
    let binds = targets(&["/tmp", "/work"]);
    let managed = vec!["/tmp".to_string()];
    assert!(
        preparation_authorized("/tmp", &binds, &managed),
        "managed root itself eligible"
    );
    assert!(
        preparation_authorized("/tmp/cache", &binds, &managed),
        "nested user bind beneath managed root eligible"
    );
    assert!(
        !preparation_authorized("/work/deep", &binds, &managed),
        "non-managed beneath-bind still denied"
    );
    assert!(
        !preparation_authorized("/tmp/cache", &binds, &[]),
        "without managed scope the same path refuses"
    );
    // Non-managed nested cover beneath managed space: the user
    // bind itself is never exempt (exemption is per covering
    // mount, not outer prefix) — preparation must not mkdir or
    // chown inside persistent user sources.
    let nested_binds = targets(&["/tmp", "/tmp/cache"]);
    assert!(
        !preparation_authorized("/tmp/cache/deep", &nested_binds, &managed),
        "nested non-managed cover refuses despite managed outer"
    );
}

#[test]
fn preparation_authorized_home_nested_bind_denied() {
    // Tmpfs lexical origin never overrides a resolved bind mount: a home
    // subtree containing a bind denies beneath that bind.
    let binds = targets(&["/home/cistella/data"]);
    assert!(
        !preparation_authorized("/home/cistella/data/deep", &binds, &[]),
        "bind wins over home origin"
    );
    assert!(
        preparation_authorized("/home/cistella/.config", &binds, &[]),
        "plain home subtree still eligible"
    );
}

#[test]
fn preparation_authorized_resolved_binds_win_over_lexical() {
    // Image-baked alias: bind target reads `/alias/data` lexically but
    // resolves to `/actual/data`. Authorization compares
    // resolved-against-resolved, so a candidate under the resolved bind
    // is denied even though no lexical string matches it.
    let lexical = targets(&["/alias/data"]);
    let resolved = targets(&["/actual/data"]);
    assert!(
        !cistella::prepare::preparation_authorized(
            "/actual/data/deep",
            &resolved,
            &[]
        ),
        "resolved bind denies"
    );
    assert!(
        cistella::prepare::preparation_authorized(
            "/actual/data/deep",
            &lexical,
            &[]
        ),
        "lexical comparison would allow — this is the gap resolved binds close"
    );
}

#[test]
fn quadlet_marks_hooked_units() {
    let sess = test_session();
    let plain =
        generate_quadlet_unit(&sess, &[], &[], &[], None, false).unwrap();
    assert!(
        !plain.contains("cistella.landlock"),
        "plain units carry no hook marker"
    );
    let hooked =
        generate_quadlet_unit(&sess, &[], &[], &[], None, true).unwrap();
    assert!(
        hooked.contains("Label=cistella.landlock=hooked"),
        "hooked units carry the driver marker as confinement state"
    );
}
