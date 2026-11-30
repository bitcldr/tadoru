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
    let workers = usize::try_from(config::Node::WORKERS.1).expect("the worker range fits");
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

/// A run by hand releases main alone, whether releases are enabled or not: each clause of the
/// event of a run by hand also names the ref of main, and no clause admits an event by negation.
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

/// Every call of mise in `build` reads the configuration of the checkout alone and keeps the
/// planned toolchain, as the helper's own calls of mise do: a global pin of Rust would otherwise
/// replace the channel before check-plan runs `cargo metadata` again.
#[test]
fn the_release_build_isolates_each_call_of_mise() {
    let workflow = release_workflow();
    let build = workflow
        .find("\n  build:\n")
        .expect("release.yml has a job build");
    let job = &workflow[build..];
    let steps: Vec<&str> = job.split("\n      - ").skip(1).collect();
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
    assert_eq!(checked, 2, "build calls mise in two steps");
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
const TEST_JOBS: [&str; 4] = ["image", "unit", "oldest-libc", "arm64-emulated"];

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
    let needs = format!("needs: [plan, build, {}]", TEST_JOBS.join(", "));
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

/// Each test job checks out the planned commit, and checks the payload at once after its
/// download, on a runner of the machine it tests, before it uses a byte of it.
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
        assert!(
            job.lines()
                .any(|line| line.trim() == "runs-on: [self-hosted, Linux, X64]"),
            "{name} runs off the self-hosted runner"
        );
    }
    assert_eq!(downloads, 4, "each test job downloads the payload");
    assert!(
        !release_workflow().contains("ubuntu-24.04-arm"),
        "a job of the release runs on a hosted arm64 runner"
    );
    let script = packaged("release/unpack-payload.sh");
    for line in [
        "amd64) machine=x86_64 elf=3e00 ;;",
        "arm64) machine=aarch64 elf=b700 ;;",
    ] {
        assert!(
            live(&script).contains(&line),
            "unpack-payload.sh lacks `{line}`"
        );
    }
}

/// A release tests amd64 in full, and the arm64 payload under emulation. The image is the image
/// of the payload, with the binary of the archive, its tools are checked before it loads, and its
/// version line is exact. The arm64 job checks the emulation before any step of the payload.
#[test]
fn a_release_tests_amd64_in_full_and_arm64_under_emulation() {
    let jobs = test_jobs();
    let job = |name: &str| {
        jobs.iter()
            .find(|(found, _)| found == name)
            .map(|(_, job)| job.as_str())
            .unwrap_or_else(|| panic!("release.yml has a job {name}"))
    };
    for (name, title, arch) in [
        ("image", "the image of the payload answers (amd64)", "amd64"),
        (
            "unit",
            "the unit of the payload starts, serves and restarts (amd64)",
            "amd64",
        ),
        (
            "oldest-libc",
            "the archive binary runs on glibc 2.31 (amd64)",
            "amd64",
        ),
        (
            "arm64-emulated",
            "the arm64 payload runs under emulation",
            "arm64",
        ),
    ] {
        let lines: Vec<&str> = job(name).lines().map(str::trim).collect();
        assert!(lines.contains(&format!("name: {title}").as_str()), "{name}");
        assert!(lines.contains(&format!("ARCH: {arch}").as_str()), "{name}");
        assert!(!job(name).contains("matrix"), "{name} has a matrix");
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
    let tools = "packaging/runner.sh tools docker dig ss awk cmp od git sha256sum skopeo tar";
    assert!(
        at(&image, tools) < load,
        "image loads before it checks skopeo"
    );
    for line in [
        "[ \"$platform\" = \"linux/$ARCH\" ] || {",
        "cmp \"$RUNNER_TEMP/image-tadoru\" \"$ARCHIVE_DIR/tadoru\" || {",
    ] {
        assert_eq!(at(&image, line), load, "the load step lacks `{line}`");
    }
    assert!(image[at(&image, "tadoru-test:ci --version)")].contains(exact));
    assert!(
        steps(job("oldest-libc"))
            .iter()
            .any(|step| step.contains(exact))
    );
    let arm = steps(job("arm64-emulated"));
    let order = [
        "packaging/runner.sh emulation \"$BULLSEYE\"",
        "uses: actions/download-artifact@",
        "\"$RUNNER_TEMP/release-archive\" --emulated >> \"$GITHUB_ENV\"",
        "said=$(docker run --rm --label \"$TEST_LABEL\" --platform linux/arm64 \\",
        "skopeo copy --override-os linux --override-arch arm64 \\",
        "for _ in $(seq 1 120); do",
        "run: packaging/runner.sh recover",
    ];
    let found: Vec<usize> = order.iter().map(|text| at(&arm, text)).collect();
    assert!(
        found.windows(2).all(|pair| pair[0] < pair[1]),
        "the steps of arm64-emulated are out of order: {found:?}"
    );
    let version = &arm[found[3]];
    assert!(version.contains(exact) && version.contains("/archive/tadoru --version"));
    let load = &arm[found[4]];
    assert!(load.contains("[ \"$platform\" = \"linux/arm64\" ] || {"));
    assert!(load.contains("cmp \"$RUNNER_TEMP/image-tadoru\" \"$ARCHIVE_DIR/tadoru\" || {"));
    assert!(arm[found[5]].contains("[ \"$answer\" = \"127.0.0.1\" ] || {"));
}

/// The jobs outside release.yml that test on the self-hosted runner: `image-source` of ci.yml, and
/// `root-tests` and `differential` of scheduled.yml.
fn runner_jobs() -> Vec<(String, String)> {
    let mut found = Vec::new();
    for (file, job) in [
        ("ci.yml", "image-source"),
        ("scheduled.yml", "root-tests"),
        ("scheduled.yml", "differential"),
    ] {
        let text = workflow(file);
        found.push(
            jobs(&text)
                .into_iter()
                .find(|(name, _)| name == job)
                .unwrap_or_else(|| panic!("{file} has a job {job}")),
        );
    }
    found
}

/// Each job that tests on the self-hosted runner recovers right after its checkout and again last,
/// whatever happened. Each container and volume of a test carries the label of its job. No workflow
/// points the guards at another root.
#[test]
fn each_test_job_recovers_first_and_last() {
    let mut all = test_jobs();
    all.extend(runner_jobs());
    for (name, job) in &all {
        let steps = steps(job);
        assert!(steps[0].starts_with("uses: actions/checkout@"), "{name}");
        let first = steps
            .iter()
            .position(|step| step.contains("packaging/runner.sh recover\n"))
            .unwrap_or_else(|| panic!("{name} does not recover"));
        assert!(first <= 2, "{name} recovers late");
        let last = steps.last().expect("a step");
        assert!(
            last.lines()
                .any(|line| line.trim() == "run: packaging/runner.sh recover")
                && last
                    .lines()
                    .any(|line| line.trim().starts_with("if: always()")),
            "{name} does not recover last"
        );
        let label = "TEST_LABEL: org.tadoru.test=${{ github.run_id }}.${{ github.run_attempt }}.";
        assert!(
            job.contains(&format!("{label}{name}\n")),
            "{name} has no label"
        );
        for step in &steps {
            for (at, _) in step.match_indices("docker ") {
                let rest = &step[at..];
                let line = &rest[..rest.find('\n').unwrap_or(rest.len())];
                let creates = ["docker run ", "docker create ", "docker volume create "]
                    .iter()
                    .any(|kind| line.starts_with(kind));
                assert!(
                    !creates || line.contains("--label \"$TEST_LABEL\""),
                    "{name} makes an object with no label: {line}"
                );
            }
        }
    }
    // The copy containers of `image` and `arm64-emulated` go with their anonymous `/data`.
    let removals: Vec<String> = all
        .iter()
        .flat_map(|(_, job)| steps(job))
        .flat_map(|step| {
            step.lines()
                .map(str::trim)
                .filter(|line| line.starts_with("docker rm ") && line.contains("\"$id\""))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .collect();
    assert_eq!(
        removals, ["docker rm -v \"$id\""; 2],
        "a copy container keeps its volume"
    );
    let workflows = std::fs::read_dir(root().join(".github/workflows")).expect("the workflows");
    for entry in workflows {
        let path = entry.expect("an entry").path();
        let text = std::fs::read_to_string(&path).expect("a workflow");
        assert!(!text.contains("TADORU_RUNNER_ROOT"), "{}", path.display());
    }
}

/// In the first step of each job that tests on the runner, `recover` comes before `foreign`, and
/// `foreign` before the check of the ports. `unit` makes its marker right before the installer
/// runs, and runs no installer before.
#[test]
fn each_prelude_recovers_then_refuses_then_checks_ports() {
    let mut all = test_jobs();
    all.extend(runner_jobs());
    for (name, job) in &all {
        let prelude = steps(job)
            .into_iter()
            .find(|step| step.starts_with("name: Check the runner"))
            .unwrap_or_else(|| panic!("{name} has no step Check the runner"));
        let lines: Vec<&str> = prelude.lines().map(str::trim).collect();
        let at = |text: &str| lines.iter().position(|line| line.starts_with(text));
        let recover = at("packaging/runner.sh recover").expect("recover");
        let foreign = at("packaging/runner.sh foreign")
            .unwrap_or_else(|| panic!("{name} does not refuse foreign objects"));
        assert!(recover < foreign, "{name} refuses before it recovers");
        if let Some(ports) = at("packaging/runner.sh ports") {
            assert!(foreign < ports, "{name} checks the ports before it refuses");
        }
    }
    let (_, unit) = test_jobs()
        .into_iter()
        .find(|(name, _)| name == "unit")
        .expect("release.yml has a job unit");
    let lines: Vec<String> = steps(&unit)
        .iter()
        .flat_map(|step| {
            step.lines()
                .map(|line| line.trim().to_owned())
                .collect::<Vec<_>>()
        })
        .collect();
    let claim = lines
        .iter()
        .position(|line| line == "packaging/runner.sh claim")
        .expect("unit makes its marker");
    let first = lines
        .iter()
        .position(|line| line.contains("install.sh\" --binary"))
        .expect("unit runs the installer");
    assert_eq!(first, claim + 1, "unit installs before its marker");
}

/// `root-tests` of scheduled.yml recovers before any other check. It builds the binary from source,
/// checks again for an install that no test made, and installs it right after its marker. Only its
/// service test makes the marker of a disposable host, through `runner.sh disposable`, which records
/// it. The small tmpfs comes from `runner.sh tmpfs`, at its fixed mount point. Each test runs in
/// the transient unit `tadoru-root-tests.scope`, which the recovery stops by its name. No step
/// picks a process to kill by its command line. Last, a step that always runs recovers: it stops
/// that unit, and removes the marker and the tmpfs. No job of a release makes that marker. Each of
/// the three tests counts the tests that it names.
#[test]
fn the_root_tests_install_after_their_marker_and_drop_the_disposable_one() {
    let (_, job) = runner_jobs()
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
    let prelude = steps
        .iter()
        .find(|step| step.starts_with("name: Check the runner"))
        .expect("root-tests checks the runner");
    let first = prelude
        .lines()
        .map(str::trim)
        .skip_while(|line| *line != "set -euo pipefail")
        .nth(1);
    assert_eq!(
        first,
        Some("packaging/runner.sh recover"),
        "root-tests checks something before it recovers"
    );
    let build = lines
        .iter()
        .position(|line| line.ends_with("cargo build --release --bin tadoru"))
        .expect("root-tests builds the binary");
    let claim = at("packaging/runner.sh claim");
    let install = at("sudo packaging/install.sh --binary target/release/tadoru");
    assert!(
        build < claim,
        "root-tests installs a binary that it did not build"
    );
    assert_eq!(
        lines[claim - 1],
        "packaging/runner.sh foreign",
        "root-tests claims an install without a check right before"
    );
    assert_eq!(install, claim + 1, "root-tests installs before its marker");
    let made: Vec<&String> = lines
        .iter()
        .filter(|line| line.contains("runner.sh disposable"))
        .collect();
    assert_eq!(
        made,
        ["packaging/runner.sh disposable"],
        "root-tests makes the marker of a disposable host once"
    );
    let service = steps
        .iter()
        .position(|step| {
            step.starts_with("name: The packaged service keeps the query log in memory")
        })
        .expect("the service test");
    assert!(
        steps[service]
            .lines()
            .any(|line| line.trim() == "packaging/runner.sh disposable"),
        "the service test does not make its marker"
    );
    let small = steps
        .iter()
        .find(|step| step.contains("TADORU_TEST_SMALL_TMPFS"))
        .expect("the tmpfs tests");
    assert!(small.contains("small=$(\"$GITHUB_WORKSPACE/packaging/runner.sh\" tmpfs 96)\n"));
    for step in &steps {
        assert!(!step.contains("mount -t"), "root-tests mounts by itself");
        assert!(!step.contains("|| true\n") || !step.contains("umount"));
    }
    let unit = "systemd-run --scope --unit=tadoru-root-tests --collect";
    for (text, user) in [
        ("$TEST_BIN_service_memory", ""),
        (
            "$TEST_BIN_telemetry_memory",
            "--uid=\"$(id -u)\" --gid=\"$(id -g)\" ",
        ),
    ] {
        let step = steps
            .iter()
            .find(|step| step.contains(&format!("\"{text}\" --ignored")))
            .unwrap_or_else(|| panic!("root-tests does not run {text}"));
        let run = step
            .lines()
            .map(str::trim)
            .skip_while(|line| !line.starts_with("sudo "))
            .take_while(|line| !line.starts_with("2>&1"))
            .collect::<Vec<_>>()
            .join(" ")
            .replace(" \\ ", " ");
        assert!(
            run.contains(&format!(" {unit} {user}-- timeout ")),
            "root-tests runs {text} outside its unit: {run}"
        );
    }
    let last = steps.last().expect("a step");
    assert!(
        last.starts_with("name: Remove what the test made")
            && last.contains("if: always()")
            && last.contains("run: packaging/runner.sh recover"),
        "root-tests does not recover last"
    );
    for step in &steps {
        assert!(
            !step.contains("pgrep") && !step.contains("kill"),
            "root-tests picks a process to kill by itself"
        );
    }
    assert!(
        prelude.contains(" systemd-run\n"),
        "root-tests does not check for systemd-run"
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
    for name in ["release.yml", "ci.yml", "scheduled.yml"] {
        let text = workflow(name);
        assert!(
            !text.contains("touch /etc/tadoru-disposable-test-host"),
            "{name} makes the marker of a disposable host without its record"
        );
    }
    let release = release_workflow();
    assert!(
        !release.contains("tadoru-disposable-test-host")
            && !release.contains("runner.sh disposable"),
        "a job of a release makes the marker of a disposable host"
    );
}

/// The comparison with BIND puts the label of its job on its container, so the recovery of the
/// next job removes a container that a killed run left. A run by hand gets a label of its own.
#[test]
fn the_comparison_with_bind_labels_its_container() {
    let script =
        std::fs::read_to_string(root().join("differential/run.sh")).expect("differential/run.sh");
    assert!(script.contains("LABEL=${TEST_LABEL:-org.tadoru.test=local.$$.differential}\n"));
    let runs: Vec<&str> = script
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("docker run ") || line.starts_with("docker create "))
        .collect();
    assert_eq!(runs.len(), 2, "{runs:?}");
    for line in runs {
        assert!(line.contains(" --label \"$LABEL\" "), "{line}");
    }
}

/// scheduled.yml runs on a clock or by hand, and only on the self-hosted runner, with a read of the
/// checkout. Its runs share one group and never cancel a run that runs. Its jobs form one chain in
/// the order of the file, and each one runs even where the one before it failed. Each job runs only
/// for `main`. The input `suite` keeps each suite of the old extended checks, and each suite selects
/// a job.
#[test]
fn the_scheduled_checks_run_on_the_runner_in_one_chain() {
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
    for (at, (name, job)) in jobs.iter().enumerate() {
        let job = format!("\n{job}");
        assert!(
            job.contains("\n    runs-on: [self-hosted, Linux, X64]\n"),
            "{name} runs elsewhere"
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
        let body = steps(&job).join("\n");
        if name.contains("fuzz") {
            assert!(
                body.contains("packaging/runner.sh disk 20 \"$GITHUB_WORKSPACE\""),
                "{name} builds the fuzz targets with no check of the disk"
            );
        }
        assert!(
            !body.contains("sysctl"),
            "{name} changes a setting of the kernel"
        );
        assert!(!body.contains("apt-get"), "{name} installs a package");
        let condition = job
            .lines()
            .find_map(|line| line.strip_prefix("    if: "))
            .unwrap_or_else(|| panic!("{name} has no condition"));
        if at > 0 {
            assert!(
                job.contains(&format!("\n    needs: {}\n", jobs[at - 1].0)),
                "{name} does not follow {}",
                jobs[at - 1].0
            );
        }
        // Each job runs only for `main`, whatever the event: the copy of this file on `main` runs
        // nothing on the runner for a run by hand of another branch. The rest of the condition is
        // one group in parentheses, so no `||` can bypass the branch.
        let group = condition
            .strip_prefix("${{ !cancelled() && github.ref == 'refs/heads/main' && (")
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
/// `packaging/release/` and on `packaging/runner.sh`, which jactionlint does not read.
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
    let scripts = at("run: shellcheck packaging/release/*.sh packaging/runner.sh");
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
/// hash, checks that the version names that hash, and recovers on the self-hosted runner.
/// `ci passed` needs every other job, this one included, and fails where this one failed.
#[test]
fn image_source_builds_the_dockerfile_and_is_outside_the_gate() {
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
        "packaging/runner.sh recover",
        "run: packaging/runner.sh recover",
    ] {
        assert!(lines.contains(&line), "image-source lacks `{line}`");
    }
    let last = steps(job).pop().expect("a step");
    assert!(
        last.contains("if: always() && runner.environment == 'self-hosted'")
            && last.contains("run: packaging/runner.sh recover"),
        "image-source does not recover last: {last}"
    );
    assert!(
        job.contains("\n    if: github.event_name != 'pull_request'\n"),
        "image-source runs on a pull request"
    );
    gate_holds_every_job(&ci);
}

/// The jobs of ci.yml that a pull request skips on purpose.
const PUSH_ONLY: [&str; 2] = ["fuzz-replay", "image-source"];

/// `ci passed` needs every other job of ci.yml and names each once: in ALWAYS where it runs on
/// every event, and in PUSH_ONLY where a pull request skips it. Its script fails on a job that did
/// not succeed, and on a pull request alone it lets a job of PUSH_ONLY be skipped.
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
        let line = gate
            .lines()
            .find_map(|line| line.trim().strip_prefix(&format!("{key}: ")))
            .unwrap_or_else(|| panic!("ci passed has no {key}"));
        line.split_whitespace()
            .filter(|word| !matches!(*word, "${{" | "}}"))
            .map(|word| {
                word.strip_prefix("needs.")
                    .and_then(|rest| rest.strip_suffix(".result"))
                    .unwrap_or_else(|| panic!("{key} holds `{word}`"))
                    .to_owned()
            })
            .collect()
    };
    let always = named("ALWAYS");
    let push_only = named("PUSH_ONLY");
    assert_eq!(push_only, PUSH_ONLY, "PUSH_ONLY of ci passed");
    let mut both: Vec<&str> = always
        .iter()
        .chain(&push_only)
        .map(String::as_str)
        .collect();
    both.sort_unstable();
    let mut sorted = others.clone();
    sorted.sort_unstable();
    assert_eq!(both, sorted, "ci passed names each job it needs once");
    // A job of ALWAYS runs on a pull request, and a job of PUSH_ONLY does not.
    for (name, job) in &jobs {
        let skips = job.contains("\n    if: github.event_name != 'pull_request'\n");
        if push_only.contains(name) {
            assert!(skips, "{name} runs on a pull request");
        } else if name != "ci-passed" {
            assert!(!job.contains("\n    if:"), "{name} can skip");
        }
    }
    let check = gate
        .split("\n      - ")
        .nth(1)
        .expect("ci passed has a step")
        .to_owned();
    let script = publish_job::script(&check);
    for (event, always, push_only, passes) in [
        ("push", "success success success", "success success", true),
        ("push", "success success success", "success skipped", false),
        ("push", "success success success", "failure success", false),
        ("push", "success failure success", "success success", false),
        (
            "workflow_dispatch",
            "success success success",
            "skipped success",
            false,
        ),
        (
            "pull_request",
            "success success success",
            "skipped skipped",
            true,
        ),
        (
            "pull_request",
            "success success success",
            "success skipped",
            true,
        ),
        (
            "pull_request",
            "success success success",
            "failure skipped",
            false,
        ),
        (
            "pull_request",
            "success skipped success",
            "skipped skipped",
            false,
        ),
        (
            "pull_request",
            "success cancelled success",
            "skipped skipped",
            false,
        ),
    ] {
        let ran = std::process::Command::new("bash")
            .args(["--noprofile", "--norc", "-eo", "pipefail", "-c", &script])
            .env("EVENT", event)
            .env("ALWAYS", always)
            .env("PUSH_ONLY", push_only)
            .output()
            .expect("bash starts");
        assert_eq!(
            ran.status.success(),
            passes,
            "{event}: {always} and {push_only}"
        );
    }
}

/// A pull request runs no fuzz, not even a build: each job of ci.yml that runs cargo-fuzz is a
/// job of PUSH_ONLY. The console job runs the five checks of manual/console/building.md, with a
/// mise that its digest checks before it runs, and `ci passed` needs it.
#[test]
fn a_pull_request_runs_no_fuzz_and_the_console_checks() {
    let ci = workflow("ci.yml");
    let jobs = jobs(&ci);
    for (name, job) in &jobs {
        let job = steps(job).join("\n");
        if job.contains("fuzz run") || job.contains("fuzz build") || job.contains("cargo-fuzz") {
            assert!(
                PUSH_ONLY.contains(&name.as_str()),
                "{name} fuzzes on a pull request"
            );
        }
    }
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

/// Each install of cargo-fuzz on the runner names an exact version, so a push or a night builds no
/// newer release of crates.io on the runner of the releases.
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

/// Each install of cargo-deny on the runner names an exact version, the same in each file, so the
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

/// Each use of the cache action keeps `~/.cargo/bin` as it is. With the default, the save step of the
/// action removes the files that were there when it started, which includes `rustup` on a runner that
/// keeps its home between jobs. The first cache miss then broke every later job of the runner.
#[test]
fn each_use_of_the_cache_action_leaves_the_cargo_bin_of_the_runner_alone() {
    for name in ["ci.yml", "scheduled.yml", "release.yml"] {
        let text = workflow(name);
        let lines: Vec<&str> = text.lines().collect();
        for (at, line) in lines.iter().enumerate() {
            if !line.contains("uses: Swatinem/rust-cache@") {
                continue;
            }
            let step: Vec<&str> = lines[at + 1..]
                .iter()
                .copied()
                .take_while(|next| !next.trim_start().starts_with("- "))
                .collect();
            assert!(
                step.iter().any(|next| next.trim() == "cache-bin: false"),
                "{name} line {}: the cache action cleans ~/.cargo/bin",
                at + 1
            );
        }
    }
}

/// Each job of ci.yml runs a pull request on a hosted runner, and only a push on the self-hosted
/// runner: a pull request of Dependabot, or a run by hand, never reaches the runner that holds the
/// token of a release. ci.yml starts on no event that runs with the secrets of the repository for
/// the code of a pull request, and no job asks to write.
#[test]
fn a_pull_request_runs_each_job_of_ci_on_a_hosted_runner() {
    let ci = workflow("ci.yml");
    let routing = "    runs-on: ${{ github.event_name == 'push' && fromJSON('[\"self-hosted\",\"Linux\",\"X64\"]') || 'ubuntu-latest' }}";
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

/// The gate of `image-source` runs against a repository made here. A change under `console/` or of
/// `Cargo.lock` builds, a change under `crates/` alone does not, and a push with no earlier commit
/// builds. A push back to an older commit, and a push to a commit of another line, build where they
/// take a change away. A pull request compares its head with its base.
#[cfg(unix)]
#[test]
fn the_path_gate_of_image_source() {
    use std::process::Command;
    let ci = workflow("ci.yml");
    let (_, job) = jobs(&ci)
        .into_iter()
        .find(|(name, _)| name == "image-source")
        .expect("ci.yml has a job image-source");
    let gate = steps(&job)
        .into_iter()
        .find(|step| step.starts_with("name: Did a file of the image change"))
        .expect("the gate");
    let gate = publish_job::script(&gate);
    let dir = tempfile::tempdir().expect("a temporary directory");
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args([
                "-c",
                "user.name=test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .current_dir(dir.path())
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .output()
            .expect("git starts");
        assert!(out.status.success(), "git {args:?}");
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    };
    let commit = |path: &str| {
        let file = dir.path().join(path);
        std::fs::create_dir_all(file.parent().expect("a directory")).expect("a directory");
        std::fs::write(&file, path).expect("a file");
        git(&["add", "-A"]);
        git(&["commit", "-q", "-m", path]);
        git(&["rev-parse", "HEAD"])
    };
    git(&["init", "-q"]);
    let base = commit("README.md");
    let console = commit("console/src/main.ts");
    let crates = commit("crates/zone/src/lib.rs");
    let lock = commit("Cargo.lock");
    git(&["checkout", "-q", "-b", "other", &base]);
    let other = commit("crates/state/src/lib.rs");
    let zero = "0".repeat(40);
    for (event, before, after, build) in [
        ("push", base.as_str(), console.as_str(), "true"),
        ("push", console.as_str(), crates.as_str(), "false"),
        ("push", crates.as_str(), lock.as_str(), "true"),
        ("push", zero.as_str(), crates.as_str(), "true"),
        ("push", "", crates.as_str(), "true"),
        // Backward: the push takes the change of the console away.
        ("push", crates.as_str(), base.as_str(), "true"),
        // Divergent: the push moves to a line without the change of the console.
        ("push", crates.as_str(), other.as_str(), "true"),
        ("pull_request", base.as_str(), other.as_str(), "false"),
        ("pull_request", other.as_str(), crates.as_str(), "true"),
        ("pull_request", console.as_str(), crates.as_str(), "false"),
    ] {
        let output = dir.path().join("output");
        let _ = std::fs::remove_file(&output);
        let ran = Command::new("bash")
            .args(["--noprofile", "--norc", "-eo", "pipefail", "-c", &gate])
            .current_dir(dir.path())
            .env("EVENT", event)
            .env("BEFORE", before)
            .env("AFTER", after)
            .env("GITHUB_OUTPUT", &output)
            .env_remove("GIT_DIR")
            .status()
            .expect("bash starts");
        assert!(ran.success());
        let said = std::fs::read_to_string(&output).expect("an output");
        assert_eq!(
            said,
            format!("build={build}\n"),
            "{event} {before}..{after}"
        );
    }
}

/// glibc 2.31 is the Debian 11 of one index digest, so only a commit moves it.
#[test]
fn the_oldest_libc_is_pinned_by_digest() {
    let workflow = release_workflow();
    let named: Vec<&str> = workflow
        .match_indices("debian:bullseye")
        .map(|(at, _)| &workflow[at + "debian:bullseye".len()..])
        .collect();
    assert_eq!(named.len(), 2, "release.yml names Debian 11 twice");
    assert_eq!(named[0][..72], named[1][..72], "two digests of Debian 11");
    let digest = named[0]
        .strip_prefix("@sha256:")
        .expect("Debian 11 is named by its digest");
    assert!(
        digest.len() > 64
            && digest[..64]
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
            && digest[64..].starts_with('\n'),
        "the digest of Debian 11 is not 64 lower-case hexadecimal digits"
    );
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
    let witness = config::Node::default()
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

/// The unit, the installer and the compiled-in defaults name the same two roots.
///
/// This is the one that catches a real drift. A change to `Roots::platform_defaults` moves where
/// the server reads and writes, and neither a unit file nor a shell script fails to compile
/// because of it. The service then starts against paths the unit never allowed.
///
/// It reads the code as text rather than calling the function, because the function answers for
/// the platform it was compiled for. On macOS it answers `./data`, and the unit is a Linux file
/// either way.
#[test]
fn the_unit_and_the_installer_name_the_roots_the_code_compiles_in() {
    let source = root().join("crates/config/src/roots.rs");
    let text = std::fs::read_to_string(&source)
        .unwrap_or_else(|error| panic!("{}: {error}", source.display()));

    // The line after the platform test holds the three, in order: config, state, runtime.
    let after = text
        .split_once("target_os = \"linux\"")
        .map(|(_, rest)| rest)
        .expect("roots.rs decides the Linux defaults by target_os");
    let compiled: Vec<&str> = after
        .split('\n')
        .take(3)
        .flat_map(|line| line.split('"'))
        .filter(|piece| piece.starts_with('/'))
        .collect();
    assert_eq!(
        compiled.len(),
        3,
        "roots.rs no longer names three Linux paths in a row, and this test reads it as text: \
         {compiled:?}"
    );
    let (config, state, runtime) = (compiled[0], compiled[1], compiled[2]);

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

/// The image builds the console from `console/` in a Node stage, and the server with the feature
/// `console`, from the `console/out/` of that stage. The Node major is that of the root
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
    let major = from
        .split(" node:")
        .nth(1)
        .and_then(|rest| rest.split(['-', '.', ' ']).next())
        .expect("a tag");
    assert_eq!(
        major,
        tool("node"),
        "the Node of the image is not that of mise.toml"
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

    const VERSION: &str = "0.1.0-dev.7";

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
    fn run(dir: &Path, program: &str, args: &[&str]) -> String {
        let output = Command::new(program)
            .args(args)
            .current_dir(dir)
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_INDEX_FILE")
            .output()
            .expect("the tool starts");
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
            "{{\n  \"sha\": \"{sha}\",\n  \"kind\": \"main\",\n  \"tag\": \"v{VERSION}\",\n  \
             \"version\": \"{VERSION}\",\n  \"cargo_version\": \"0.1.0\",\n  \
             \"image\": \"ghcr.io/owner/tadoru\",\n  \"notes_from\": null,\n  \"run_id\": 1,\n  \
             \"run_number\": 7,\n  \"helper_sha256\": \"{}\"\n}}\n",
            "0".repeat(64)
        )
    }

    /// A checkout of one commit, and a payload of both machines that names it.
    struct Payload {
        dir: tempfile::TempDir,
        sha: String,
    }

    impl Payload {
        fn new() -> Self {
            let dir = tempfile::tempdir().expect("a temporary directory");
            let checkout = dir.path().join("checkout");
            std::fs::create_dir_all(dir.path().join("payload")).expect("the payload directory");
            std::fs::create_dir(&checkout).expect("the checkout");
            run(&checkout, "git", &["init", "-q"]);
            run(
                &checkout,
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
                    "payload",
                ],
            );
            let sha = run(&checkout, "git", &["rev-parse", "HEAD"])
                .trim()
                .to_owned();
            let payload = Self { dir, sha };
            for arch in ["amd64", "arm64"] {
                payload.archive(arch, &elf(arch), &[]);
            }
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

        fn sums(&self) {
            let names: Vec<String> = ["amd64", "arm64"]
                .map(|arch| format!("tadoru-{VERSION}-linux-{arch}.tar.gz"))
                .into();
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
        payload.refused(&payload.sha, host, None, "not the four files");
    }

    /// `--emulated` passes the payload of the other machine, with the lines of the job.
    #[test]
    fn an_emulated_payload_of_the_other_machine_passes() {
        let payload = Payload::new();
        let (_, other) = machines();
        let output = payload.unpack_with(&payload.sha, other, None, &["--emulated"]);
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
            elf(other)
        );
    }

    /// An emulated job on a runner of its own machine is no emulation.
    #[test]
    fn an_emulated_payload_of_the_host_machine_is_refused() {
        let payload = Payload::new();
        let (host, _) = machines();
        let message = "an emulated job tests";
        payload.refused_with(&payload.sha, host, None, &["--emulated"], message);
    }

    /// `--emulated` keeps the check of the sums, of the plan and of the ELF machine.
    #[test]
    fn an_emulated_payload_keeps_every_other_check() {
        let (host, other) = machines();
        let emulated = ["--emulated"];
        let payload = Payload::new();
        payload.archive(other, &elf(other), &["more"]);
        payload.refused_with(
            &payload.sha,
            other,
            None,
            &emulated,
            "SHA256SUMS does not list",
        );

        let payload = Payload::new();
        payload.archive(other, &elf(host), &[]);
        payload.sums();
        payload.refused_with(
            &payload.sha,
            other,
            None,
            &emulated,
            "has the ELF machine bytes",
        );

        let payload = Payload::new();
        let inner = plan(&payload.sha).replace(
            "  \"notes_from\": null,",
            "  \"notes_from\": {\n    \"sha\": \"x\"\n  },",
        );
        payload.write("plan.json", &inner);
        payload.refused_with(&payload.sha, other, None, &emulated, "is not the flat plan");
    }

    /// A fifth argument other than `--emulated` is a usage error.
    #[test]
    fn a_fifth_argument_other_than_emulated_is_refused() {
        let payload = Payload::new();
        let (host, _) = machines();
        for more in [["--emulate"], [""]] {
            payload.refused_with(&payload.sha, host, None, &more, "usage: unpack-payload.sh");
        }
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

    /// `publish` needs the tests, runs on the self-hosted runner, holds two write permissions and
    /// no more, and is the one writer of its job group.
    #[test]
    fn publish_runs_after_the_tests_as_the_one_writer() {
        let job = job();
        for line in [
            "needs: [plan, build, image, unit, oldest-libc, arm64-emulated]",
            "if: github.event_name == 'push' || github.event_name == 'workflow_run' || inputs.publish == true",
            "runs-on: [self-hosted, Linux, X64]",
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
            "contents: write packages: write"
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
            3,
            "publish downloads the plan, the helper and the payload"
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
        ] {
            let line = format!("artifact-ids: ${{{{ {id} }}}}");
            assert!(
                step(&job, name).lines().any(|found| found.trim() == line),
                "{name} takes another artifact"
            );
        }
    }

    /// The order of the gates, the token only where a script needs it, no expression inside a
    /// script, the same helper check as `build`, and the stop flag on the draft alone.
    #[test]
    fn publish_checks_its_tools_and_logs_in_before_the_helper() {
        let job = job();
        assert_eq!(
            names(&job),
            [
                "Name the files",
                "Check the tools",
                "Check gh",
                "Check skopeo",
                "Download the plan",
                "Download the helper",
                "Download the payload",
                "Check the helper",
                "Log in to the registry",
                "Publish the draft",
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
        assert!(script(&step(&job, "Publish the draft")).contains("--stop-after-upload"));
        assert!(!script(&step(&job, "Publish the release")).contains("--stop-after-upload"));
        let skopeo = std::fs::read_to_string(root().join("xtask/src/registry.rs"))
            .expect("the registry module of xtask");
        let env = step_env(&step(&job, "Check skopeo"));
        for (name, value) in [
            ("SKOPEO", "/usr/local/bin/skopeo"),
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
    }

    /// Each helper step outlasts the phases of the helper, and the job outlasts its steps, so the
    /// helper names its own failure and the cleanup has its time.
    #[test]
    fn publish_gives_the_helper_the_time_of_its_phases() {
        let job = job();
        let first = seconds("publish.rs", "first:");
        let settle = seconds("publish.rs", "settle:");
        let json = seconds("publish/write.rs", "pub(super) const JSON_WRITE:");
        let prune = seconds("publish.rs", "prune:");
        let upload = seconds("publish/write.rs", "const UPLOAD:");
        let push = seconds("publish/write.rs", "const PUSH:");
        let payload = 15 * 60;
        // The first read, two comparisons, and per write its guard read, its wait, the write and
        // the read after it.
        let start = 3 * first;
        let draft = start
            + (settle + first + settle + json + settle)
            + 3 * (3 * settle + json)
            + 3 * (3 * settle + upload)
            + (2 * settle + push);
        let release = start + (3 * settle + json) + settle;
        // Pruning: the owner, the package and its versions, then its own time. A version starts
        // only where its worst case is left: the read of its release, and per object a read, a
        // wait, the deletion and a read after it, with one more read for the tag.
        let version = settle + 3 * (3 * settle + json) + settle;
        assert!(prune >= version, "pruning has no time for one version");
        let pruning = 3 * first + prune;
        assert!(minutes(&step(&job, "Publish the draft")) * 60 >= draft + payload);
        assert!(minutes(&step(&job, "Publish the release")) * 60 >= release + pruning + payload);
        let total: u64 = steps(&job).iter().map(|step| minutes(step)).sum();
        let limit: u64 = job
            .lines()
            .find_map(|line| line.strip_prefix("    timeout-minutes: "))
            .expect("the job has a limit")
            .parse()
            .expect("minutes");
        assert!(
            limit >= total,
            "the job limit {limit} is below its steps, {total}"
        );
    }

    /// A run by hand refuses `stop_after_upload` without `publish`, before the build.
    #[test]
    fn the_plan_refuses_a_stop_without_publication() {
        let (_, plan) = jobs(&release_workflow())
            .into_iter()
            .find(|(name, _)| name == "plan")
            .expect("release.yml has a job plan");
        let inputs = step(&plan, "Check the inputs");
        assert_eq!(
            names(&plan).first().map(String::as_str),
            Some("Check the inputs")
        );
        for (publish, stop, passes) in [
            ("false", "false", true),
            ("true", "false", true),
            ("true", "true", true),
            ("false", "true", false),
        ] {
            let ran = Command::new("bash")
                .args([
                    "--noprofile",
                    "--norc",
                    "-eo",
                    "pipefail",
                    "-c",
                    &script(&inputs),
                ])
                .env("PUBLISH", publish)
                .env("STOP_AFTER_UPLOAD", stop)
                .output()
                .expect("bash starts");
            assert_eq!(
                ran.status.success(),
                passes,
                "publish {publish}, stop {stop}"
            );
        }
    }

    const SUMS: &str = "1111111111111111111111111111111111111111111111111111111111111111";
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
    const FAKE_HELPER: &str = "#!/bin/sh\necho \"helper $*\" >> \"$FAKE/log\"\necho \"sees-helper SEES tmp=$TMPDIR\" >> \"$FAKE/log\"\ncase \"$4\" in\ndraft) echo next=publish ;;\nfinal) echo \"$FAKE_VERIFIED\"; exit \"${FAKE_FINAL_EXIT:-0}\" ;;\nesac\n";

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
            // runs the skopeo of the setup alone.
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
            write(
                &fake.join("usr-local-bin/skopeo"),
                &sees(FAKE_SKOPEO),
                0o755,
            );
            write(&fake.join("policy.json"), "{}", 0o644);
            write(&fake.join("skopeo"), "skopeo version 1.13.3\n", 0o644);
            write(&fake.join("log"), "", 0o644);
            write(&fake.join("helper"), &sees(FAKE_HELPER), 0o644);
            std::fs::create_dir(dir.path().join("temp")).expect("the runner's temp");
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
                (
                    "FAKE_VERIFIED",
                    "verified=v0.1.0-dev.7\npruned_count=0\npruned_remaining=0".to_owned(),
                ),
                ("GH_SHA256", digest),
                ("SKOPEO", format!("{fake_dir}/usr-local-bin/skopeo")),
                ("POLICY", format!("{fake_dir}/policy.json")),
                ("HOME", format!("{temp}/release-home")),
                ("GH_CONFIG_DIR", format!("{temp}/release-home/gh")),
                ("REGISTRY_USER", "owner".to_owned()),
                ("REGISTRY_PASSWORD", "the-token".to_owned()),
                ("GH_TOKEN", "the-token".to_owned()),
                ("SUMS", SUMS.to_owned()),
                ("IMAGE_DIGEST", DIGEST.to_owned()),
                ("STOP_AFTER_UPLOAD", "false".to_owned()),
            ] {
                runner.vars.insert(name.to_owned(), value);
            }
            Some(runner)
        }

        fn set(&mut self, name: &str, value: &str) -> &mut Self {
            self.vars.insert(name.to_owned(), value.to_owned());
            self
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
                        "3".repeat(40),
                        self.sha256(&self.path("fake/helper"))
                    );
                    write(&temp.join("release-plan/plan.json"), &plan, 0o644);
                }
                "Download the helper" => {
                    let helper = std::fs::read_to_string(self.path("fake/helper")).expect("helper");
                    write(&temp.join("release-helper/xtask"), &helper, 0o644);
                }
                "Download the payload" => {
                    std::fs::create_dir_all(temp.join("release-payload")).expect("the payload");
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
        /// failed, if one did.
        fn job(&self) -> Option<String> {
            let mut failed = None;
            let mut cleanup = None;
            for step in steps(&self.job) {
                let name = step.lines().next().unwrap_or_default();
                let name = name.strip_prefix("name: ").unwrap_or(name).to_owned();
                if step.contains("if: always()") {
                    cleanup = Some(step);
                } else if failed.is_some() {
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

        /// The calls of the helper.
        fn helper(&self) -> Vec<String> {
            self.log()
                .lines()
                .filter_map(|line| line.strip_prefix("helper "))
                .map(str::to_owned)
                .collect()
        }
    }

    fn stage(stage: &str, temp: &Path) -> String {
        format!(
            "release publish --stage {stage} --plan {t}/release-plan/plan.json --payload {t}/release-payload --sums {SUMS} --image-digest {DIGEST}",
            t = temp.display()
        )
    }

    #[test]
    fn a_job_whose_gates_pass_runs_both_stages_and_removes_its_login() {
        let Some(runner) = Runner::new() else { return };
        assert_eq!(runner.job(), None);
        let temp = runner.temp();
        assert_eq!(
            runner.helper(),
            [stage("draft", &temp), stage("final", &temp)]
        );
        let log = runner.log();
        assert_eq!(log.matches("curl ").count(), 1, "{log}");
        assert!(!log.contains("apt-get"), "{log}");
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
    fn the_stop_after_the_uploads_goes_to_the_draft_alone() {
        let Some(mut runner) = Runner::new() else {
            return;
        };
        runner.set("STOP_AFTER_UPLOAD", "true");
        assert_eq!(runner.job(), None);
        let temp = runner.temp();
        let draft = format!("{} --stop-after-upload", stage("draft", &temp));
        assert_eq!(runner.helper(), [draft, stage("final", &temp)]);
    }

    #[test]
    fn the_summary_names_what_pruning_deleted_and_left() {
        let Some(mut runner) = Runner::new() else {
            return;
        };
        let lines = [
            "verified=v0.1.0-dev.30",
            "pruned_version=v0.1.0-dev.8",
            "pruned_version=v0.1.0-dev.9",
            "kept_version=v0.1.0-dev.10 reason=download-limit",
            "orphan_tag=v0.1.0-dev.5",
            "orphan_image=0.1.0-dev.6",
            "pruned_count=2",
            "pruned_remaining=3",
        ];
        runner.set("FAKE_VERIFIED", &lines.join("\n"));
        assert_eq!(runner.job(), None);
        let summary = std::fs::read_to_string(runner.temp().join("summary")).expect("a summary");
        assert_eq!(
            summary,
            "### Published v0.1.0-dev.30\nPruned 2 dev versions.\n- v0.1.0-dev.8\n- v0.1.0-dev.9\n\
             3 dev versions wait for the next run.\nThese dev versions stay whole:\n\
             - v0.1.0-dev.10 reason=download-limit\nThese tags and images are below the floor and \
             have no release. Pruning never\ndeletes them. Delete them by hand:\n\
             - tag v0.1.0-dev.5\n- image 0.1.0-dev.6\n"
        );
        // A pruning that fails after a deletion: the step fails, and its summary names the
        // release and what pruning deleted.
        let Some(mut runner) = Runner::new() else {
            return;
        };
        runner.set(
            "FAKE_VERIFIED",
            "verified=v0.1.0-dev.30\norphan_tag=v0.1.0-dev.5\npruned_version=v0.1.0-dev.8",
        );
        runner.set("FAKE_FINAL_EXIT", "1");
        assert_eq!(runner.job().as_deref(), Some("Publish the release"));
        let summary = std::fs::read_to_string(runner.temp().join("summary")).expect("a summary");
        assert_eq!(
            summary,
            "### Published v0.1.0-dev.30\nPruning failed; the log of this step says why. \
             Before that, it deleted:\n- v0.1.0-dev.8\nThese tags and images are below the \
             floor and have no release. Pruning never\ndeletes them. Delete them by hand:\n\
             - tag v0.1.0-dev.5\n"
        );
        // Without the counts of pruning, the step fails.
        let Some(mut runner) = Runner::new() else {
            return;
        };
        runner.set("FAKE_VERIFIED", "verified=v0.1.0-dev.30");
        assert_eq!(runner.job().as_deref(), Some("Publish the release"));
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
            assert_eq!(seen.len(), 2, "{answer}");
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

    /// A skopeo that is not the one of the setup stops the job at "Check skopeo", before the
    /// helper: none, another version, one that hangs, one of another owner, one that others can
    /// write, and no policy beside it.
    #[test]
    fn a_skopeo_that_is_not_the_setup_stops_the_job() {
        type Change = fn(&mut Runner);
        let cases: [(&str, Change); 6] = [
            ("missing", |runner| {
                std::fs::remove_file(runner.path("fake/usr-local-bin/skopeo")).expect("gone");
            }),
            ("version", |runner| {
                write(
                    &runner.path("fake/skopeo"),
                    "skopeo version 1.14.0\n",
                    0o644,
                );
            }),
            ("hang", |runner| {
                let skopeo = runner.path("fake/usr-local-bin/skopeo");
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
        assert_eq!(seen.len(), 3, "the login and two stages");
        for line in seen {
            assert!(line.starts_with(&want), "{line}");
        }
    }

    /// `build` checks its floor of free disk and removes the builders of earlier runs, before it
    /// makes its own builder.
    #[test]
    fn build_checks_its_disk_and_removes_old_builders() {
        let (_, build) = jobs(&release_workflow())
            .into_iter()
            .find(|(name, _)| name == "build")
            .expect("release.yml has a job build");
        let check = script(&step(&build, "Check the runner"));
        assert!(check.contains("packaging/runner.sh disk 30 /var/lib/docker \"$RUNNER_TEMP\""));
        assert!(check.contains(
            "packaging/runner.sh builders tadoru-release- \"tadoru-release-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT\""
        ));
        let names = names(&build);
        let at = |name: &str| names.iter().position(|found| found == name).expect(name);
        assert!(at("Check the runner") < at("Build the image"));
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

/// `packaging/runner.sh` run for real against fake `docker`, `sudo`, `systemctl`, `getent`,
/// `userdel`, `groupdel`, `ss`, `ps` and `df`, with the paths of the file system under a
/// temporary root. The fakes keep the containers, the volumes, the tags and the install in files.
#[cfg(unix)]
mod runner_script {
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    use super::root;

    /// The tools that the script and the fakes call besides the fakes.
    const TOOLS: [&str; 21] = [
        "sh", "awk", "bash", "cat", "chown", "cut", "dirname", "env", "grep", "head", "id", "ls",
        "mkdir", "mv", "rm", "rmdir", "sed", "touch", "tr", "true", "wc",
    ];

    /// A fake docker. `ps` and `volume ls` list every object, and apply `--filter label=` only
    /// where it is given. `rm` drops the anonymous volumes only with `-v`. `FAKE_DOCKER_FAIL` names
    /// the calls that fail as a Docker that does not answer: `ps`, `volume-ls`, `image-ls`,
    /// `inspect`, `buildx-ls`, `buildx-inspect`, and the removals `container`, `volume`, `image`,
    /// `builder`. A container with a file `stale` is listed by the filter but reads no label.
    const FAKE_DOCKER: &str = r#"#!/bin/sh
d="$FAKE/docker"
echo "docker $*" >> "$FAKE/log"
eval "last=\${$#}"
fails() { case " ${FAKE_DOCKER_FAIL:-} " in *" $1 "*) return 0 ;; esac; return 1; }
down() { echo "Cannot connect to the Docker daemon" >&2; exit 1; }
filtered=no
case " $* " in *" --filter label=org.tadoru.test "*) filtered=yes ;; esac
find_container() {
  for c in "$d"/containers/*; do
    [ -d "$c" ] || continue
    if [ "${c##*/}" = "$1" ] || [ "$(cat "$c/name")" = "$1" ]; then echo "$c"; return 0; fi
  done
  return 1
}
drop() { { grep -vxF "$1" "$2" || true; } > "$2.new"; mv "$2.new" "$2"; }
case "$1" in
ps) fails ps && down
  for c in "$d"/containers/*; do
    [ -d "$c" ] || continue
    if [ "$filtered" = no ] || [ -f "$c/label" ] || [ -f "$c/stale" ]; then echo "${c##*/}"; fi
  done; exit 0 ;;
container) fails inspect && down
  [ -n "${FAKE_DOCKER_WARN:-}" ] && echo "WARNING: Error loading config file: $FAKE_DOCKER_WARN" >&2
  c=$(find_container "$last") || { echo "Error: No such container: $last" >&2; exit 1; }
  cat "$c/label" 2>/dev/null; echo ;;
rm) fails container && exit 1
  c=$(find_container "$last") || exit 1
  case " $* " in *" -v "*|*" --volumes "*)
    for v in $(cat "$c/anonymous" 2>/dev/null); do rm -rf "$d/volumes/$v"; done ;;
  esac
  rm -rf "$c" ;;
volume) case "$2" in
  ls) fails volume-ls && down
    for v in "$d"/volumes/*; do
      [ -d "$v" ] || continue
      if [ "$filtered" = no ] || [ -f "$v/label" ]; then echo "${v##*/}"; fi
    done; exit 0 ;;
  inspect) fails inspect && down
    [ -n "${FAKE_DOCKER_WARN:-}" ] && echo "WARNING: Error loading config file: $FAKE_DOCKER_WARN" >&2
    [ -d "$d/volumes/$last" ] || { echo "Error: No such volume: $last" >&2; exit 1; }
    cat "$d/volumes/$last/label" 2>/dev/null; echo ;;
  rm) fails volume && exit 1; [ -d "$d/volumes/$last" ] || exit 1; rm -rf "$d/volumes/$last" ;;
  esac ;;
image) case "$2" in
  ls) fails image-ls && down; grep "^$last:" "$d/images"; exit 0 ;;
  rm) fails image && exit 1; grep -qxF "$last" "$d/images" || exit 1; drop "$last" "$d/images" ;;
  esac ;;
buildx) case "$2" in
  ls) fails buildx-ls && down; cat "$d/builders" "$d/nodes" ;;
  inspect) fails buildx-inspect && down
    grep -qxF "$last" "$d/builders" || { echo "ERROR: no builder \"$last\" found" >&2; exit 1; } ;;
  rm) fails builder && exit 1; drop "$last" "$d/builders" ;;
  esac ;;
run) echo "$FAKE_UNAME" ;;
*) exit 9 ;;
esac
"#;
    /// A fake systemctl. `show` reads a unit file of /etc, /usr/lib or /run, and the flags
    /// `enabled`, `active` and `failed`. `FAKE_FAIL` names the calls that fail, as
    /// `systemctl-show`.
    const FAKE_SYSTEMCTL: &str = r#"#!/bin/sh
echo "systemctl $*" >> "$FAKE/log"
case " ${FAKE_FAIL:-} " in *" systemctl-$1 "*) exit 1 ;; esac
# The unit of the root tests: the file `scope` holds its state, `active` or `failed`, and a stop
# leaves it running where the file `scope-stays` is there.
case " $* " in
*" tadoru-root-tests.scope "*)
  case "$1" in
  show)
    if [ -f "$FAKE/scope" ]; then
      printf 'LoadState=loaded\nActiveState=%s\n' "$(cat "$FAKE/scope")"
    else
      printf 'LoadState=not-found\nActiveState=inactive\n'
    fi ;;
  stop) [ -f "$FAKE/scope-stays" ] || ! grep -qx active "$FAKE/scope" 2>/dev/null || rm -f "$FAKE/scope" ;;
  reset-failed) rm -f "$FAKE/scope" ;;
  *) exit 1 ;;
  esac
  exit 0 ;;
esac
unit="$TADORU_RUNNER_ROOT/etc/systemd/system/tadoru.service"
known() { [ -f "$unit" ] || [ -f "$FAKE/active" ] || [ -f "$FAKE/failed" ]; }
case "$1" in
stop) known || exit 5; rm -f "$FAKE/active" ;;
disable) [ -f "$unit" ] || exit 1; rm -f "$FAKE/enabled" ;;
daemon-reload) ;;
reset-failed) known || exit 1; rm -f "$FAKE/failed" ;;
is-active) [ -f "$FAKE/active" ] ;;
is-enabled) [ -f "$FAKE/enabled" ] ;;
is-failed) [ -f "$FAKE/failed" ] ;;
is-system-running) cat "$FAKE/system"; [ "$(cat "$FAKE/system")" = running ] ;;
show)
  load=not-found
  for dir in etc/systemd/system usr/lib/systemd/system run/systemd/system; do
    [ -f "$TADORU_RUNNER_ROOT/$dir/tadoru.service" ] && load=loaded
  done
  if [ -f "$FAKE/active" ] || [ -f "$FAKE/failed" ]; then load=loaded; fi
  file=""
  [ "$load" = loaded ] && file=disabled
  [ -f "$FAKE/enabled" ] && file=enabled
  active=inactive
  [ -f "$FAKE/failed" ] && active=failed
  [ -f "$FAKE/active" ] && active=active
  printf 'LoadState=%s\nUnitFileState=%s\nActiveState=%s\n' "$load" "$file" "$active" ;;
*) exit 1 ;;
esac
"#;
    const FAKE_SS: &str = r#"#!/bin/sh
case " ${FAKE_FAIL:-} " in *" ss "*) exit 1 ;; esac
case "$1" in *u) cat "$FAKE/ss-udp" 2>/dev/null ;; *) cat "$FAKE/ss-tcp" 2>/dev/null ;; esac
for c in "$FAKE"/docker/containers/*; do
  [ -f "$c/port" ] && echo "UNCONN 0 0 $(cat "$c/port") 0.0.0.0:*"
done
[ -f "$FAKE/active" ] && echo "UNCONN 0 0 127.0.0.1:53 0.0.0.0:*"
exit 0
"#;
    /// `getent DATABASE NAME`, and `userdel` and `groupdel` that drop the name from the files of
    /// the account and the group. `userdel` drops the group of the account too, as Debian does.
    const FAKE_GETENT: &str = "#!/bin/sh\ncase \" ${FAKE_FAIL:-} \" in *\" getent \"*) exit 1 ;; esac\ngrep -qxF \"$2\" \"$FAKE/$1\" 2>/dev/null || exit 2\necho \"$2:x:999:\"\n";
    const FAKE_USERDEL: &str = "#!/bin/sh\necho \"userdel $*\" >> \"$FAKE/log\"\ncase \" ${FAKE_FAIL:-} \" in *\" userdel \"*) exit 1 ;; esac\nfor f in passwd group; do { grep -vxF \"$1\" \"$FAKE/$f\" || true; } > \"$FAKE/$f.new\"; mv \"$FAKE/$f.new\" \"$FAKE/$f\"; done\n";
    const FAKE_GROUPDEL: &str = "#!/bin/sh\necho \"groupdel $*\" >> \"$FAKE/log\"\n{ grep -vxF \"$1\" \"$FAKE/group\" || true; } > \"$FAKE/group.new\"\nmv \"$FAKE/group.new\" \"$FAKE/group\"\n";
    const FAKE_SUDO: &str =
        "#!/bin/sh\n[ \"$1\" = -n ] && shift\n[ -f \"$FAKE/nosudo\" ] && exit 1\nexec env \"$@\"\n";
    const FAKE_PS: &str = "#!/bin/sh\ncat \"$FAKE/pid1\"\n";
    /// A fake `mount -t TYPE -o OPTIONS SOURCE DIR` and `umount DIR`, which keep the table of
    /// mounts in `proc/self/mounts` of the root. `FAKE_FAIL` names `mount` or `umount` to fail.
    const FAKE_MOUNT: &str = r#"#!/bin/sh
echo "mount $*" >> "$FAKE/log"
case " ${FAKE_FAIL:-} " in *" mount "*) exit 32 ;; esac
eval "dir=\${$#}"
echo "$5 $dir tmpfs rw,$4 0 0" >> "$TADORU_RUNNER_ROOT/proc/self/mounts"
"#;
    const FAKE_UMOUNT: &str = r#"#!/bin/sh
echo "umount $*" >> "$FAKE/log"
case " ${FAKE_FAIL:-} " in *" umount "*) echo "umount: $1: target is busy." >&2; exit 32 ;; esac
# A test that still runs in the unit of the root tests holds the tmpfs.
if grep -qx active "$FAKE/scope" 2>/dev/null; then echo "umount: $1: target is busy." >&2; exit 32; fi
table="$TADORU_RUNNER_ROOT/proc/self/mounts"
awk -v at="$1" '$2 != at' "$table" > "$table.new"
mv "$table.new" "$table"
"#;
    const FAKE_DF: &str = "#!/bin/sh\ncase \" ${FAKE_FAIL:-} \" in *\" df \"*) exit 1 ;; esac\necho 'Filesystem 1024-blocks Used Available Capacity Mounted'\necho \"/dev/x 1 1 $FAKE_DF_KB 1% /\"\n";

    fn write(path: &Path, text: &str, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("the directory");
        std::fs::write(path, text).expect("the file");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("the mode");
    }

    fn which(tool: &str) -> PathBuf {
        std::env::var_os("PATH")
            .and_then(|path| {
                std::env::split_paths(&path)
                    .map(|dir| dir.join(tool))
                    .find(|candidate| candidate.is_file())
            })
            .unwrap_or_else(|| panic!("this host has no {tool}"))
    }

    /// The runner of the tests: its fakes, its root, and the state of the fakes.
    pub(super) struct Runner {
        dir: tempfile::TempDir,
        vars: Vec<(String, String)>,
    }

    /// A test install: the paths of the job `unit` and the account, its group, and its unit.
    pub(super) const INSTALL: [&str; 6] = [
        "etc/systemd/system/tadoru.service",
        "usr/bin/tadoru",
        "etc/tadoru/server.toml",
        "var/lib/tadoru/setup-token",
        "run/tadoru/api.sock",
        "tmp/server.toml",
    ];

    impl Runner {
        pub(super) fn new() -> Self {
            let dir = tempfile::tempdir().expect("a temporary directory");
            let bin = dir.path().join("bin");
            std::fs::create_dir(&bin).expect("bin");
            for tool in TOOLS {
                std::os::unix::fs::symlink(which(tool), bin.join(tool)).expect("a link");
            }
            for (name, text) in [
                ("docker", FAKE_DOCKER),
                ("systemctl", FAKE_SYSTEMCTL),
                ("ss", FAKE_SS),
                ("getent", FAKE_GETENT),
                ("userdel", FAKE_USERDEL),
                ("useradd", "#!/bin/sh\n"),
                ("groupdel", FAKE_GROUPDEL),
                ("sudo", FAKE_SUDO),
                ("ps", FAKE_PS),
                ("df", FAKE_DF),
                ("mount", FAKE_MOUNT),
                ("umount", FAKE_UMOUNT),
                ("sleep", "#!/bin/sh\n"),
            ] {
                write(&bin.join(name), text, 0o755);
            }
            let runner = Self {
                dir,
                vars: Vec::new(),
            };
            for (name, text) in [
                ("log", ""),
                ("passwd", ""),
                ("group", ""),
                ("pid1", "systemd\n"),
                ("system", "running\n"),
                ("docker/images", ""),
                ("docker/builders", ""),
                ("docker/nodes", ""),
            ] {
                write(&runner.fake(name), text, 0o644);
            }
            std::fs::create_dir_all(runner.fake("docker/containers")).expect("containers");
            std::fs::create_dir_all(runner.fake("docker/volumes")).expect("volumes");
            std::fs::create_dir_all(runner.path("root/etc")).expect("the root");
            std::fs::create_dir_all(runner.path("root/var/lib")).expect("the root");
            runner
        }

        pub(super) fn path(&self, name: &str) -> PathBuf {
            self.dir.path().join(name)
        }

        /// The owner of the root, which stands in for root.
        fn owner(&self) -> u32 {
            use std::os::unix::fs::MetadataExt;
            self.dir.path().metadata().expect("the root").uid()
        }

        pub(super) fn fake(&self, name: &str) -> PathBuf {
            self.path("fake").join(name)
        }

        pub(super) fn set(&mut self, name: &str, value: &str) {
            self.vars.push((name.to_owned(), value.to_owned()));
        }

        pub(super) fn log(&self) -> String {
            std::fs::read_to_string(self.fake("log")).expect("the log")
        }

        /// A container `id` named `name`, with a label of a test or none, the port that it
        /// holds, and its anonymous volumes.
        pub(super) fn container(&self, id: &str, name: &str, label: bool, port: &str) {
            let dir = self.fake("docker/containers").join(id);
            write(&dir.join("name"), name, 0o644);
            if label {
                write(&dir.join("label"), "1.1.image", 0o644);
            }
            if !port.is_empty() {
                write(&dir.join("port"), port, 0o644);
            }
        }

        pub(super) fn volume(&self, name: &str, label: bool) {
            let dir = self.fake("docker/volumes").join(name);
            std::fs::create_dir_all(&dir).expect("a volume");
            if label {
                write(&dir.join("label"), "1.1.image", 0o644);
            }
        }

        pub(super) fn tag(&self, tag: &str) {
            let images = self.fake("docker/images");
            let text = std::fs::read_to_string(&images).expect("the images");
            write(&images, &format!("{text}{tag}\n"), 0o644);
        }

        /// A file of the root.
        pub(super) fn file(&self, path: &str) {
            write(&self.path("root").join(path), "x", 0o644);
        }

        /// The whole install of the job `unit`, with its marker, the service running.
        pub(super) fn install(&self) {
            self.file("etc/tadoru-packaging-test");
            for path in INSTALL {
                self.file(path);
            }
            write(&self.fake("passwd"), "tadoru\n", 0o644);
            write(&self.fake("group"), "tadoru\n", 0o644);
            write(&self.fake("active"), "", 0o644);
            write(&self.fake("enabled"), "", 0o644);
        }

        pub(super) fn exists(&self, path: &str) -> bool {
            self.path("root").join(path).exists()
        }

        /// Runs `script` with the shell, as a step of a job runs it.
        pub(super) fn shell(&self, script: &str) -> Output {
            self.shell_of("sh", script)
        }

        /// Runs `script` with the program `shell` of the fakes.
        pub(super) fn shell_of(&self, shell: &str, script: &str) -> Output {
            let mut command = Command::new(self.path("bin").join(shell));
            command
                .args(["-c", script])
                .current_dir(root())
                .env_clear()
                .env("PATH", self.path("bin"))
                .env("HOME", self.path("home"))
                .env("FAKE", self.path("fake"))
                .env("TADORU_RUNNER_ROOT", self.path("root"))
                .env("TADORU_RUNNER_OWNER", self.owner().to_string())
                .env("TEST_LABEL", "org.tadoru.test=1.1.test");
            for (name, value) in &self.vars {
                command.env(name, value);
            }
            let out = command.output().expect("sh starts");
            eprintln!(
                "{script}\n{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            out
        }

        /// Runs `runner.sh` with `args`, and its status and output.
        pub(super) fn run(&self, args: &str) -> (bool, String) {
            let out = self.shell(&format!("packaging/runner.sh {args}"));
            (
                out.status.success(),
                String::from_utf8_lossy(&out.stdout).into_owned(),
            )
        }

        pub(super) fn passes(&self, args: &str) -> String {
            let (passed, said) = self.run(args);
            assert!(passed, "runner.sh {args} failed: {said}");
            said
        }

        pub(super) fn refuses(&self, args: &str, message: &str) {
            let (passed, said) = self.run(args);
            assert!(!passed, "runner.sh {args} passed: {said}");
            assert!(
                said.contains(&format!("::error::{message}")) || said.contains(message),
                "runner.sh {args} did not say `{message}`: {said}"
            );
        }
    }

    /// A container and a volume with a name of the tests and no label. `foreign` refuses them, and
    /// `recover` leaves them.
    #[test]
    fn an_object_with_a_name_of_the_tests_and_no_label_stays() {
        let runner = Runner::new();
        runner.container("c1", "tadoru", false, "");
        runner.volume("tadoru-data", false);
        runner.refuses(
            "foreign",
            "a container named tadoru is there, and no test made it",
        );
        runner.refuses(
            "foreign",
            "a volume named tadoru-data is there, and no test made it",
        );
        runner.passes("recover");
        assert!(runner.fake("docker/containers/c1").exists());
        assert!(runner.fake("docker/volumes/tadoru-data").exists());
        assert!(!runner.log().contains("docker rm"), "{}", runner.log());

        // The filter lists an object whose label, read again, is not there: it stays, and the
        // recovery fails rather than say that nothing is left.
        let runner = Runner::new();
        runner.container("c3", "tadoru-stale", false, "");
        write(&runner.fake("docker/containers/c3/stale"), "", 0o644);
        runner.refuses("recover", "a container of a test is left: c3");
        assert!(runner.fake("docker/containers/c3").exists());
        assert!(!runner.log().contains("docker rm"), "{}", runner.log());
    }

    /// The leftovers of every test job at once: a labelled container on port 53, a labelled
    /// volume, a test tag, and a marked install whose service runs.
    pub(super) fn leftovers(runner: &Runner) {
        runner.container("c53", "tadoru-53", true, "127.0.0.1:53");
        runner.volume("tadoru-data", true);
        runner.tag("tadoru-test:ci");
        runner.install();
    }

    /// The prelude recovers the leftovers of every other job before it checks the ports.
    #[test]
    fn the_prelude_recovers_what_any_test_job_left() {
        let runner = Runner::new();
        leftovers(&runner);
        runner.refuses("ports 53 5300", "127.0.0.1:53 holds port 53");
        runner.passes("recover");
        runner.passes("foreign");
        runner.passes("ports 53 5300");
        assert!(!runner.exists("etc/tadoru-packaging-test"));
        for path in INSTALL {
            assert!(!runner.exists(path), "{path}");
        }
        assert_eq!(
            std::fs::read_to_string(runner.fake("passwd")).ok(),
            Some(String::new())
        );
    }

    /// From the workflow: the first step of each test job of release.yml, as the workflow writes
    /// it, recovers what every test job left, and then passes its check of the ports.
    #[test]
    fn each_prelude_of_the_release_recovers_what_any_test_job_left() {
        for (name, job) in super::test_jobs() {
            let step = super::steps(&job)
                .into_iter()
                .find(|step| step.starts_with("name: Check the runner"))
                .unwrap_or_else(|| panic!("{name} has no step Check the runner"));
            let script = super::publish_job::script(&step);
            let mut runner = Runner::new();
            leftovers(&runner);
            runner.container("carm", "tadoru-arm64", true, "127.0.0.1:5300");
            runner.volume("tadoru-arm64-data", true);
            runner.tag("tadoru-test:arm64");
            let tools = script
                .lines()
                .filter_map(|line| line.trim().strip_prefix("packaging/runner.sh tools "))
                .flat_map(str::split_whitespace);
            for tool in tools {
                let path = runner.path("bin").join(tool);
                if !path.exists() {
                    write(&path, "#!/bin/sh\n", 0o755);
                }
            }
            let entry = runner.path("root/proc/sys/fs/binfmt_misc/qemu-aarch64");
            write(&entry, "enabled\nflags: POCF\n", 0o644);
            let temp = runner.path("temp").display().to_string();
            for (variable, value) in [
                ("FAKE_UNAME", "aarch64"),
                ("FAKE_DF_KB", "100000000"),
                ("RUNNER_TEMP", temp.as_str()),
                ("BULLSEYE", "debian:bullseye"),
            ] {
                runner.set(variable, value);
            }
            let out = runner.shell_of("bash", &script);
            assert!(out.status.success(), "the prelude of {name} failed");
            assert!(!runner.exists("etc/tadoru-packaging-test"), "{name}");
            for path in INSTALL {
                assert!(!runner.exists(path), "{name}: {path}");
            }
            let left = std::fs::read_dir(runner.fake("docker/containers"))
                .expect("containers")
                .count();
            assert_eq!(left, 0, "{name} left a container");
            let images = std::fs::read_to_string(runner.fake("docker/images")).expect("images");
            assert!(images.is_empty(), "{name} left {images}");
        }
    }

    /// Each part of an install alone, with the marker, goes. A removal that fails leaves the
    /// marker, after every other removal was tried, and the next clean pass removes it.
    #[test]
    fn recover_tries_each_part_of_an_install() {
        type Part = fn(&Runner);
        let parts: [(&str, Part); 5] = [
            ("marker only", |_| {}),
            ("account only", |runner| {
                write(&runner.fake("passwd"), "tadoru\n", 0o644);
            }),
            ("group only", |runner| {
                write(&runner.fake("group"), "tadoru\n", 0o644);
            }),
            ("tadoru.new only", |runner| {
                runner.file("usr/bin/tadoru.new")
            }),
            ("stopped service", |runner| {
                runner.file("etc/systemd/system/tadoru.service");
                write(&runner.fake("enabled"), "", 0o644);
                write(&runner.fake("failed"), "", 0o644);
            }),
        ];
        for (case, part) in parts {
            let runner = Runner::new();
            runner.passes("claim");
            part(&runner);
            runner.passes("recover");
            assert!(!runner.exists("etc/tadoru-packaging-test"), "{case}");
            runner.passes("foreign");
            for flag in ["passwd", "group"] {
                let text = std::fs::read_to_string(runner.fake(flag)).expect("a file");
                assert!(text.is_empty(), "{case}: {flag}");
            }
            for flag in ["enabled", "failed", "active"] {
                assert!(!runner.fake(flag).exists(), "{case}: {flag}");
            }
        }

        let mut runner = Runner::new();
        runner.install();
        runner.set("FAKE_FAIL", "userdel");
        runner.refuses("recover", "the account tadoru cannot be removed");
        assert!(runner.exists("etc/tadoru-packaging-test"));
        for path in INSTALL {
            assert!(!runner.exists(path), "{path} was not tried");
        }
        assert!(!runner.fake("active").exists());
        runner.vars.clear();
        runner.passes("recover");
        assert!(!runner.exists("etc/tadoru-packaging-test"));

        let runner = Runner::new();
        write(&runner.fake("group"), "tadoru\n", 0o644);
        runner.refuses("foreign", "the group entry tadoru is there");
        runner.refuses(
            "foreign",
            "an install of tadoru is there, and no test made it",
        );
        runner.passes("recover");
        assert!(
            runner
                .log()
                .lines()
                .all(|line| !line.starts_with("groupdel"))
        );
    }

    /// Without sudo, a marked install stops the job rather than stay unseen.
    #[test]
    fn a_marked_install_without_sudo_stops_the_job() {
        let runner = Runner::new();
        runner.install();
        write(&runner.fake("nosudo"), "", 0o644);
        runner.refuses(
            "recover",
            "a test install is left, and this job has no sudo to remove it",
        );
        assert!(runner.exists("usr/bin/tadoru"));
    }

    /// A labelled container of `docker create` goes with its anonymous volume.
    #[test]
    fn a_created_container_goes_with_its_anonymous_volume() {
        let runner = Runner::new();
        runner.container("c2", "eager_copy", true, "");
        runner.volume("0123abcd", false);
        write(
            &runner.fake("docker/containers/c2/anonymous"),
            "0123abcd\n",
            0o644,
        );
        runner.passes("recover");
        assert!(!runner.fake("docker/containers/c2").exists());
        assert!(!runner.fake("docker/volumes/0123abcd").exists());

        // The control: a removal without `-v` leaves the anonymous volume behind.
        let runner = Runner::new();
        runner.container("c2", "eager_copy", true, "");
        runner.volume("0123abcd", false);
        write(
            &runner.fake("docker/containers/c2/anonymous"),
            "0123abcd\n",
            0o644,
        );
        assert!(runner.shell("docker rm -f c2").status.success());
        assert!(!runner.fake("docker/containers/c2").exists());
        assert!(runner.fake("docker/volumes/0123abcd").exists());
    }

    /// A container, a volume or a tag that does not go fails the step by name, and its label stays
    /// for the next recovery.
    #[test]
    fn an_object_that_does_not_go_fails_the_step() {
        for (fail, message, left) in [
            (
                "container",
                "a container of a test is left: c53",
                "containers/c53/label",
            ),
            (
                "volume",
                "a volume of a test is left: tadoru-data",
                "volumes/tadoru-data/label",
            ),
            (
                "image",
                "an image of a test is left: tadoru-test:ci",
                "images",
            ),
        ] {
            let mut runner = Runner::new();
            runner.container("c53", "tadoru-53", true, "");
            runner.volume("tadoru-data", true);
            runner.tag("tadoru-test:ci");
            runner.set("FAKE_DOCKER_FAIL", fail);
            runner.refuses("recover", message);
            let still = std::fs::read_to_string(runner.fake("docker").join(left)).expect("left");
            assert!(!still.is_empty(), "{fail}");
        }
    }

    /// Docker that prints a warning on its error output and still answers gives the label of its
    /// standard output alone. A container or a volume with an empty label, or one that reads
    /// `<no value>`, is still refused, and `recover` leaves it.
    #[test]
    fn a_warning_of_docker_is_no_label() {
        for label in [None, Some("<no value>")] {
            let mut runner = Runner::new();
            runner.container("c1", "tadoru", false, "");
            runner.volume("tadoru-data", false);
            if let Some(label) = label {
                write(&runner.fake("docker/containers/c1/label"), label, 0o644);
                write(
                    &runner.fake("docker/volumes/tadoru-data/label"),
                    label,
                    0o644,
                );
            }
            runner.set("FAKE_DOCKER_WARN", "/home/runner/.docker/config.json");
            runner.refuses(
                "foreign",
                "a container named tadoru is there, and no test made it",
            );
            runner.refuses(
                "foreign",
                "a volume named tadoru-data is there, and no test made it",
            );
            let _ = runner.run("recover");
            assert!(runner.fake("docker/containers/c1").exists(), "{label:?}");
            assert!(
                runner.fake("docker/volumes/tadoru-data").exists(),
                "{label:?}"
            );
        }
    }

    /// A unit tadoru.service that no test made stops the job, wherever it is: a vendor unit that is
    /// enabled and stopped, or a unit of /run that is neither, with none of the paths, accounts or
    /// groups of the install.
    #[test]
    fn a_unit_of_the_service_that_no_test_made_is_refused() {
        for (place, enabled) in [
            ("usr/lib/systemd/system", true),
            ("run/systemd/system", false),
        ] {
            let runner = Runner::new();
            write(
                &runner.path("root").join(place).join("tadoru.service"),
                "[Unit]\n",
                0o644,
            );
            if enabled {
                write(&runner.fake("enabled"), "", 0o644);
            }
            runner.refuses("foreign", "the unit tadoru.service is there");
            runner.refuses(
                "foreign",
                "an install of tadoru is there, and no test made it",
            );
            runner.passes("recover");
            assert!(!runner.log().contains("systemctl disable"), "{place}");
        }
        let runner = Runner::new();
        runner.file("etc/systemd/system/multi-user.target.wants/tadoru.service");
        runner.refuses("foreign", "multi-user.target.wants/tadoru.service is there");
    }

    /// A query that fails is a failure, never an empty answer. Docker that does not list or
    /// inspect, systemctl, getent, ss, df and buildx that fail each stop the step, and a marked
    /// install keeps its marker.
    #[test]
    fn a_failed_query_is_a_failure_never_an_empty_answer() {
        for (variable, fail, message) in [
            (
                "FAKE_DOCKER_FAIL",
                "ps",
                "docker cannot list the containers of the tests",
            ),
            (
                "FAKE_DOCKER_FAIL",
                "volume-ls",
                "docker cannot list the volumes of the tests",
            ),
            (
                "FAKE_DOCKER_FAIL",
                "image-ls",
                "docker cannot list the images of the tests",
            ),
            (
                "FAKE_DOCKER_FAIL",
                "inspect",
                "docker cannot inspect the container c53",
            ),
            (
                "FAKE_FAIL",
                "systemctl-show",
                "systemctl cannot show tadoru.service",
            ),
            (
                "FAKE_FAIL",
                "getent",
                "getent cannot read the passwd database",
            ),
        ] {
            let mut runner = Runner::new();
            runner.container("c53", "tadoru-53", true, "");
            runner.passes("claim");
            runner.set(variable, fail);
            runner.refuses("recover", message);
            assert!(runner.exists("etc/tadoru-packaging-test"), "{fail}");
            assert!(!runner.log().contains("recover: nothing"), "{fail}");
        }
        for (variable, fail, args, message) in [
            (
                "FAKE_DOCKER_FAIL",
                "inspect",
                "foreign",
                "docker cannot inspect the container tadoru",
            ),
            (
                "FAKE_FAIL",
                "systemctl-show",
                "foreign",
                "systemctl cannot show tadoru.service",
            ),
            (
                "FAKE_FAIL",
                "getent",
                "foreign",
                "getent cannot read the passwd database",
            ),
            (
                "FAKE_FAIL",
                "ss",
                "ports 53",
                "ss cannot list the listeners",
            ),
            ("FAKE_FAIL", "df", "disk 1 /tmp", "df cannot read /tmp"),
            (
                "FAKE_DOCKER_FAIL",
                "buildx-ls",
                "builders tadoru-release- x",
                "docker cannot list its builders",
            ),
            (
                "FAKE_DOCKER_FAIL",
                "buildx-inspect",
                "builders tadoru-release- x",
                "docker cannot inspect the builder",
            ),
        ] {
            let mut runner = Runner::new();
            write(
                &runner.fake("docker/builders"),
                "tadoru-release-1-1\n",
                0o644,
            );
            runner.set("FAKE_DF_KB", "100000000");
            runner.set(variable, fail);
            runner.refuses(args, message);
        }
    }

    /// A listener on the loopback or a wildcard holds the port, over UDP and TCP. The address of
    /// systemd-resolved does not.
    #[test]
    fn ports_refuses_a_listener_on_the_loopback_or_a_wildcard() {
        for protocol in ["udp", "tcp"] {
            for address in ["127.0.0.1", "0.0.0.0", "*", "[::]", "0.0.0.0%lo"] {
                let runner = Runner::new();
                let line = format!("UNCONN 0 0 {address}:53 0.0.0.0:*\n");
                write(&runner.fake(&format!("ss-{protocol}")), &line, 0o644);
                runner.refuses("ports 5300 53", "holds port 53");
            }
            let runner = Runner::new();
            let line =
                "UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:*\nUNCONN 0 0 127.0.0.1:5353 0.0.0.0:*\n";
            write(&runner.fake(&format!("ss-{protocol}")), line, 0o644);
            runner.passes("ports 53");
        }
    }

    /// `emulation` needs the entry of QEMU, enabled, with the flag F, and an arm64 container that
    /// says `aarch64`.
    #[test]
    fn emulation_needs_qemu_with_the_flag_f() {
        let entry = "root/proc/sys/fs/binfmt_misc/qemu-aarch64";
        let good = "enabled\ninterpreter /usr/bin/qemu-aarch64\nflags: POCF\n";
        for (text, machine, message) in [
            (None, "aarch64", "there is no"),
            (
                Some("disabled\nflags: POCF\n"),
                "aarch64",
                "qemu-aarch64 is not enabled",
            ),
            (Some("enabled\nflags: POC\n"), "aarch64", "without F"),
            (Some(good), "x86_64", "an arm64 container says 'x86_64'"),
        ] {
            let mut runner = Runner::new();
            if let Some(text) = text {
                write(&runner.path(entry), text, 0o644);
            }
            runner.set("FAKE_UNAME", machine);
            runner.refuses("emulation debian:bullseye", message);
            runner.refuses(
                "emulation debian:bullseye",
                "this runner cannot run arm64 programs",
            );
        }
        let mut runner = Runner::new();
        write(&runner.path(entry), good, 0o644);
        runner.set("FAKE_UNAME", "aarch64");
        runner.passes("emulation debian:bullseye");
        assert!(runner.log().contains(
            "docker run --rm --label org.tadoru.test=1.1.test --platform linux/arm64 debian:bullseye uname -m"
        ));
    }

    /// `host` needs sudo without a password, systemd as PID 1, and a running system.
    #[test]
    fn host_needs_sudo_and_a_running_systemd() {
        let runner = Runner::new();
        runner.passes("host");
        write(&runner.fake("system"), "degraded\n", 0o644);
        runner.passes("host");
        for (file, text, message) in [
            ("nosudo", "", "no sudo without a password"),
            ("pid1", "init\n", "PID 1 is 'init', not systemd"),
            ("system", "starting\n", "systemd is 'starting'"),
        ] {
            let runner = Runner::new();
            write(&runner.fake(file), text, 0o644);
            runner.refuses("host", message);
        }
    }

    /// The build of the helper takes no target, compiler, flag, wrapper or target directory from
    /// the runner, and builds for the host that rustc names. `cargo-config` refuses a cargo
    /// configuration of the runner and passes the one of the checkout.
    #[test]
    fn the_helper_build_takes_no_inherited_target_or_compiler() {
        let (_, plan) = super::jobs(&super::release_workflow())
            .into_iter()
            .find(|(name, _)| name == "plan")
            .expect("release.yml has a job plan");
        let step = super::steps(&plan)
            .into_iter()
            .find(|step| step.starts_with("name: Build the helper"))
            .expect("the build of the helper");
        let script = super::publish_job::script(&step);
        let mut runner = Runner::new();
        // The build runs with an empty environment, so the fakes log to a path of their own.
        let file = runner.fake("log").display().to_string();
        let log = format!("echo \"$0 $*\" >> '{file}'\nenv | sed 's/^/env /' >> '{file}'\n");
        write(
            &runner.path("bin/cargo"),
            &format!("#!/bin/sh\n{log}"),
            0o755,
        );
        let host = "printf 'rustc 1.100.0\\nhost: x86_64-unknown-linux-gnu\\n'\n";
        write(
            &runner.path("bin/rustc"),
            &format!("#!/bin/sh\n{log}{host}"),
            0o755,
        );
        let env = runner.path("github-env").display().to_string();
        let output = runner.path("github-output").display().to_string();
        for (name, value) in [
            ("CHANNEL", "1.100.0"),
            ("GITHUB_ENV", env.as_str()),
            ("GITHUB_OUTPUT", output.as_str()),
            ("CARGO_BUILD_TARGET", "wasm32-unknown-unknown"),
            ("RUSTC", "/elsewhere/rustc"),
            ("RUSTFLAGS", "-Cpanic=abort"),
            ("RUSTC_WRAPPER", "/elsewhere/wrapper"),
            ("CARGO_TARGET_DIR", "/elsewhere/target"),
        ] {
            runner.set(name, value);
        }
        assert!(runner.shell_of("bash", &script).status.success());
        let said = runner.log();
        let calls: Vec<&str> = said
            .lines()
            .filter(|line| !line.starts_with("env "))
            .collect();
        assert_eq!(calls.len(), 2, "{said}");
        assert!(calls[0].ends_with("rustc -vV"), "{said}");
        assert!(
            calls[1].ends_with(
                "cargo build --release --locked -p xtask --target x86_64-unknown-linux-gnu"
            ),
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
        let written = std::fs::read_to_string(runner.path("github-env")).expect("GITHUB_ENV");
        assert_eq!(
            written,
            "HELPER_BUILT=target/x86_64-unknown-linux-gnu/release/xtask\n"
        );

        let mut runner = Runner::new();
        let top = runner.path("a/b/checkout");
        write(&top.join(".cargo/config.toml"), "[alias]\n", 0o644);
        let home = runner.path("cargo-home");
        std::fs::create_dir_all(&home).expect("a cargo home");
        runner.set("CARGO_HOME", &home.display().to_string());
        let check = format!("cargo-config {}", top.display());
        runner.passes(&check);
        for file in [
            "cargo-home/config",
            "cargo-home/config.toml",
            "a/.cargo/config.toml",
        ] {
            write(&runner.path(file), "[build]\n", 0o644);
            runner.refuses(&check, "is a cargo configuration outside the checkout");
            std::fs::remove_file(runner.path(file)).expect("gone");
        }
        runner.passes(&check);
    }

    /// The old builders of the release go. The current one, a node and the others stay.
    #[test]
    fn builders_removes_the_old_builders_of_the_release() {
        let runner = Runner::new();
        let all = "default\ntadoru-release-1-1\ntadoru-release-2-1\nother\n";
        write(&runner.fake("docker/builders"), all, 0o644);
        write(
            &runner.fake("docker/nodes"),
            " \\_ tadoru-release-2-10\n",
            0o644,
        );
        runner.passes("builders tadoru-release- tadoru-release-2-1");
        let left = std::fs::read_to_string(runner.fake("docker/builders")).expect("builders");
        assert_eq!(left, "default\ntadoru-release-2-1\nother\n");
    }

    /// `disk` passes at its floor and refuses below it, and names the caches. `tools` names each
    /// missing tool.
    #[test]
    fn disk_refuses_below_its_floor() {
        let gb = 1024 * 1024;
        let mut runner = Runner::new();
        runner.set("FAKE_DF_KB", &(20 * gb).to_string());
        runner.passes("disk 20 /var/lib/docker /tmp");
        let mut runner = Runner::new();
        runner.set("FAKE_DF_KB", &(20 * gb - 1).to_string());
        runner.refuses(
            "disk 20 /var/lib/docker",
            "has 19 GB free, and this job needs 20 GB",
        );
        runner.refuses("disk 20 /var/lib/docker", "docker builder prune");
        runner.passes("tools docker sh");
        runner.refuses(
            "tools docker no-such-tool",
            "no-such-tool is missing on this runner",
        );
    }

    /// The marker of a disposable host and the small tmpfs of `root-tests`, left by a job that was
    /// killed, go at the next recovery. The record comes before the marker, and the tmpfs has a
    /// fixed mount point that belongs to the user of the job.
    #[test]
    fn a_killed_root_test_leaves_no_marker_and_no_tmpfs() {
        let runner = Runner::new();
        write(&runner.path("root/proc/self/mounts"), "", 0o644);
        runner.passes("disposable");
        assert!(runner.exists("etc/tadoru-disposable-test-host"));
        assert!(runner.exists("var/lib/tadoru-root-tests/disposable-test-host"));
        let small = runner.passes("tmpfs 96");
        let at = runner.path("root/var/lib/tadoru-root-tests/small-tmpfs");
        assert_eq!(small.trim(), at.to_str().expect("a path"));
        let mounts = std::fs::read_to_string(runner.path("root/proc/self/mounts")).expect("mounts");
        assert!(mounts.contains(&format!(" {} tmpfs rw,size=96m ", at.display())));
        runner.refuses("tmpfs 96", "a tmpfs is mounted on");
        runner.refuses("disposable", "is there, and no test made it");

        // The job is killed here. The next job recovers both.
        runner.passes("recover");
        assert!(!runner.exists("etc/tadoru-disposable-test-host"));
        assert!(!runner.exists("var/lib/tadoru-root-tests"));
        let mounts = std::fs::read_to_string(runner.path("root/proc/self/mounts")).expect("mounts");
        assert!(mounts.is_empty(), "{mounts}");
        runner.passes("recover");

        // Killed between the record and the marker: the record goes.
        let runner = Runner::new();
        write(&runner.path("root/proc/self/mounts"), "", 0o644);
        runner.file("var/lib/tadoru-root-tests/disposable-test-host");
        runner.passes("recover");
        assert!(!runner.exists("var/lib/tadoru-root-tests"));

        runner.refuses("tmpfs 9x", "'9x' is not a number of MB");
    }

    /// A marker of a disposable host with no record is not a test's. `disposable` refuses it, and
    /// `recover` leaves it.
    #[test]
    fn a_marker_of_a_disposable_host_that_no_test_made_stays() {
        let runner = Runner::new();
        runner.file("etc/tadoru-disposable-test-host");
        runner.refuses(
            "disposable",
            "/etc/tadoru-disposable-test-host is there, and no test made it",
        );
        runner.passes("recover");
        assert!(runner.exists("etc/tadoru-disposable-test-host"));

        // With the directory of the root tests there and no record, the marker stays too.
        write(&runner.path("root/proc/self/mounts"), "", 0o644);
        std::fs::create_dir_all(runner.path("root/var/lib/tadoru-root-tests")).expect("a dir");
        runner.passes("recover");
        assert!(runner.exists("etc/tadoru-disposable-test-host"));
        assert!(!runner.exists("var/lib/tadoru-root-tests"));
    }

    /// A tmpfs that does not unmount fails the recovery, and the marker still goes first. A table
    /// of mounts that does not read, a file that no test made in the directory of the root tests,
    /// and a job without sudo fail it too.
    #[test]
    fn a_tmpfs_that_stays_mounted_fails_the_recovery() {
        let mut runner = Runner::new();
        write(&runner.path("root/proc/self/mounts"), "", 0o644);
        runner.passes("disposable");
        runner.passes("tmpfs 96");
        runner.set("FAKE_FAIL", "umount");
        runner.refuses("recover", "stays mounted");
        assert!(!runner.exists("etc/tadoru-disposable-test-host"));
        assert!(runner.exists("var/lib/tadoru-root-tests/small-tmpfs"));
        runner.vars.clear();
        runner.passes("recover");
        assert!(!runner.exists("var/lib/tadoru-root-tests"));

        // A file system that no test made, on the mount point: recovery leaves it mounted.
        let runner = Runner::new();
        let at = runner.path("root/var/lib/tadoru-root-tests/small-tmpfs");
        std::fs::create_dir_all(&at).expect("a dir");
        write(
            &runner.path("root/proc/self/mounts"),
            &format!("/dev/mapper/foreign-data {} ext4 rw 0 0\n", at.display()),
            0o644,
        );
        runner.refuses("recover", "a file system that no test made is mounted on");
        let mounts = std::fs::read_to_string(runner.path("root/proc/self/mounts")).expect("mounts");
        assert!(mounts.contains("/dev/mapper/foreign-data"), "{mounts}");

        let runner = Runner::new();
        runner.file("var/lib/tadoru-root-tests/disposable-test-host");
        runner.refuses("recover", "the table of mounts cannot be read");

        let runner = Runner::new();
        write(&runner.path("root/proc/self/mounts"), "", 0o644);
        runner.file("var/lib/tadoru-root-tests/other");
        runner.refuses("recover", "holds a file that no test made");
        assert!(runner.exists("var/lib/tadoru-root-tests/other"));

        let runner = Runner::new();
        write(&runner.path("root/proc/self/mounts"), "", 0o644);
        runner.passes("disposable");
        write(&runner.fake("nosudo"), "", 0o644);
        runner.refuses(
            "recover",
            "what the root tests left is there, and this job has no sudo to remove it",
        );
        assert!(runner.exists("etc/tadoru-disposable-test-host"));
    }

    /// A test that a cancel killed leaves its servers in the unit of the root tests, and they keep
    /// the tmpfs busy. The recovery stops that unit by its name, and waits until it is gone, before
    /// it unmounts the tmpfs. It stops no unit that is not loaded, and resets one that failed, so
    /// the next test can use the name.
    #[test]
    fn the_recovery_stops_the_root_tests_before_it_unmounts_their_tmpfs() {
        let runner = Runner::new();
        write(&runner.path("root/proc/self/mounts"), "", 0o644);
        runner.passes("disposable");
        runner.passes("tmpfs 96");
        write(&runner.fake("scope"), "active\n", 0o644);
        runner.passes("recover");
        let log = runner.log();
        let stop = log
            .find("systemctl stop tadoru-root-tests.scope")
            .unwrap_or_else(|| panic!("the recovery does not stop the tests: {log}"));
        let umount = log
            .find("umount ")
            .unwrap_or_else(|| panic!("the recovery does not unmount: {log}"));
        assert!(stop < umount, "the recovery unmounts first: {log}");
        assert!(!runner.fake("scope").exists());
        assert!(!runner.exists("var/lib/tadoru-root-tests"));

        // A unit that does not stop fails the recovery, and the tmpfs stays for the next one. The
        // marker goes all the same.
        let runner = Runner::new();
        write(&runner.path("root/proc/self/mounts"), "", 0o644);
        runner.passes("disposable");
        runner.passes("tmpfs 96");
        write(&runner.fake("scope"), "active\n", 0o644);
        write(&runner.fake("scope-stays"), "", 0o644);
        runner.refuses(
            "recover",
            "the unit tadoru-root-tests.scope still runs. Stop it by hand",
        );
        assert!(!runner.log().contains("umount "), "{}", runner.log());
        assert!(!runner.exists("etc/tadoru-disposable-test-host"));
        assert!(runner.exists("var/lib/tadoru-root-tests/small-tmpfs"));
        std::fs::remove_file(runner.fake("scope-stays")).expect("the file");
        runner.passes("recover");
        assert!(!runner.exists("var/lib/tadoru-root-tests"));

        // No unit: no stop. A failed unit: a reset.
        let runner = Runner::new();
        write(&runner.path("root/proc/self/mounts"), "", 0o644);
        runner.passes("disposable");
        runner.passes("recover");
        assert!(!runner.log().contains("systemctl stop"), "{}", runner.log());
        runner.passes("disposable");
        write(&runner.fake("scope"), "failed\n", 0o644);
        runner.passes("recover");
        assert!(
            runner
                .log()
                .contains("systemctl reset-failed tadoru-root-tests.scope"),
            "{}",
            runner.log()
        );
        assert!(!runner.fake("scope").exists());
    }

    /// A symbolic link, or an object of another type, at a path of the root tests is not a test's.
    /// `disposable`, `tmpfs` and the recovery refuse it, and leave it and what it points to as they
    /// are. So does a directory /etc or /var/lib that does not belong to root. The size of the
    /// tmpfs is from 1 to 1024 MB, since 0 is a tmpfs with no limit.
    #[test]
    fn the_paths_of_the_root_tests_refuse_links_and_other_types() {
        let elsewhere = |runner: &Runner| runner.path("elsewhere");
        let link = |runner: &Runner, to: &Path, at: &str| {
            let at = runner.path("root").join(at);
            std::fs::create_dir_all(at.parent().expect("a directory")).expect("the directory");
            std::os::unix::fs::symlink(to, at).expect("a link");
        };

        // A marker that is a link to nothing: the target is never made.
        let runner = Runner::new();
        link(
            &runner,
            &elsewhere(&runner),
            "etc/tadoru-disposable-test-host",
        );
        runner.refuses(
            "disposable",
            "/etc/tadoru-disposable-test-host is a symbolic link, and no test made it",
        );
        assert!(!elsewhere(&runner).exists());

        // The directory of the root tests as a link: nothing goes in it, nothing is mounted, and
        // the recovery leaves it.
        let runner = Runner::new();
        write(&runner.path("root/proc/self/mounts"), "", 0o644);
        std::fs::create_dir_all(elsewhere(&runner)).expect("a dir");
        link(&runner, &elsewhere(&runner), "var/lib/tadoru-root-tests");
        for args in ["disposable", "tmpfs 96", "recover"] {
            runner.refuses(args, "/var/lib/tadoru-root-tests is a symbolic link");
        }
        assert_eq!(
            std::fs::read_dir(elsewhere(&runner))
                .expect("the dir")
                .count(),
            0
        );
        assert!(!runner.log().contains("mount "), "{}", runner.log());
        assert!(runner.path("root/var/lib/tadoru-root-tests").is_symlink());

        // The mount point as a link.
        let runner = Runner::new();
        write(&runner.path("root/proc/self/mounts"), "", 0o644);
        std::fs::create_dir_all(elsewhere(&runner)).expect("a dir");
        link(
            &runner,
            &elsewhere(&runner),
            "var/lib/tadoru-root-tests/small-tmpfs",
        );
        runner.refuses("tmpfs 96", "small-tmpfs is a symbolic link");
        runner.refuses("recover", "small-tmpfs is a symbolic link");
        assert!(!runner.log().contains("mount "), "{}", runner.log());

        // A record that is a directory does not stand for a test.
        let runner = Runner::new();
        write(&runner.path("root/proc/self/mounts"), "", 0o644);
        runner.file("etc/tadoru-disposable-test-host");
        std::fs::create_dir_all(runner.path("root/var/lib/tadoru-root-tests/disposable-test-host"))
            .expect("a dir");
        runner.refuses("recover", "disposable-test-host is not a file");
        assert!(runner.exists("etc/tadoru-disposable-test-host"));

        // /etc of another owner than root.
        let mut runner = Runner::new();
        runner.set("TADORU_RUNNER_OWNER", &(runner.owner() + 1).to_string());
        runner.refuses("disposable", "/etc does not belong to root");
        assert!(!runner.exists("var/lib/tadoru-root-tests"));

        let runner = Runner::new();
        write(&runner.path("root/proc/self/mounts"), "", 0o644);
        for size in ["0", "1025", "99999999999999999999"] {
            runner.refuses(&format!("tmpfs {size}"), "is not from 1 to 1024 MB");
        }
        runner.passes("tmpfs 1024");
    }
}
