#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::host_name::host_name;
use front::certificates;
use std::net::SocketAddr;
use tadoru_core::Revision;
use tadoru_core::UnixSeconds;

/// A test of this binary run again in a child process of its own, with the write queue of its
/// process to itself.
pub(crate) mod child;
/// The start logs a damaged anchor file by its line alone, in each form of the log.
mod damaged_anchor_log;
/// A start from an expired `stub.zone` answers SERVFAIL through `build_settings`.
mod expired_start;
/// The warnings of a list that lets in the internet, through the commit of each revision.
mod exposure_log;
/// The stop of the runtime with a held read of the accounts, through the doors of the listeners.
#[cfg(debug_assertions)]
mod held_read;
/// The local copy of the root as the binary wires it: the walk, the task, and the flush and the
/// delete of a withdraw. Its hooks of `config` and the routes of the walk need debug assertions.
#[cfg(debug_assertions)]
mod local_root;
/// Each stage of the checks of this machine refuses with the variant of its cause.
mod machine_refusals;
/// The task of NOTIFY with the clients that the binary makes for each revision.
mod notify_clients;
/// A revision of each setting of the forwarders reaches the next request, through the commit.
mod revision_shows;
/// The refresh task of the secondary zones as the binary starts it, woken by NOTIFY. Its hooks of
/// `config` live in a build with debug assertions alone.
#[cfg(debug_assertions)]
mod secondary_start;
/// The client identity of transfers in the preflight of a revision. Its held stores need the
/// bounded handle of `front`, which a build with debug assertions alone holds.
#[cfg(debug_assertions)]
mod transfer_identity;
/// The door of the API and the make of a revision over the one handle of the client identity. The
/// count of the opens of a handle is in a build with debug assertions alone.
#[cfg(debug_assertions)]
mod transfer_identity_door;
/// The settle job and the gate of the writes of the client identity. Their hooks and the bounded
/// handle of `front` are in a build with debug assertions alone.
#[cfg(debug_assertions)]
mod transfer_identity_settle;
/// The key that the clients of the refresh task show. It builds on the fixtures of the settle job,
/// which a build with debug assertions alone holds.
#[cfg(debug_assertions)]
mod transfer_identity_show;
/// The update check through the commit of a revision and the start.
pub(crate) mod update_check;
/// `recursion_parallel` through the binary. The routes of the walk need debug
/// assertions.
#[cfg(debug_assertions)]
mod walk_groups;
/// The two counts of the zones on the default of `query_from`, of the log and of an answer.
mod zone_reach_log;

/// A task that panics is named by its id and how it ended, in the text form and the JSON form
/// of the real log, and the message of the panic, with a sentinel, stays out. The panic is
/// real, from a task of tokio, and the line comes from the sink of the stop. Break: the
/// `JoinError` logged in `did_not_stop`.
#[tokio::test(flavor = "current_thread")]
async fn a_task_that_panics_is_logged_by_its_id_alone() {
    #[allow(clippy::panic)]
    let error = tokio::spawn(async { panic!("hunter2-payload") })
        .await
        .unwrap_err();
    assert!(error.is_panic());
    let task = format!("the task {} panicked", error.id());
    for (writer, line) in [
        (Writer::Watcher, "the watcher did not stop cleanly"),
        (Writer::Applier, "the applier did not close cleanly"),
    ] {
        for format in [settings::LogFormat::Text, settings::LogFormat::Json] {
            let said = crate::logging::logged_as(format, || did_not_stop(writer, &error));
            assert!(said.contains(line), "{said}");
            assert!(said.contains(&task), "{said}");
            assert!(
                said.contains("panicked; its message is on standard error"),
                "{said}"
            );
            assert!(!said.contains("hunter2"), "{format:?}: {said}");
        }
    }
}

/// A look takes a signal that tokio marked on its stream even where the task that looks spent
/// its budget of tokio. The check runs in a child process of its own, bounded to 30 seconds,
/// because tokio keeps its handler of SIGTERM for the rest of the process that listened. See
/// [`the_child_that_looks_with_no_budget_left`]. Break: a look that reads inside the budget,
/// and the child fails.
#[cfg(unix)]
#[test]
fn a_look_with_no_budget_left_still_takes_a_marked_signal() {
    let output = tempfile::tempfile().unwrap();
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "tests::the_child_that_looks_with_no_budget_left",
            "--nocapture",
            "--test-threads=1",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(output.try_clone().unwrap())
        .stderr(output.try_clone().unwrap())
        .spawn()
        .unwrap();
    let until = std::time::Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if std::time::Instant::now() > until {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut printed = String::new();
    {
        use std::io::{Read as _, Seek as _};
        let mut output = output;
        output.rewind().unwrap();
        output.read_to_string(&mut printed).unwrap();
    }
    assert!(
        status.is_some_and(|status| status.success()),
        "{status:?}\n{printed}"
    );
    assert!(printed.contains("1 passed"), "{printed}");
}

/// The child of [`a_look_with_no_budget_left_still_takes_a_marked_signal`], in a process of
/// its own. It hears its own SIGTERM on a second stream first, so the stream of the collector
/// is marked too. It then spends the budget of its task on a channel that is always ready, and
/// looks. Control: the budget is gone before the look. Break: a look that reads inside the
/// budget, and the watch of the stream answers Pending, so the look takes nothing.
#[cfg(unix)]
#[test]
#[ignore = "the child of a_look_with_no_budget_left_still_takes_a_marked_signal"]
fn the_child_that_looks_with_no_budget_left() {
    use tokio::signal::unix::{SignalKind, signal};

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (first, asked) = tokio::sync::watch::channel(None);
    let collector = Collector::new(first);
    // SIGTERM alone, so a Ctrl-C of the test run keeps its default action.
    let mut heard = {
        let _runtime = runtime.enter();
        collector.held().streams = Signals {
            terminate: Some(signal(SignalKind::terminate()).unwrap()),
            interrupt: None,
        };
        signal(SignalKind::terminate()).unwrap()
    };
    let read = runtime.block_on(async {
        rustix::process::kill_process(rustix::process::getpid(), rustix::process::Signal::TERM)
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), heard.recv())
            .await
            .expect("the test hears its own SIGTERM");
        let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
        for _ in 0..10_000 {
            sender.send(()).unwrap();
        }
        std::future::poll_fn(|context| {
            while tokio::task::coop::has_budget_remaining() {
                assert!(
                    receiver.poll_recv(context).is_ready(),
                    "the budget never ran out"
                );
            }
            assert!(!tokio::task::coop::has_budget_remaining());
            std::task::Poll::Ready(collector.look())
        })
        .await
    });
    assert!(read.took);
    assert_eq!(read.first, Some("SIGTERM"));
    assert_eq!(*asked.borrow(), Some("SIGTERM"));
}

/// A generation's three bounds of the query log reach the store, each in its own unit: 7 days
/// of rows, 128 MiB, and 90 days of counts. Three different numbers, so a swap shows. Breaks:
/// leave `max_bytes` at the default, and it is 1024 MiB; read `retention_days` for the counts.
#[test]
fn the_bounds_of_the_query_log_come_from_the_generation() {
    let raw: settings::raw::Server =
        toml::from_str("retention_days = 7\nretention_mib = 128\nstats_retention_days = 90")
            .unwrap();
    let settings = settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
    assert_eq!(
        retention(&settings),
        Retention {
            max_age: Duration::from_secs(7 * 86_400),
            max_bytes: 134_217_728,
            stats_max_age: Duration::from_secs(90 * 86_400),
        }
    );
}

/// `dns_blocklist_rules` of a block source counts its block rules, as before a source had an
/// action, under `action="block"`, and writes 0 under `action="allow"`. The body holds two
/// block rules and one allow rule, so a count of every rule shows. A source with no set writes
/// the 0 of the other action alone. A revision that turns the source to `action = "allow"`
/// writes 0 to the series of the old action at the next sample, while the set of the old
/// action is still held and before any pass holds a set under the new key. Once the pass holds
/// the allow set, the allow series counts its three allow rules. Break: count every rule of the
/// set, leave the label out, drop the 0 of the other action, write it only where a set is held,
/// or count block rules for an allow source.
#[test]
fn the_rules_gauge_counts_the_rules_of_the_action_of_a_source() {
    let file = settings::blocking::Blocking::from_text(
        "[[source]]\nid = \"mixed\"\nurl = \"https://lists.example.com/a\"\n\
         [[source]]\nid = \"unread\"\nurl = \"https://lists.example.com/b\"\n",
        std::path::Path::new("/etc/tadoru/blocking.toml"),
    )
    .unwrap();
    let source = &file.sources()[0];
    let mut compiler = blocklist::Compiler::new(source.reading());
    compiler
        .read_body(b"ads.example.com\ntrack.example.com\n@@||ok.ads.example.com^\n")
        .unwrap();
    let (rules, counts) = compiler.finish();
    assert_eq!(rules.len(), 3, "the set holds its allow rule too");
    let sets = blocklist::Sources::empty().with(Arc::new(blocklist::Compiled {
        id: source.id().clone(),
        rules,
        scope: source.scope(),
        counts,
        inputs: source.inputs(),
    }));

    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    metrics::with_local_recorder(&recorder, || sample_sets(file.sources(), &sets));
    let text = handle.render();
    assert!(
        text.contains("dns_blocklist_rules{source=\"mixed\",action=\"block\"} 2\n"),
        "{text}"
    );
    assert!(
        text.contains("dns_blocklist_rules{source=\"mixed\",action=\"allow\"} 0\n"),
        "{text}"
    );
    assert!(
        text.contains("dns_blocklist_rules{source=\"unread\",action=\"allow\"} 0\n"),
        "{text}"
    );
    assert!(
        !text.contains("dns_blocklist_rules{source=\"unread\",action=\"block\"}"),
        "{text}"
    );
    assert!(
        !text.contains("dns_blocklist_bytes{source=\"unread\"}"),
        "{text}"
    );

    // A revision turns the same source to allow. The set of the block source is still held,
    // under its old key, and no pass has compiled the allow set yet.
    let allowed = settings::blocking::Blocking::from_text(
        "[[source]]\nid = \"mixed\"\nurl = \"https://lists.example.com/a\"\n\
         action = \"allow\"\n",
        std::path::Path::new("/etc/tadoru/blocking.toml"),
    )
    .unwrap();
    metrics::with_local_recorder(&recorder, || sample_sets(allowed.sources(), &sets));
    let text = handle.render();
    assert!(
        text.contains("dns_blocklist_rules{source=\"mixed\",action=\"block\"} 0\n"),
        "{text}"
    );
    assert!(
        text.contains("dns_blocklist_rules{source=\"mixed\",action=\"allow\"} 0\n"),
        "{text}"
    );

    // The pass compiles the body as allow: every rule allows its name.
    let source = &allowed.sources()[0];
    let mut compiler = blocklist::Compiler::new(source.reading());
    compiler
        .read_body(b"ads.example.com\ntrack.example.com\n@@||ok.ads.example.com^\n")
        .unwrap();
    let (rules, counts) = compiler.finish();
    let sets = sets.with(Arc::new(blocklist::Compiled {
        id: source.id().clone(),
        rules,
        scope: source.scope(),
        counts,
        inputs: source.inputs(),
    }));
    metrics::with_local_recorder(&recorder, || sample_sets(allowed.sources(), &sets));
    let text = handle.render();
    assert!(
        text.contains("dns_blocklist_rules{source=\"mixed\",action=\"allow\"} 3\n"),
        "{text}"
    );
    assert!(
        text.contains("dns_blocklist_rules{source=\"mixed\",action=\"block\"} 0\n"),
        "{text}"
    );
}

/// A refused adoption says that the files were not adopted, gives the reason, and says that the
/// next start judges them again.
#[test]
fn a_refused_adoption_says_what_was_not_done() {
    let refused = config::CommandError::Stopping;
    let said = refuse_adoption(&refused);
    assert!(
        said.starts_with("the configuration files were not adopted"),
        "{said}"
    );
    assert!(said.contains(&refused.to_string()), "{said}");
    assert!(said.contains("Each start judges the files again"), "{said}");
}

/// `--version` prints the build after the version where the build knew its commit, and the
/// version alone where it did not.
#[test]
fn the_version_names_the_build_where_it_is_known() {
    assert_eq!(version_line("0.1.0", Some("c1847881")), "0.1.0 (c1847881)");
    assert_eq!(version_line("0.1.0", None), "0.1.0");
    assert_eq!(
        version_line("0.1.0-alpha.1", Some("c1847881")),
        "0.1.0-alpha.1 (c1847881)"
    );
    let printed = <Args as clap::CommandFactory>::command().render_version();
    let want = match BUILD {
        None => format!("tadoru {}", workspace_version()),
        Some(build) => format!("tadoru {} ({build})", workspace_version()),
    };
    assert_eq!(printed.trim_end(), want);
}

/// The help text names a DNS server, and it names no DHCP, which this server does not run.
#[test]
fn the_help_calls_the_product_a_dns_server() {
    let command = <Args as clap::CommandFactory>::command();
    let about = command
        .get_about()
        .expect("the help has an about line")
        .to_string();
    assert!(about.starts_with("The Tadoru DNS server."), "{about}");
    let help = command.clone().render_help().to_string();
    assert!(!help.to_lowercase().contains("dhcp"), "{help}");
    assert!(
        !command
            .clone()
            .render_long_help()
            .to_string()
            .to_lowercase()
            .contains("dhcp")
    );
}

/// The version of `[workspace.package]` in the root `Cargo.toml`, read from the file, so a test
/// that compares with it does not compare a value of the build with itself.
fn workspace_version() -> String {
    let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.toml");
    let text = std::fs::read_to_string(manifest).expect("the root manifest reads");
    let package = text
        .split_once("\n[workspace.package]\n")
        .expect("the root manifest has [workspace.package]")
        .1;
    package
        .lines()
        .take_while(|line| !line.starts_with('['))
        .find_map(|line| line.strip_prefix("version = \""))
        .and_then(|rest| rest.strip_suffix('"'))
        .expect("[workspace.package] names a version")
        .to_owned()
}

/// The binary, and so its backups, name the version of the workspace, as a release tag does.
#[test]
fn the_binary_names_the_version_of_the_workspace() {
    assert_eq!(RELEASE_VERSION, workspace_version());
}

/// The host name is the trimmed text of the file, where it fits the rule of `name`. A file
/// that cannot be read, and a name that breaks the rule, give none.
#[test]
fn the_host_name_is_read_trimmed_and_held_to_the_rule_of_name() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("hostname");
    assert_eq!(read_host_name(&file), None, "no file");
    std::fs::write(&file, "dns1.example.net\n").unwrap();
    assert_eq!(read_host_name(&file).as_deref(), Some("dns1.example.net"));
    assert_eq!(host_name("3f2a9c1d7b44").as_deref(), Some("3f2a9c1d7b44"));
    let too_long = "a".repeat(64);
    for bad in [
        "",
        "\n",
        "dns 1\n",
        "dns\u{1b}1",
        "dn\u{e9}1",
        too_long.as_str(),
    ] {
        assert_eq!(host_name(bad), None, "{bad:?}");
    }
}

/// The process the API describes carries the version that this build names.
#[test]
fn the_process_names_the_version_of_the_build() {
    let process = process(api::info::Started::now(), None);
    assert_eq!(process.version, workspace_version());
    assert_eq!(process.build, BUILD);
}

/// A sample sets the count of each zone. A zone whose count is unknown keeps its last value,
/// and a zone that left the snapshot reads 0, at that sample and after it.
#[test]
fn an_unknown_count_keeps_its_value_and_a_zone_that_left_reads_zero() {
    use config::JournalCount::{Count, Unknown};
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    let zone = |id: &str| zone::ZoneId::new(id).unwrap();
    let line = |id: &str, value: u64| format!(r#"dns_journal_transactions{{zone="{id}"}} {value}"#);
    let mut shown = std::collections::BTreeSet::new();
    let sample = |counts: Vec<(&str, config::JournalCount)>,
                  shown: &mut std::collections::BTreeSet<String>| {
        let counts = counts
            .into_iter()
            .map(|(id, count)| (zone(id), count))
            .collect();
        metrics::with_local_recorder(&recorder, || publish_journal_counts(&counts, shown));
        handle.render()
    };
    let text = sample(
        vec![("home-arpa", Count(3)), ("lab-test", Count(5))],
        &mut shown,
    );
    assert!(
        text.contains(&line("home-arpa", 3)) && text.contains(&line("lab-test", 5)),
        "{text}"
    );
    let text = sample(
        vec![("home-arpa", Count(4)), ("lab-test", Unknown)],
        &mut shown,
    );
    assert!(text.contains(&line("home-arpa", 4)), "{text}");
    assert!(
        text.contains(&line("lab-test", 5)),
        "an unknown count keeps its value: {text}"
    );
    for _ in 0..2 {
        let text = sample(vec![("home-arpa", Count(4))], &mut shown);
        assert!(
            text.contains(&line("lab-test", 0)),
            "a zone that left: {text}"
        );
    }
    let text = sample(
        vec![("home-arpa", Unknown), ("new-zone", Unknown)],
        &mut shown,
    );
    assert!(text.contains(&line("home-arpa", 4)), "{text}");
    assert!(
        !text.contains("new-zone"),
        "an unknown zone has no series yet: {text}"
    );
}

/// With no pointer, only a store listed whole and empty is a first boot. A revision, an entry
/// named like one, and a store that cannot be listed each stop the start with their own
/// message.
#[test]
fn a_start_with_no_pointer_refuses_a_store_not_known_to_be_empty() {
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("generations");
    let generations = config::Generations::new(dir.path());
    let refused = |generations: &config::Generations| {
        refuse_a_lost_pointer(generations, dir.path()).unwrap_err()
    };
    assert!(refused(&generations).contains("cannot be listed"));
    std::fs::create_dir_all(&store).unwrap();
    refuse_a_lost_pointer(&generations, dir.path()).unwrap();
    std::fs::write(store.join("5"), b"").unwrap();
    assert!(refused(&generations).contains("an entry named like a revision"));
    std::fs::create_dir(store.join("1")).unwrap();
    assert!(refused(&generations).contains("generations up to revision 1"));
    #[cfg(unix)]
    {
        std::fs::remove_dir_all(&store).unwrap();
        std::os::unix::fs::symlink(dir.path().join("nowhere"), &store).unwrap();
        let message = refused(&generations);
        assert!(
            message.contains("cannot be listed") && message.contains("names no active revision")
        );
    }
}

/// The two node-local refusals, which are what the preflight adds to a validated generation.
///
/// A `[[forward]]` pointing at this machine's own listener cannot be refused while the
/// generation is checked, because `server.toml` is shared and `listen` is not. So this asserts
/// the preflight is the place that catches it, through the one function `bind_for` calls.
#[test]
fn the_preflight_refuses_a_forward_that_points_at_this_node() {
    let checked = |listen: &str, forwards: &str| {
        let node: settings::raw::Node = toml::from_str(listen).expect("valid TOML");
        let node = settings::Node::validate(node, std::path::Path::new("node.toml"))
            .expect("valid node.toml");
        let server: settings::raw::Server = toml::from_str(forwards).expect("valid TOML");
        let server = settings::Server::validate(server, std::path::Path::new("server.toml"))
            .expect("valid server.toml");
        (node, server)
    };
    let root = std::path::Path::new("/etc/tadoru");
    let none = zone::Zones::new(Vec::new(), zone::Served::Locally).expect("no zone");

    let (node, server) = checked(
        "listen = [\"127.0.0.1:5300\"]\n",
        "[[forward]]\nsuffix = \"home.lan\"\nto = [\"127.0.0.1:5300\"]\n",
    );
    let refused = node_refusals(
        root,
        &server,
        &node,
        settings::cross_file::Dns01Zones::alone(&none),
    )
    .expect_err("that destination is this server");
    assert!(refused.contains("127.0.0.1:5300"), "{refused}");
    assert!(refused.contains("home.lan"), "{refused}");
    assert!(refused.contains("server.toml"), "{refused}");

    // The same suffix pointed at the router is fine.
    let (node, server) = checked(
        "listen = [\"127.0.0.1:5300\"]\n",
        "[[forward]]\nsuffix = \"home.lan\"\nto = [\"192.168.1.1\"]\n",
    );
    assert!(
        node_refusals(
            root,
            &server,
            &node,
            settings::cross_file::Dns01Zones::alone(&none)
        )
        .is_ok()
    );

    // An address of api_listen with a certificate source passes, because its door carries
    // TLS, in the old form of one string and in the list alike.
    for api in ["\"127.0.0.1:8453\"", "[\"127.0.0.1:8453\", \"[::1]:8453\"]"] {
        let (node, server) = checked(
            &format!(
                "listen = [\"127.0.0.1:5300\"]\napi_listen = {api}\ntls_certificate_file = \"/etc/tadoru/tls/chain.pem\"\ntls_private_key_file = \"/etc/tadoru/tls/key.pem\"\n"
            ),
            "# nothing\n",
        );
        assert!(!node.api_listen().is_empty(), "{api}");
        assert!(
            node_refusals(
                root,
                &server,
                &node,
                settings::cross_file::Dns01Zones::alone(&none)
            )
            .is_ok(),
            "{api}"
        );
    }
    // A build without the feature holds no console, refuses an address of console_listen and
    // says what to build. A build with it serves the console there.
    let (node, server) = checked(
        "listen = [\"127.0.0.1:5300\"]\nconsole_listen = [\"127.0.0.1:5343\"]\ntls_certificate_file = \"/etc/tadoru/tls/chain.pem\"\ntls_private_key_file = \"/etc/tadoru/tls/key.pem\"\n",
        "# nothing\n",
    );
    #[cfg(not(feature = "console"))]
    {
        let refusal = node_refusals(
            root,
            &server,
            &node,
            settings::cross_file::Dns01Zones::alone(&none),
        )
        .expect_err("console_listen");
        assert_eq!(
            refusal,
            "console_listen names 127.0.0.1:5343, and this build holds no console. Build with \
             the console feature, or use api_listen"
        );
    }
    #[cfg(feature = "console")]
    assert!(
        node_refusals(
            root,
            &server,
            &node,
            settings::cross_file::Dns01Zones::alone(&none)
        )
        .is_ok()
    );

    // A list of load balancers passes, because every DNS listener reads their header.
    let (node, server) = checked("proxy_protocol_from = [\"192.168.1.2\"]\n", "# nothing\n");
    assert!(
        node_refusals(
            root,
            &server,
            &node,
            settings::cross_file::Dns01Zones::alone(&none)
        )
        .is_ok()
    );

    // ACME passes, because the server orders the certificate.
    let (node, server) = checked(
        "tls_listen = [\"192.168.1.2\"]\nacme_names = [\"dns.example.net\"]\n\
         acme_terms_agreed = true\nacme_http_listen = [\"192.168.1.2\"]\n",
        "# nothing\n",
    );
    assert!(
        node_refusals(
            root,
            &server,
            &node,
            settings::cross_file::Dns01Zones::alone(&none)
        )
        .is_ok()
    );

    // dns-01 passes where its record has a place, wildcard or not, and with no name at all,
    // where ACME is off.
    let on = |names: &str| {
        format!(
            "tls_listen = [\"192.168.1.2\"]\nacme_names = [{names}]\n\
             acme_terms_agreed = true\nacme_challenge = \"dns-01\"\n"
        )
    };
    let example = zone::Zone::read(
        zone::ZoneId::new("example-net").expect("an id"),
        dns_proto::Name::from_text("example.net").expect("a name"),
        "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n@ IN NS ns\nns IN A 192.0.2.53\n",
    )
    .expect("the zone this test wrote")
    // The authority asks from the internet, so the zone answers every address.
    .with_overrides(zone::Overrides::new(
        None,
        None,
        Some(vec![
            dns_proto::IpNet::parse("0.0.0.0/0").expect("a range"),
            dns_proto::IpNet::parse("::/0").expect("a range"),
        ]),
    ));
    let zones = zone::Zones::new(vec![example], zone::Served::Locally).expect("one zone");
    for text in [
        on("\"dns.example.net\""),
        on("\"example.net\", \"*.example.net\""),
        String::from("acme_challenge = \"dns-01\"\n"),
    ] {
        let (node, server) = checked(&text, "# nothing\n");
        let taken = node_refusals(
            root,
            &server,
            &node,
            settings::cross_file::Dns01Zones::alone(&zones),
        );
        assert!(taken.is_ok(), "{text}: {taken:?}");
    }
    // A name outside the zones is refused, and the refusal says so.
    let (node, server) = checked(&on("\"dns.example.org\""), "# nothing\n");
    let refused = node_refusals(
        root,
        &server,
        &node,
        settings::cross_file::Dns01Zones::alone(&zones),
    )
    .expect_err("no zone");
    assert!(refused.contains("in no zone of this server"), "{refused}");

    // An encrypted forwarder passes, because the transports exist. The trust store decides
    // whether its certificate can be checked.
    let (node, server) = checked(
        "listen = [\"127.0.0.1:5300\"]\n",
        "forwarders = [\"tls://dns.quad9.net (9.9.9.9)\"]\n",
    );
    assert!(
        node_refusals(
            root,
            &server,
            &node,
            settings::cross_file::Dns01Zones::alone(&none)
        )
        .is_ok()
    );
}

/// A manager whose preflight is `node_refusals`, as `tadoru config apply` opens one, with the
/// first revision adopted.
fn preflighted() -> (tempfile::TempDir, config::ConfigManager) {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| config::Decided {
        path: dir.path().join(name),
        source: config::Source::Flag,
    };
    let roots = Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();
    state::state_file::testing::state_file(&roots.state.path).unwrap();
    let root = roots.config.path.clone();
    let manager = config::ConfigManager::open(&roots)
        .unwrap()
        .with_preflight(Box::new(move |snapshot: &settings::Snapshot| {
            node_refusals(
                &root,
                &snapshot.server,
                &snapshot.node,
                settings::cross_file::Dns01Zones::of(snapshot),
            )
            .map_err(config::MachineRefusal::Node)
        }));
    manager.adopt(UnixSeconds::new(100)).unwrap();
    (dir, manager)
}

/// A revision with `acme_challenge = "dns-01"` and a zone that holds the place of its record
/// is put in force through the preflight, a name and its wildcard alike. Each refusal of the
/// pair of `node.toml` and the zones still holds on that path: a name outside every zone, a
/// zone turned off, a zone that answers only some networks, and a TXT set at the owner with
/// another lifetime than 60 seconds.
#[test]
fn the_preflight_takes_dns01_and_keeps_its_refusals() {
    let node = |names: &str| {
        format!(
            "tls_listen = [\"127.0.0.1:8853\"]\nacme_terms_agreed = true\n\
             acme_challenge = \"dns-01\"\nacme_names = [{names}]\n"
        )
    };
    // The authority asks from the internet, so the zone answers every address.
    let plain = "name = \"example.test\"\nkind = \"primary\"\n";
    let zone = format!("{plain}query_from = [\"0.0.0.0/0\", \"::/0\"]\n");
    let zone = zone.as_str();
    let records = "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\n\
                   ns IN A 192.0.2.1\n";
    let cases = [
        (
            "in-force",
            zone.to_owned(),
            records.to_owned(),
            node("\"example.test\", \"*.example.test\""),
            None,
        ),
        (
            "outside",
            zone.to_owned(),
            records.to_owned(),
            node("\"dns.example.org\""),
            Some("in no zone of this server"),
        ),
        (
            "turned-off",
            format!("{zone}enabled = false\n"),
            records.to_owned(),
            node("\"example.test\""),
            Some("turned off"),
        ),
        (
            "query-from",
            format!("{plain}query_from = [\"192.168.0.0/16\"]\n"),
            records.to_owned(),
            node("\"example.test\""),
            Some("query_from"),
        ),
        (
            "lifetime",
            zone.to_owned(),
            format!("{records}_acme-challenge 300 IN TXT \"held\"\n"),
            node("\"example.test\""),
            Some("has a lifetime of 300 seconds"),
        ),
    ];
    for (case, zone, records, node, refusal) in cases {
        let (_dir, manager) = preflighted();
        let file = |path: &str, content: String| config::Payload::CreateFile {
            path: std::path::PathBuf::from(path),
            content,
        };
        let command = config::Command {
            id: config::CommandId::new(case).unwrap(),
            origin: config::ChangeOrigin::Filesystem,
            authority: tadoru_core::rights::Authority::Server,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: config::Payload::Batch(vec![
                file("zones/example-test/zone.toml", zone),
                file("zones/example-test/records.zone", records),
                config::Payload::ReplaceFile {
                    path: std::path::PathBuf::from("node.toml"),
                    content: node,
                },
            ]),
        };
        let outcome = manager.submit(command, UnixSeconds::new(150));
        match refusal {
            None => {
                outcome.unwrap_or_else(|error| panic!("{case}: {error}"));
            }
            Some(words) => {
                let refused = outcome.expect_err(case).to_string();
                assert!(refused.contains(words), "{case}: {refused}");
            }
        }
    }
}

/// The stop of the writers lets a change that holds the lock land, and refuses the next one.
/// A command stops in its preflight with the lock while the stop runs, and is let go a moment
/// later: the stop waits for it, its revision is the current one, and a submit after the stop
/// answers `Stopping`.
#[test]
fn the_stop_lets_a_held_change_land_and_refuses_the_next() {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| config::Decided {
        path: dir.path().join(name),
        source: config::Source::Flag,
    };
    let roots = Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();
    state::state_file::testing::state_file(&roots.state.path).unwrap();
    let (entered, inside) = std::sync::mpsc::channel();
    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = std::sync::Mutex::new(released);
    let manager = Arc::new(
        config::ConfigManager::open(&roots)
            .unwrap()
            .with_preflight(Box::new(move |_: &settings::Snapshot| {
                let _ = entered.send(());
                let _ = released
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .recv_timeout(Duration::from_secs(10));
                Ok(())
            })),
    );
    let command = |id: &str, text: &str| config::Command {
        id: config::CommandId::new(id).unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: config::Payload::ReplaceFile {
            path: PathBuf::from("server.toml"),
            content: text.into(),
        },
    };
    let writing = Arc::clone(&manager);
    let held = command("held", "# held\n");
    let writer = std::thread::spawn(move || writing.submit(held, UnixSeconds::new(100)));
    inside.recv_timeout(Duration::from_secs(10)).unwrap();

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (stop, mut stopped) = tokio::sync::watch::channel(false);
    let checkpoints = runtime.spawn(async move {
        let _ = stopped.changed().await;
    });
    let watcher = config::watcher::Watcher::start(Arc::clone(&manager), || UnixSeconds::new(100));
    let releaser = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        let _ = release.send(());
    });
    stop_writers(&runtime, &stop, Some(checkpoints), watcher, &manager);
    releaser.join().unwrap();

    let landed = writer.join().unwrap().expect("the held change landed");
    assert_eq!(
        manager.generations().current().unwrap(),
        Some(landed.revision)
    );
    let refused = manager
        .submit(command("after", "# after\n"), UnixSeconds::new(200))
        .expect_err("a change after the stop");
    assert!(
        matches!(refused, config::CommandError::Stopping),
        "{refused:?}"
    );
}

/// What the log said, kept for a test to read.
#[derive(Clone, Default)]
struct Logged(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Logged {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(buffer);
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Logged {
    /// How many lines of the log hold `text`.
    fn lines_with(&self, text: &str) -> usize {
        let kept = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        String::from_utf8_lossy(&kept)
            .lines()
            .filter(|line| line.contains(text))
            .count()
    }
}

/// A wait of the stop that takes longer than its warning says so once and waits on, and the
/// value it waited for comes back. One that ends first says nothing.
#[tokio::test]
async fn wait_for_warns_once_and_waits_on() {
    let logged = Logged::default();
    let writer = logged.clone();
    crate::logging::registered_beside();
    let _log = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish(),
    );
    let slow = async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        7
    };
    assert_eq!(
        wait_for(slow, "a slow writer", Duration::from_millis(10)).await,
        (7, Waited::Long)
    );
    assert_eq!(logged.lines_with("a slow writer"), 1);
    assert_eq!(
        wait_for(async { 8 }, "a ready writer", Duration::from_secs(10)).await,
        (8, Waited::Promptly)
    );
    assert_eq!(logged.lines_with("a ready writer"), 0);
}

/// The forwarding of a revision, built from `forwarders` with the run values of `walking`.
fn forwarding_of(forwarders: &str, walking: &Walking) -> Forwarding {
    let raw: settings::raw::Server =
        toml::from_str(&format!("forwarders = {forwarders}\n")).unwrap();
    let server = settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
    build_forwarding(&server, &settings::Node::default(), walking)
}

/// Each encrypted entry becomes one upstream per address, of its protocol, with its name, its
/// port and, for HTTPS on HTTP/2 or HTTP/3, its path. Eight addresses in all, the most that
/// `forwarders` holds, make eight upstreams, so the retry floor of one attempt per upstream
/// reaches the eighth.
#[test]
fn each_address_of_an_encrypted_entry_is_an_upstream() {
    let five: Vec<String> = (1..=5).map(|n| format!("192.0.2.{n}")).collect();
    let forwarding = forwarding_of(
        &format!(
            "[\"tls://dns.example.net ({})\", \"https://dns.example.net/q (198.51.100.1)\", \
             \"quic://dns.example.net:8853 (198.51.100.2)\", \
             \"h3://dns.example.net/h (198.51.100.3)\"]",
            five.join(", ")
        ),
        &Walking::default(),
    );
    let upstreams = &forwarding.upstreams;
    assert_eq!(upstreams.len(), 8);
    let port = |address: &resolver::UpstreamAddress| match address.peer() {
        tadoru_core::Destination::Address(socket) => socket.port(),
        tadoru_core::Destination::Name { port, .. } => *port,
    };
    for (n, upstream) in upstreams.iter().take(5).enumerate() {
        assert_eq!(upstream.protocol(), resolver::UpstreamProtocol::Tls);
        let address = &upstream.addresses()[0];
        assert_eq!(
            *address.peer(),
            tadoru_core::Destination::Address(format!("192.0.2.{}:853", n + 1).parse().unwrap())
        );
        assert_eq!(
            address.server_name().map(|name| name.to_str().into_owned()),
            Some(String::from("dns.example.net"))
        );
    }
    assert_eq!(upstreams[5].protocol(), resolver::UpstreamProtocol::Https);
    assert_eq!(upstreams[5].addresses()[0].path(), Some("/q"));
    assert_eq!(port(&upstreams[5].addresses()[0]), 443);
    assert_eq!(upstreams[6].protocol(), resolver::UpstreamProtocol::Quic);
    assert_eq!(port(&upstreams[6].addresses()[0]), 8853);
    assert_eq!(upstreams[7].protocol(), resolver::UpstreamProtocol::Http3);
    assert_eq!(upstreams[7].addresses()[0].path(), Some("/h"));
    assert_eq!(port(&upstreams[7].addresses()[0]), 443);
    assert_eq!(
        upstreams[7].addresses()[0]
            .server_name()
            .map(|name| name.to_str().into_owned()),
        Some(String::from("dns.example.net"))
    );
}

/// The forwarding and the client of the walk of a `server.toml` of `text`, with the run values
/// of a fresh run.
fn forwarding_and_walk(text: &str) -> (Forwarding, UpstreamClient) {
    let raw: settings::raw::Server = toml::from_str(text).unwrap();
    let server = settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
    let walking = Walking::default();
    let node = settings::Node::default();
    let walk = outbound_client(&server, &node, &walking.sockets, &walking.case_marks);
    (build_forwarding(&server, &node, &walking), walk)
}

/// The forwarders take the routes of the `node.toml` of their revision: with a proxy and the
/// kinds of the defaults they go direct, and with `forwarders` added to `outbound_proxy_for`
/// each entry goes through the proxy, a plain one over TCP, and the routes of the pipeline are
/// those of the node. Break: build the
/// forwarders with `Routes::direct()`.
#[test]
fn the_forwarders_take_the_routes_of_the_node() {
    let server = |text: &str| {
        let raw: settings::raw::Server = toml::from_str(text).unwrap();
        settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap()
    };
    let plain = server("forwarders = [\"192.0.2.53\"]\n");
    let encrypted = server("forwarders = [\"tls://dns.example (192.0.2.54)\"]\n");
    let node = |text: &str| {
        let raw: settings::raw::Node = toml::from_str(text).unwrap();
        settings::Node::validate(raw, std::path::Path::new("node.toml")).unwrap()
    };
    let proxy = "outbound_proxy = \"socks5://127.0.0.1:9050\"\n";
    let walking = Walking::default();
    let defaults = node(proxy);
    let forwarders = node(&format!("{proxy}outbound_proxy_for = [\"forwarders\"]\n"));
    for server in [&plain, &encrypted] {
        let forwarding = build_forwarding(server, &defaults, &walking);
        assert_eq!(&forwarding.routes, defaults.routes());
        let shown = format!("{:?}", forwarding.upstreams);
        assert!(
            shown.contains("route: Direct") && !shown.contains("Proxy {"),
            "{shown}"
        );

        let forwarding = build_forwarding(server, &forwarders, &walking);
        assert_eq!(&forwarding.routes, forwarders.routes());
        let shown = format!("{:?}", forwarding.upstreams);
        assert!(
            shown.contains("route: Proxy {") && !shown.contains("Direct"),
            "{shown}"
        );
        assert!(!shown.contains("protocol: Udp"), "{shown}");
    }
    let direct = format!(
        "{:?}",
        build_forwarding(&plain, &defaults, &walking).upstreams
    );
    assert!(direct.contains("protocol: Udp"), "{direct}");
}

/// A forwarder on loopback that answers each query with SERVFAIL and counts them. A failure
/// code is no answer, so the resolution goes on to its next attempt at once.
struct Failing {
    socket: SocketAddr,
    asked: Arc<std::sync::atomic::AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Failing {
    async fn bind() -> Self {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = udp.local_addr().unwrap();
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = Arc::clone(&asked);
        let task = tokio::spawn(async move {
            let mut buffer = [0u8; 1500];
            while let Ok((len, from)) = udp.recv_from(&mut buffer).await {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                // The query back, with QR set and the code SERVFAIL (2): its ID, its question
                // and the case of its name stay, so the client takes it as the reply.
                let mut reply = buffer[..len].to_vec();
                if reply.len() >= 4 {
                    reply[2] |= 0x80;
                    reply[3] = (reply[3] & 0xf0) | 2;
                }
                let _ = udp.send_to(&reply, from).await;
            }
        });
        Self {
            socket,
            asked,
            task,
        }
    }

    fn asked(&self) -> usize {
        self.asked.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Drop for Failing {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Ask one question of `count` forwarders that all fail, with the settings of `text`, and give
/// the count of queries that each one got, from the fewest up. The order of the attempts is the
/// choice of the health of the upstreams, so the counts are sorted.
async fn asked_of(text: &str, count: usize) -> Vec<usize> {
    let mut failing = Vec::with_capacity(count);
    for _ in 0..count {
        failing.push(Failing::bind().await);
    }
    let list: Vec<String> = failing
        .iter()
        .map(|one| format!("\"{}\"", one.socket))
        .collect();
    let (forwarding, _) =
        forwarding_and_walk(&format!("forwarders = [{}]\n{text}", list.join(", ")));
    let request = resolver::Request::new(dns_proto::Question {
        name: dns_proto::Name::from_text("www.example.net").unwrap(),
        qtype: dns_proto::RecordType::A,
        qclass: dns_proto::Class::IN,
    });
    let health = resolver::UpstreamHealth::new(&forwarding.upstreams);
    let failed = forwarding
        .resolution
        .resolve(&request, &forwarding.upstreams, &health)
        .await;
    // Every forwarder failed, so the resolution gives the code of the last of them.
    assert_eq!(
        failed.map(|reply| reply.rcode()).ok(),
        Some(dns_proto::Rcode::SERVFAIL)
    );
    let mut asked: Vec<usize> = failing.iter().map(Failing::asked).collect();
    asked.sort_unstable();
    asked
}

/// A server on loopback that keeps the payload size of the OPT record of each query, or
/// `None` for a query with no OPT record. Where `rejects_edns` holds, it answers a query with
/// an OPT record FORMERR with none, as a server that predates EDNS does, and a query without
/// one NOERROR. Else it answers each NOERROR. The question and its case stay.
struct Offered {
    socket: SocketAddr,
    seen: Arc<std::sync::Mutex<Vec<Option<u16>>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Offered {
    async fn bind(rejects_edns: bool) -> Self {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = udp.local_addr().unwrap();
        let seen: Arc<std::sync::Mutex<Vec<Option<u16>>>> = Arc::default();
        let recorder = Arc::clone(&seen);
        let task = tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            while let Ok((len, from)) = udp.recv_from(&mut buffer).await {
                let Ok(query) = dns_proto::Message::parse(&buffer[..len]) else {
                    continue;
                };
                let offered = query.edns.as_ref().map(|edns| edns.payload_size);
                recorder.lock().unwrap().push(offered);
                let mut reply = dns_proto::Message::response_to(&query, 512);
                if rejects_edns && offered.is_some() {
                    reply.edns = None;
                    reply.set_rcode(dns_proto::Rcode::FORMERR);
                }
                let mut out = Vec::new();
                reply.write(&mut out).unwrap();
                let _ = udp.send_to(&out, from).await;
            }
        });
        Self { socket, seen, task }
    }

    fn seen(&self) -> Vec<Option<u16>> {
        self.seen.lock().unwrap().clone()
    }
}

impl Drop for Offered {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn question_of(name: &str) -> resolver::Request<'static> {
    resolver::Request::new(dns_proto::Question {
        name: dns_proto::Name::from_text(name).unwrap(),
        qtype: dns_proto::RecordType::A,
        qclass: dns_proto::Class::IN,
    })
}

/// The OPT record of a forwarded query and of a query of the walk offers
/// `edns_upstream_payload`, 1232 where the file names none.
#[tokio::test]
async fn each_upstream_query_offers_the_setting() {
    for (text, size) in [
        ("", 1232),
        ("edns_upstream_payload = 1400\n", 1400),
        ("edns_upstream_payload = 512\n", 512),
        ("edns_upstream_payload = 4096\n", 4096),
    ] {
        let forwarder = Offered::bind(false).await;
        let (forwarding, walk) =
            forwarding_and_walk(&format!("forwarders = [\"{}\"]\n{text}", forwarder.socket));
        let health = resolver::UpstreamHealth::new(&forwarding.upstreams);
        forwarding
            .resolution
            .resolve(
                &question_of("www.example.net"),
                &forwarding.upstreams,
                &health,
            )
            .await
            .unwrap();
        assert_eq!(forwarder.seen(), [Some(size)], "forwarded, {text:?}");

        let server = Offered::bind(false).await;
        walk.resolve(
            &question_of("www.example.org"),
            &resolver::Upstream::udp([server.socket]),
        )
        .await
        .unwrap();
        assert_eq!(server.seen(), [Some(size)], "the walk, {text:?}");
    }
}

/// A server that answers FORMERR with no OPT record to a query that offered the setting is
/// asked once more with no OPT record, as before the setting, on the forwarding and on the
/// walk.
#[tokio::test]
async fn the_fallback_without_opt_keeps_its_rule() {
    let text = "edns_upstream_payload = 1400\n";
    let forwarder = Offered::bind(true).await;
    let (forwarding, walk) =
        forwarding_and_walk(&format!("forwarders = [\"{}\"]\n{text}", forwarder.socket));
    let health = resolver::UpstreamHealth::new(&forwarding.upstreams);
    let reply = forwarding
        .resolution
        .resolve(
            &question_of("www.example.net"),
            &forwarding.upstreams,
            &health,
        )
        .await
        .unwrap();
    assert_eq!(reply.rcode(), dns_proto::Rcode::NOERROR);
    assert_eq!(forwarder.seen(), [Some(1400), None], "forwarded");

    let server = Offered::bind(true).await;
    let reply = walk
        .resolve(
            &question_of("www.example.org"),
            &resolver::Upstream::udp([server.socket]),
        )
        .await
        .unwrap();
    assert_eq!(reply.rcode(), dns_proto::Rcode::NOERROR);
    assert_eq!(server.seen(), [Some(1400), None], "the walk");
}

/// Where the client validates, as the pipeline makes it with the default `dnssec_validation`,
/// every query keeps its OPT record: at 1400, an upstream that answers FORMERR with no OPT
/// record is asked once, with 1400, and never again without the record (RFC 6891 section
/// 6.2.2). One attempt, so a retry of the policy does not ask again.
#[tokio::test]
async fn a_validating_client_never_falls_back_without_opt() {
    let forwarder = Offered::bind(true).await;
    let (forwarding, walk) = forwarding_and_walk(&format!(
        "forwarders = [\"{}\"]\nforwarder_retries = 0\nedns_upstream_payload = 1400\n",
        forwarder.socket
    ));
    let resolution = forwarding.resolution.clone().with_dnssec(true);
    let health = resolver::UpstreamHealth::new(&forwarding.upstreams);
    let _ = resolution
        .resolve(
            &question_of("www.example.net"),
            &forwarding.upstreams,
            &health,
        )
        .await;
    assert_eq!(forwarder.seen(), [Some(1400)], "forwarded");

    let server = Offered::bind(true).await;
    // The refusal fails the attempt, as `docs/server/troubleshooting.md` says.
    let refused = walk
        .with_dnssec(true)
        .resolve(
            &question_of("www.example.org"),
            &resolver::Upstream::udp([server.socket]),
        )
        .await;
    assert!(
        format!("{refused:?}").contains("EdnsRefused"),
        "{refused:?}"
    );
    assert_eq!(server.seen(), [Some(1400)], "the walk");
}

/// A real walk of the recursive mode, from a root hint that a route sends to a server on
/// loopback, offers the setting in each query that it sends, its priming first. The server
/// answers nothing useful, so the walk fails, after it asked. The route of a walk needs debug
/// assertions.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_walk_from_the_root_offers_the_setting() {
    let root = Offered::bind(false).await;
    let raw: settings::raw::Server =
        toml::from_str("resolution = \"recurse\"\nedns_upstream_payload = 1400\n").unwrap();
    let server = settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
    let hint = std::net::IpAddr::from([192, 0, 2, 1]);
    let walk = walk_of(&server, &settings::Node::default(), &Walking::default())
        .with_hints(vec![hint])
        .with_route(hint, root.socket);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let _ = walk
        .resolve(&question_of("www.example.org"), deadline)
        .await;
    let seen = root.seen();
    assert!(!seen.is_empty(), "the walk asked nothing");
    assert!(
        seen.iter().all(|offered| *offered == Some(1400)),
        "{seen:?}"
    );
}

/// A server on loopback, over UDP and TCP on one port, that answers each query with
/// `count` addresses of the name asked. Over UDP it cuts the answer with TC where it is
/// longer than the size that the query offered, and over TCP it sends it whole. It counts the
/// queries over TCP.
struct Large {
    socket: SocketAddr,
    over_tcp: Arc<std::sync::atomic::AtomicUsize>,
    tasks: [tokio::task::JoinHandle<()>; 2],
}

impl Large {
    async fn bind(count: u8) -> Self {
        let (udp, tcp) = loop {
            let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let port = udp.local_addr().unwrap().port();
            if let Ok(tcp) = tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
                break (udp, tcp);
            }
        };
        let socket = udp.local_addr().unwrap();
        let reply_to = move |bytes: &[u8], room: Option<usize>| -> Vec<u8> {
            let query = dns_proto::Message::parse(bytes).unwrap();
            let mut reply = dns_proto::Message::response_to(&query, 4096);
            let name = query.questions[0].name.clone();
            reply.answers = (1..=count)
                .map(|n| {
                    dns_proto::Record::new(
                        name.clone(),
                        dns_proto::Class::IN,
                        dns_proto::Ttl::new(60).unwrap(),
                        dns_proto::RData::A(std::net::Ipv4Addr::new(10, 0, 1, n)),
                    )
                })
                .collect();
            let mut out = Vec::new();
            reply.write(&mut out).unwrap();
            if room.is_some_and(|room| out.len() > room) {
                reply.answers.clear();
                reply.flags = reply.flags.with_truncated(true);
                out.clear();
                reply.write(&mut out).unwrap();
            }
            out
        };
        let by_udp = tokio::spawn(async move {
            let mut buffer = [0u8; 4096];
            while let Ok((len, from)) = udp.recv_from(&mut buffer).await {
                let Ok(query) = dns_proto::Message::parse(&buffer[..len]) else {
                    continue;
                };
                let room = usize::from(query.effective_payload_size(u16::MAX));
                let _ = udp
                    .send_to(&reply_to(&buffer[..len], Some(room)), from)
                    .await;
            }
        });
        let over_tcp: Arc<std::sync::atomic::AtomicUsize> = Arc::default();
        let counted = Arc::clone(&over_tcp);
        let by_tcp = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while let Ok((mut stream, _)) = tcp.accept().await {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let mut length = [0u8; 2];
                if stream.read_exact(&mut length).await.is_err() {
                    continue;
                }
                let mut bytes = vec![0u8; usize::from(u16::from_be_bytes(length))];
                if stream.read_exact(&mut bytes).await.is_err() {
                    continue;
                }
                let reply = reply_to(&bytes, None);
                let mut framed = u16::try_from(reply.len()).unwrap().to_be_bytes().to_vec();
                framed.extend_from_slice(&reply);
                let _ = stream.write_all(&framed).await;
            }
        });
        Self {
            socket,
            over_tcp,
            tasks: [by_udp, by_tcp],
        }
    }
}

impl Drop for Large {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// A large answer arrives whole. At 4096, an answer of 240 addresses, near
/// 4 KB, comes over UDP and is read whole, with no query over TCP. At 1232 the server cuts the
/// same answer with TC, and the client reads it whole over TCP.
#[tokio::test]
async fn a_large_answer_is_read_whole_over_udp_or_after_tc_over_tcp() {
    for (size, over_tcp) in [(4096, 0), (1232, 1)] {
        let server = Large::bind(240).await;
        let (_, walk) = forwarding_and_walk(&format!("edns_upstream_payload = {size}\n"));
        let reply = walk
            .resolve(
                &question_of("big.example.org"),
                &resolver::Upstream::udp([server.socket]),
            )
            .await
            .unwrap();
        assert_eq!(reply.answers.len(), 240, "{size}");
        assert!(!reply.flags.truncated(), "{size}");
        assert_eq!(
            server.over_tcp.load(std::sync::atomic::Ordering::SeqCst),
            over_tcp,
            "{size}"
        );
    }
}

/// Where the file names neither key, a forwarder waits `upstream_timeout_ms` and takes
/// `max_retries`, as before the keys existed: two forwarders and three retries make four
/// queries, two to each.
#[tokio::test]
async fn without_its_keys_a_forwarder_keeps_the_timeout_and_the_retries_of_today() {
    let (forwarding, walk) = forwarding_and_walk("upstream_timeout_ms = 1500\nmax_retries = 3\n");
    assert_eq!(
        forwarding.resolution.upstream_timeout(),
        Duration::from_millis(1500)
    );
    assert_eq!(walk.timeout(), Duration::from_millis(1500));
    assert_eq!(
        asked_of("upstream_timeout_ms = 1500\nmax_retries = 3\n", 2).await,
        [2, 2]
    );
}

/// Where the file names both keys, a forwarder takes them, and the walk keeps
/// `upstream_timeout_ms`. Two retries make three queries over two forwarders, where
/// `max_retries = 5` would make six.
#[tokio::test]
async fn a_forwarder_takes_its_own_keys_and_the_walk_keeps_the_old_ones() {
    let text = "upstream_timeout_ms = 1500\nmax_retries = 5\n\
                forwarder_timeout_ms = 700\nforwarder_retries = 2\n";
    let (forwarding, walk) = forwarding_and_walk(text);
    assert_eq!(
        forwarding.resolution.upstream_timeout(),
        Duration::from_millis(700)
    );
    assert_eq!(walk.timeout(), Duration::from_millis(1500));
    assert_eq!(asked_of(text, 2).await, [1, 2]);
}

/// `forwarder_retries = 0` still asks each forwarder of the list once, and no more, whatever
/// `max_retries` says.
#[tokio::test]
async fn no_forwarder_retries_asks_each_upstream_once() {
    assert_eq!(
        asked_of("max_retries = 10\nforwarder_retries = 0\n", 3).await,
        [1, 1, 1]
    );
}

/// `forwarder_concurrency` reaches the forwarding: one at a time where the file names none or
/// says 1, and two where it says 2. Break: build every forwarding with `Concurrency::One`.
#[test]
fn the_forwarding_takes_its_concurrency_from_the_file() {
    for (text, concurrency) in [
        ("", pipeline::Concurrency::One),
        ("forwarder_concurrency = 1\n", pipeline::Concurrency::One),
        ("forwarder_concurrency = 2\n", pipeline::Concurrency::Two),
    ] {
        let (forwarding, _) = forwarding_and_walk(text);
        assert_eq!(forwarding.concurrency, concurrency, "{text:?}");
    }
}

/// `keep_one_row_in` reaches the settings of the pipeline as its sample: 7 gives one in 7, and a
/// file with no such key one in 1. Break: give the pipeline one in 1 whatever the file says.
#[test]
fn keep_one_row_in_reaches_the_sample_of_the_pipeline() {
    let sample = |text: &str| build_settings(&snapshot_of(text, 1), &Walking::default()).sample;
    assert_eq!(sample("keep_one_row_in = 7"), query_log::OneIn::of(7));
    assert_eq!(sample(""), query_log::OneIn::EVERY);
}

/// Revision `revision` of the file `text` of `server.toml`, with a `node.toml` that lets the
/// loopback ask for recursion and an empty `blocking.toml`.
fn snapshot_of(text: &str, revision: u64) -> settings::Snapshot {
    let raw: settings::raw::Server = toml::from_str(text).unwrap();
    let server = settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
    let blocking = settings::Blocking::from_text("", std::path::Path::new("blocking.toml"))
        .expect("a checked file");
    let node: settings::raw::Node = toml::from_str("allow_recursion = [\"127.0.0.0/8\"]").unwrap();
    let node = settings::Node::validate(node, std::path::Path::new("node.toml")).unwrap();
    settings::Snapshot::new(
        Revision::new(revision),
        node,
        server,
        blocking,
        Default::default(),
        std::collections::BTreeMap::new(),
        Arc::default(),
    )
}

/// Ask `service` for the address of `name`, with recursion desired, from the loopback, and
/// check that it answers NOERROR.
async fn ask_recursively(service: &DnsService, name: &str) {
    let question = dns_proto::Question {
        name: dns_proto::Name::from_text(name).unwrap(),
        qtype: dns_proto::RecordType::A,
        qclass: dns_proto::Class::IN,
    };
    let mut query = dns_proto::Message::query(0x1234, dns_proto::Opcode::QUERY, question);
    query.flags = query.flags.with_recursion_desired(true);
    let mut bytes = Vec::new();
    query.write(&mut bytes).unwrap();
    let context = pipeline::QueryContext::new(
        pipeline::PeerAddress::new(SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 5353)))
            .expect("not mapped"),
        SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 53)),
        pipeline::Transport::Udp,
        1232,
        pipeline::Relays::Ip {
            proxy_header: false,
            http: None,
        },
    );
    let mut out = Vec::new();
    service.handle(&bytes, context, &mut out).await;
    let answer = dns_proto::Message::parse(&out).unwrap();
    assert_eq!(answer.rcode(), dns_proto::Rcode::NOERROR, "{name}");
}

/// The questions that a service gets for `names` of the file `text`, where `{a}` and `{b}` are
/// two forwarders on loopback that answer every question with no data. Answers how many
/// queries each forwarder heard, from the fewest up.
async fn heard_by_two(text: &str, names: &[&str]) -> Vec<usize> {
    let (one, two) = (Offered::bind(false).await, Offered::bind(false).await);
    let text = text
        .replace("{a}", &one.socket.to_string())
        .replace("{b}", &two.socket.to_string());
    let service = DnsService::new();
    service.reload(
        tadoru_core::Revision::new(1),
        build_settings(&snapshot_of(&text, 1), &Walking::default()),
    );
    for name in names {
        ask_recursively(&service, name).await;
    }
    // A loser of a race is dropped once the winner is in, and its datagram is out by then.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut heard = vec![one.seen().len(), two.seen().len()];
    heard.sort_unstable();
    heard
}

/// A reload that turns `forwarder_concurrency` from 1 to 2 over the same list reaches the
/// forwarder in force. The list, the alpha, the timeout and the deadline stay, so the reload
/// keeps the samples that revision 1 measured one at a time, and the forwarder of revision 2
/// races: the next question asks both forwarders. Break: keep the concurrency of the old
/// forwarder where the reload keeps its health.
#[tokio::test]
async fn a_reload_to_two_at_once_reaches_the_forwarder_in_force() {
    let (one, two) = (Offered::bind(false).await, Offered::bind(false).await);
    let text = |concurrency: u8| {
        format!(
            "forwarders = [\"{}\", \"{}\"]\nforwarder_concurrency = {concurrency}\n\
             dnssec_validation = false\n",
            one.socket, two.socket
        )
    };
    let service = DnsService::new();
    service.reload(
        tadoru_core::Revision::new(1),
        build_settings(&snapshot_of(&text(1), 1), &Walking::default()),
    );
    for name in ["a.forwarded.net", "b.forwarded.net", "c.forwarded.net"] {
        ask_recursively(&service, name).await;
    }
    let before = (one.seen().len(), two.seen().len());
    assert_eq!(before.0 + before.1, 3, "one at a time: {before:?}");
    assert!(
        before.0 > 0 && before.1 > 0,
        "each has a sample: {before:?}"
    );
    service.reload(
        tadoru_core::Revision::new(2),
        build_settings(&snapshot_of(&text(2), 2), &Walking::default()),
    );
    ask_recursively(&service, "d.forwarded.net").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        (one.seen().len(), two.seen().len()),
        (before.0 + 1, before.1 + 1),
        "both heard the question after the reload"
    );
}

/// With `forwarder_concurrency = 2`, a question that a client waits for asks two forwarders
/// of the list at once, once each has a sample: three names make four queries, two to each,
/// because the first two turns go alone, to sample each forwarder. A `[[forward]]` races
/// inside its `to` the same way. Control: with 1, three names make three queries. Break:
/// build every forwarding with `Concurrency::One` (three queries).
#[tokio::test]
async fn two_at_once_asks_two_forwarders_of_a_list() {
    let off = "dnssec_validation = false\n";
    let names = ["a.forwarded.net", "b.forwarded.net", "c.forwarded.net"];
    assert_eq!(
        heard_by_two(
            &format!("forwarders = [\"{{a}}\", \"{{b}}\"]\nforwarder_concurrency = 2\n{off}"),
            &names
        )
        .await,
        [2, 2]
    );
    let one = heard_by_two(
        &format!("forwarders = [\"{{a}}\", \"{{b}}\"]\nforwarder_concurrency = 1\n{off}"),
        &names,
    )
    .await;
    assert_eq!(one.iter().sum::<usize>(), 3, "{one:?}");
    let corp = [
        "a.corp.forwarded.net",
        "b.corp.forwarded.net",
        "c.corp.forwarded.net",
    ];
    assert_eq!(
        heard_by_two(
            &format!(
                "forwarder_concurrency = 2\n{off}\n[[forward]]\nsuffix = \"corp.forwarded.net\"\n\
                 to = [\"{{a}}\", \"{{b}}\"]\ndnssec = \"insecure\"\n"
            ),
            &corp
        )
        .await,
        [2, 2]
    );
}

/// The forwarding of each revision sends on the connections of the run, so a revision that
/// keeps an entry keeps its open connection.
#[tokio::test]
async fn every_revision_shares_the_connections_of_the_run() {
    let walking = Walking {
        encrypted: Some(resolver::Encrypted::new(
            &resolver::TlsClients::new(rustls::RootCertStore::empty()).unwrap(),
        )),
        ..Walking::default()
    };
    let entry = "[\"tls://dns.example.net (192.0.2.1)\"]";
    let before = forwarding_of(entry, &walking);
    let after = forwarding_of(entry, &walking);
    let shared = |forwarding: &Forwarding| forwarding.resolution.client().encrypted().cloned();
    let (before, after) = (shared(&before).unwrap(), shared(&after).unwrap());
    assert!(before.shares_connections_with(&after));
}

/// A source address this machine does not hold is refused where the generation activates, and
/// the message names it. 192.0.2.1 is a documentation address, which no machine holds.
#[test]
fn the_preflight_refuses_a_source_address_this_machine_does_not_hold() {
    let root = std::path::Path::new("/etc/tadoru");
    let server = settings::Server::validate(
        toml::from_str("# nothing\n").expect("valid TOML"),
        std::path::Path::new("server.toml"),
    )
    .expect("valid server.toml");
    let none = zone::Zones::new(Vec::new(), zone::Served::Locally).expect("no zone");
    let node = |text: &str| {
        settings::Node::validate(
            toml::from_str(text).expect("valid TOML"),
            std::path::Path::new("node.toml"),
        )
        .expect("valid node.toml")
    };
    let refused = node_refusals(
        root,
        &server,
        &node("outbound_addresses = [\"127.0.0.1\", \"192.0.2.1\"]\n"),
        settings::cross_file::Dns01Zones::alone(&none),
    )
    .expect_err("no machine holds 192.0.2.1");
    assert!(refused.contains("192.0.2.1"), "{refused}");
    assert!(refused.contains("outbound_addresses"), "{refused}");
    assert!(
        node_refusals(
            root,
            &server,
            &node("outbound_addresses = [\"127.0.0.1\"]\n"),
            settings::cross_file::Dns01Zones::alone(&none),
        )
        .is_ok()
    );
}

/// Every `tadoru zone` command that `docs/server/zones.md` names is a command of this binary. The
/// page of zones is not the page of commands, so a renamed command left it behind before this.
#[test]
fn the_zones_page_names_commands_that_exist() {
    use clap::CommandFactory as _;

    let page = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the workspace root is one directory up")
        .join("docs/server/zones.md");
    let text = std::fs::read_to_string(&page).expect("the manual page is there");
    let command = Args::command();
    let zone = command
        .find_subcommand("zone")
        .expect("tadoru has a zone command");
    let named: Vec<&str> = text
        .split("tadoru zone ")
        .skip(1)
        .filter_map(|rest| {
            rest.split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
                .next()
        })
        .collect();
    assert!(
        !named.is_empty(),
        "docs/server/zones.md names no zone command"
    );
    for name in named {
        assert!(
            zone.find_subcommand(name).is_some(),
            "docs/server/zones.md names `tadoru zone {name}`, which this binary does not have"
        );
    }

    // And each example line parses, its flags and its arguments, up to a redirection of the
    // shell. A flag renamed in the code left the example behind before this. Review found it.
    let mut fenced = false;
    let mut parsed = 0;
    for line in text.lines() {
        if line.starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if !fenced || !line.starts_with("tadoru zone ") {
            continue;
        }
        let words: Vec<&str> = line
            .split_whitespace()
            .take_while(|word| !word.starts_with('>') && !word.starts_with('#'))
            .collect();
        if let Err(error) = <Args as clap::Parser>::try_parse_from(&words) {
            panic!("docs/server/zones.md has `{line}`, which does not parse: {error}");
        }
        parsed += 1;
    }
    assert!(
        parsed > 0,
        "docs/server/zones.md has no example of a zone command"
    );
}

/// The manual names every command and every flag.
///
/// `docs/server/cli.md` is written rather than generated, because a page of `--help`
/// output is not a page anybody reads. The list of commands and flags is still the
/// code's, so this test owns it: a subcommand or a flag added without its mention in
/// the manual fails the build.
#[test]
fn the_manual_names_every_command_and_flag() {
    use clap::CommandFactory as _;

    let page = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the workspace root is one directory up")
        .join("docs/server/cli.md");
    let text = std::fs::read_to_string(&page).expect("the manual page is there");

    let command = Args::command();
    let mut missing = Vec::new();

    // A global flag is on every subcommand, and the page lists those once in a
    // table of its own, so the whole page is where to look for one.
    let global: Vec<String> = command
        .get_arguments()
        .filter_map(clap::Arg::get_long)
        .map(|flag| format!("--{flag}"))
        .collect();
    for flag in &global {
        if !names_flag(&text, flag) {
            missing.push(flag.clone());
        }
    }

    for group in command.get_subcommands() {
        let name = group.get_name();
        // The section for this group of commands, and not the whole page. A flag
        // documented under the wrong command passed before this. Found by review.
        let section = section(&text, name);
        if section.is_empty() {
            missing.push(format!("a section for {name}"));
            continue;
        }
        // A command with no subcommand has a row of its own where its heading is shared with
        // another command, and its flags are in that row, not anywhere in the section.
        let shared = section
            .lines()
            .next()
            .is_some_and(|heading| heading.split('`').skip(1).step_by(2).count() > 1);
        let rows = rows_of(section, &[name]);
        if shared && group.get_subcommands().next().is_none() && rows.is_empty() {
            missing.push(format!("a row for {name}"));
        }
        for flag in group.get_arguments().filter_map(clap::Arg::get_long) {
            let flag = format!("--{flag}");
            let named = if rows.is_empty() {
                names_flag(section, &flag)
            } else {
                rows.iter().any(|row| names_flag(row, &flag))
            };
            if !named && !global.contains(&flag) {
                missing.push(format!("{name} {flag}"));
            }
        }
        walk(group, &mut vec![name], section, &global, &mut missing);
    }
    assert!(
        missing.is_empty(),
        "docs/server/cli.md does not name {missing:?}"
    );
}

/// The matchers of the cli.md test refuse what their comments say they refuse.
#[test]
fn the_matchers_of_the_cli_page_test_refuse_what_they_should() {
    let table = "| `zone journal remake` | A zone | none |\n\
                 | `zone journal cut` | A zone | `--at` |\n\
                 Run `tadoru zone journal remake` now.\n\
                 | `cache flush NAME` | A name | `--all` |\n\
                 | `cache flush-all` | none | none |\n";
    assert!(rows_of(table, &["zone", "journal"]).is_empty());
    assert_eq!(rows_of(table, &["zone", "journal", "remake"]).len(), 1);
    assert_eq!(rows_of(table, &["cache", "flush"]).len(), 1);
    assert!(
        rows_of(
            "Run `tadoru zone journal cut` now.\n",
            &["zone", "journal", "cut"]
        )
        .is_empty()
    );
    assert!(!has_word("--address", "--add"));
    assert!(has_word("`--add`, `--ttl`", "--add"));
    let page =
        "\n## `tadoru zone journal`\nrows\n\n## `tadoru backup` and `tadoru restore`\nboth\n";
    assert_eq!(section(page, "zone"), "");
    assert!(section(page, "backup").starts_with("## `tadoru backup` and"));
    assert!(section(page, "restore").contains("both"));
}

/// Every command under `parent`, at every level, has a row in the table of its group, and the
/// row names each flag of the command. `path` is the words from the group down to `parent`.
fn walk<'a>(
    parent: &'a clap::Command,
    path: &mut Vec<&'a str>,
    section: &str,
    global: &[String],
    missing: &mut Vec<String>,
) {
    for one in parent.get_subcommands() {
        path.push(one.get_name());
        // A command that only holds other commands has no row: each of those has one.
        let rows = rows_of(section, path);
        if rows.is_empty() && one.get_subcommands().next().is_none() {
            missing.push(format!("a row for {}", path.join(" ")));
        }
        for flag in one.get_arguments().filter_map(clap::Arg::get_long) {
            let flag = format!("--{flag}");
            if !rows.iter().any(|row| names_flag(row, &flag)) && !global.contains(&flag) {
                missing.push(format!("{} {flag}", path.join(" ")));
            }
        }
        walk(one, path, section, global, missing);
        path.pop();
    }
}

/// A character that can be part of the name of a command or a flag.
fn is_name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-' || c == '_'
}

/// The text holds `needle` as a whole word: no name character beside it.
fn has_word(text: &str, needle: &str) -> bool {
    text.match_indices(needle).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + needle.len()..].chars().next();
        !before.is_some_and(is_name_char) && !after.is_some_and(is_name_char)
    })
}

/// The section names this flag as a whole word, so `--add` is not found in `--address`.
fn names_flag(section: &str, flag: &str) -> bool {
    has_word(section, flag)
}

/// The rows of the tables of the section whose first cell is this command: the path from the
/// group, or the path without the group word, and then the end of the cell or an argument. A
/// sentence that holds the name of the command is not a row, and neither is a row of a longer
/// command.
fn rows_of<'a>(section: &'a str, path: &[&str]) -> Vec<&'a str> {
    let full = path.join(" ");
    let relative = path[1..].join(" ");
    let forms: Vec<&str> = [full.as_str(), relative.as_str()]
        .into_iter()
        .filter(|form| !form.is_empty())
        .collect();
    section
        .lines()
        .filter(|line| {
            let Some(row) = line.trim_start().strip_prefix('|') else {
                return false;
            };
            let cell = row.split('|').next().unwrap_or_default().replace('`', "");
            let cell = cell.trim();
            forms.iter().any(|form| {
                cell.strip_prefix(form).is_some_and(|rest| {
                    rest.is_empty()
                        || rest.starts_with(' ')
                            && !rest
                                .trim_start()
                                .starts_with(|c: char| c.is_ascii_lowercase())
                })
            })
        })
        .collect()
}

/// The part of the page under a heading that is the command of this group.
///
/// The headings are ``## `tadoru config` `` and the like. One heading can cover two groups
/// whose commands belong together, as ``## `tadoru backup` and `tadoru restore` `` does, so
/// the heading is read as code spans, and one of them must be the command itself. A heading
/// that only mentions the command in a longer span does not match.
fn section<'a>(text: &'a str, group: &str) -> &'a str {
    for (index, _) in text.match_indices("\n## ") {
        let rest = &text[index + 1..];
        let heading = rest.lines().next().unwrap_or_default();
        let wanted = format!("tadoru {group}");
        if !heading
            .split('`')
            .skip(1)
            .step_by(2)
            .any(|span| span == wanted)
        {
            continue;
        }
        let end = rest[1..].find("\n## ").map_or(rest.len(), |at| at + 1);
        return &rest[..end];
    }
    ""
}

/// The bridge from two files to what a request reads: each group gets the keys of the
/// sources it named, in that order, and the answer it did not write.
///
/// `config` checks one file at a time, so this function is the only place where a group
/// of `clients.toml` meets the sources of `blocking.toml`.
/// Found by review: nothing
/// tested it, and a group resolving to the wrong list blocks the wrong machines.
#[test]
fn each_group_gets_the_keys_of_the_sources_it_named() {
    let blocking = {
        let raw: settings::raw::Blocking = toml::from_str(
            "mode = \"nxdomain\"\n\
             [[source]]\nid = \"ads\"\nurl = \"https://example.test/ads.txt\"\n\
             [[source]]\nid = \"malware\"\nurl = \"https://example.test/bad.txt\"\n\
             [[regex]]\npattern = \"tracker\"\ngroups = [\"kids\"]\n",
        )
        .unwrap();
        settings::Blocking::validate(raw, std::path::Path::new("blocking.toml")).unwrap()
    };
    let clients = {
        let raw: settings::raw::Clients = toml::from_str(
            "[[group]]\nname = \"default\"\nsources = \"all\"\n\
             [[group]]\nname = \"kids\"\nsources = [\"malware\", \"ads\"]\n\
             mode = \"zero\"\nblock = [\"games.example\"]\ncname_blocking = false\n\
             [[group]]\nname = \"guest\"\nsources = []\nblocking = false\n",
        )
        .unwrap();
        settings::clients::validate(raw, std::path::Path::new("clients.toml")).unwrap()
    };

    let patterns =
        settings::patterns::compile(std::path::Path::new("."), &blocking, &clients).unwrap();

    let snapshot = settings::Snapshot::new(
        Revision::new(7),
        settings::Node::default(),
        settings::Server::default(),
        blocking.clone(),
        clients.clone(),
        patterns,
        std::sync::Arc::default(),
    );
    // Through `build_settings` rather than `build_groups`, because that is the seam the
    // server runs and it is where a caller could pair two revisions. Review asked for it.
    let settings = build_settings(&snapshot, &Walking::default());
    let groups = &settings.groups;
    assert_eq!(groups.len(), 3, "one group of the file went missing");

    let ids = |group: &pipeline::Group| -> Vec<String> {
        group
            .sources
            .iter()
            .map(|key| key.id.as_str().to_owned())
            .collect()
    };

    // `all` is every source of the revision, in the order `blocking.toml` named them.
    let default = groups.at(tadoru_core::GroupId::DEFAULT);
    assert_eq!(default.name.as_str(), "default");
    assert_eq!(ids(default), ["ads", "malware"]);
    assert!(default.blocking);
    // The group wrote no mode, so the answer is the one `blocking.toml` gives.
    assert_eq!(default.blocked, blocking.blocked());
    // And the same for the names inside an answer, which this group left to the baseline.
    assert_eq!(default.cname_blocking, blocking.cname_blocking());

    // A named list resolves in the group's own order, and the group's mode wins.
    let kids = groups.at(tadoru_core::GroupId::at(1).unwrap());
    assert_eq!(kids.name.as_str(), "kids");
    assert_eq!(ids(kids), ["malware", "ads"]);
    assert_ne!(
        kids.blocked,
        blocking.blocked(),
        "the group's mode was lost"
    );
    // The group turned the second test off, and the baseline leaves it on. So this asserts
    // the override rather than the value the baseline happens to hold. Found by review, which
    // found nothing here reading `cname_blocking` at all.
    assert!(blocking.cname_blocking(), "the baseline leaves it on");
    assert!(!kids.cname_blocking, "the group's answer was lost");

    // An empty list is no source at all, and the switch travels.
    let guest = groups.at(tadoru_core::GroupId::at(2).unwrap());
    assert_eq!(guest.name.as_str(), "guest");
    assert!(ids(guest).is_empty());
    assert!(!guest.blocking);

    // Every key carries the fingerprint of the settings its source was named under, so
    // two groups naming one list ask for the same compiled set.
    let named = blocking
        .sources()
        .iter()
        .find(|source| source.id().as_str() == "malware")
        .expect("the source is in the file");
    assert_eq!(kids.sources[0].inputs, named.inputs());

    // The pattern rule named one group, so that group carries it and no other does. The
    // lookup is by name, which is what stops a rule landing on the wrong group.
    assert!(!kids.patterns.is_empty(), "the group's rule went missing");
    assert!(default.patterns.is_empty(), "a rule reached another group");
    assert!(guest.patterns.is_empty(), "a rule reached another group");
}

/// The query path learns whether a listener of `node.toml` reads `encrypted_allow_recursion`,
/// which the lookup of an ANAME behind a forward checks.
#[test]
fn the_query_path_learns_whether_an_encrypted_listener_answers() {
    let settings = |text: &str| {
        let raw: settings::raw::Node = toml::from_str(text).unwrap();
        let node = settings::Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
        let snapshot = settings::Snapshot::new(
            Revision::new(1),
            node,
            settings::Server::default(),
            settings::Blocking::default(),
            Default::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        );
        build_settings(&snapshot, &Walking::default())
    };
    assert!(!settings("").encrypted_listener);
    assert!(settings("http_socket = true\n").encrypted_listener);
}

/// `dnssec_validation` gives the query path a validator, with the gate this process built, the
/// grace names of `node.toml`, and the `dnssec_sha1` and `aggressive_nsec` of `server.toml`.
/// Off leaves it without one, and the server answers without validation.
#[test]
fn the_dnssec_switch_gives_the_query_path_a_validator() {
    let snapshot = |text: &str| {
        let raw: settings::raw::Server = toml::from_str(text).unwrap();
        let server = settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
        settings::Snapshot::new(
            Revision::new(1),
            settings::Node::default(),
            server,
            settings::Blocking::default(),
            Default::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        )
    };
    let walking = Walking {
        clock: Some(clock::gate(std::time::Duration::ZERO)),
        ..Walking::default()
    };
    let on = build_settings(&snapshot(""), &walking);
    let validator = on.dnssec.expect("validation is on by default");
    assert_eq!(
        validator.grace_names.len(),
        settings::Node::default().clock_grace_names().len()
    );
    assert!(
        Arc::ptr_eq(&validator.chain, &walking.chain),
        "the route's store"
    );
    assert!(
        Arc::ptr_eq(&validator.negative, &walking.negative),
        "the list the NTA task publishes into"
    );

    assert_eq!(
        validator.support.sha1(),
        resolver::Sha1::Insecure,
        "RFC 9905"
    );
    let sha1 = build_settings(&snapshot("dnssec_sha1 = \"validate\"\n"), &walking);
    let sha1 = sha1.dnssec.expect("validation is on by default");
    assert_eq!(sha1.support.sha1(), resolver::Sha1::Validate);
    assert!(validator.aggressive, "RFC 8198 section 7");
    let plain = build_settings(&snapshot("aggressive_nsec = false\n"), &walking);
    assert!(!plain.dnssec.expect("validation is still on").aggressive);

    let off = build_settings(&snapshot("dnssec_validation = false\n"), &walking);
    assert!(off.dnssec.is_none());

    // A gate this process never built leaves it off too, which is what a test harness gets.
    let nothing = build_settings(&snapshot(""), &Walking::default());
    assert!(nothing.dnssec.is_none());
}

/// `edns_answer_payload` of `server.toml` reaches the policy of each revision, and the cap that
/// the listeners pass holds its largest value, so the setting alone decides the size of an
/// answer over UDP.
#[test]
fn the_answer_size_reaches_the_policy_under_the_cap() {
    let settings = |text: &str| {
        let raw: settings::raw::Server = toml::from_str(text).unwrap();
        let server = settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
        let snapshot = settings::Snapshot::new(
            Revision::new(1),
            settings::Node::default(),
            server,
            settings::Blocking::default(),
            Default::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        );
        build_settings(&snapshot, &Walking::default()).edns_answer_payload
    };
    assert_eq!(settings(""), 1232);
    assert_eq!(settings("edns_answer_payload = 1400\n"), 1400);
    let largest = settings("edns_answer_payload = 4096\n");
    assert_eq!(largest, 4096);
    assert!(MAX_UDP_PAYLOAD >= largest, "the cap cuts the setting");
}

/// `rate_window_minutes` of `server.toml` reaches the policy of each revision, and one minute
/// where it is absent. Break: leave `rate_window` of `build_settings` at its default.
#[test]
fn the_rate_window_reaches_the_policy() {
    let window = |text: &str| {
        let raw: settings::raw::Server = toml::from_str(text).unwrap();
        let server = settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
        let snapshot = settings::Snapshot::new(
            Revision::new(1),
            settings::Node::default(),
            server,
            settings::Blocking::default(),
            Default::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        );
        build_settings(&snapshot, &Walking::default())
            .rate_window
            .minutes()
    };
    assert_eq!(window(""), 1);
    assert_eq!(window("rate_window_minutes = 7\n"), 7);
    assert_eq!(window("rate_window_minutes = 60\n"), 60);
}

/// `rate_udp_queries_per_minute` of `server.toml` reaches the limits of each revision, and the
/// value of `rate_queries_per_minute` where it is absent, so the limits are those of before.
/// Break: leave out `with_udp_queries` in `build_settings`.
#[test]
fn the_bar_of_udp_reaches_the_policy() {
    let rates = |text: &str| {
        let raw: settings::raw::Server = toml::from_str(text).unwrap();
        let server = settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
        let snapshot = settings::Snapshot::new(
            Revision::new(1),
            settings::Node::default(),
            server,
            settings::Blocking::default(),
            Default::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        );
        build_settings(&snapshot, &Walking::default()).rates
    };
    let written = rates("rate_udp_queries_per_minute = 100\n");
    assert_eq!(written.udp_queries_per_minute(), Some(100));
    assert_eq!(written.queries_per_minute(), Some(1000));
    assert_eq!(rates("").udp_queries_per_minute(), Some(1000));
    assert_eq!(
        rates("rate_queries_per_minute = 300\n"),
        tadoru_core::RateLimits::new(300, Vec::new())
    );
    assert_eq!(
        rates("rate_udp_queries_per_minute = 0\n").udp_queries_per_minute(),
        None
    );
}

/// `rate_stranger_answers_per_minute` and `rate_stranger_answers_per_second` of `server.toml` reach
/// the limits of each revision, each apart from the other, with 60 and 500 where they are absent
/// and zero as off. Break: leave out `with_strangers` in `build_settings`, or pass the two in the
/// wrong order.
#[test]
fn the_limits_of_strangers_reach_the_policy() {
    let rates = |text: &str| {
        let raw: settings::raw::Server = toml::from_str(text).unwrap();
        let server = settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
        let snapshot = settings::Snapshot::new(
            Revision::new(1),
            settings::Node::default(),
            server,
            settings::Blocking::default(),
            Default::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        );
        build_settings(&snapshot, &Walking::default()).rates
    };
    let absent = rates("");
    assert_eq!(absent.stranger_answers_per_minute(), Some(60));
    assert_eq!(absent.stranger_answers_per_second(), Some(500));
    let written = rates(
        "rate_stranger_answers_per_minute = 7
rate_stranger_answers_per_second = 11
",
    );
    assert_eq!(written.stranger_answers_per_minute(), Some(7));
    assert_eq!(written.stranger_answers_per_second(), Some(11));
    let off = rates(
        "rate_stranger_answers_per_minute = 0
",
    );
    assert_eq!(off.stranger_answers_per_minute(), None);
    assert_eq!(off.stranger_answers_per_second(), Some(500));
    let off = rates(
        "rate_stranger_answers_per_second = 0
",
    );
    assert_eq!(off.stranger_answers_per_minute(), Some(60));
    assert_eq!(off.stranger_answers_per_second(), None);
}

/// `rate_prefix` of `server.toml` reaches the policy of each revision, IPv4 then IPv6, and a
/// /24 and a /56 where it is absent. Break: leave `rate_prefix` of `build_settings` at its
/// default.
#[test]
fn the_rate_prefix_reaches_the_policy() {
    let lengths = |text: &str| {
        let raw: settings::raw::Server = toml::from_str(text).unwrap();
        let server = settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
        let snapshot = settings::Snapshot::new(
            Revision::new(1),
            settings::Node::default(),
            server,
            settings::Blocking::default(),
            Default::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        );
        let grouping = build_settings(&snapshot, &Walking::default()).rate_prefix;
        (grouping.v4(), grouping.v6())
    };
    assert_eq!(lengths(""), (24, 56));
    assert_eq!(lengths("rate_prefix = \"16/48\"\n"), (16, 48));
    assert_eq!(lengths("rate_prefix = \"32/128\"\n"), (32, 128));
}

/// A server of one node answers IXFR with the differences that it published, and keeps the
/// lists that those answers read; a server that sends whole zones keeps none, so the gate and
/// the lists never disagree. Break: the gate
/// `Whole` in `build_settings`, or the lists of `Whole` kept.
#[test]
fn a_server_of_one_node_answers_ixfr_with_its_differences() {
    let snapshot = settings::Snapshot::new(
        Revision::new(7),
        settings::Node::default(),
        settings::Server::default(),
        settings::Blocking::default(),
        Default::default(),
        std::collections::BTreeMap::new(),
        std::sync::Arc::default(),
    );
    assert_eq!(
        build_settings(&snapshot, &Walking::default()).ixfr,
        pipeline::Ixfr::Incremental
    );
    assert_eq!(lists_of(IXFR), config::DifferenceLists::Kept);
    assert_eq!(
        lists_of(pipeline::Ixfr::Whole),
        config::DifferenceLists::Off
    );
}

/// An allow source of `blocking.toml` crosses the bridge with its key: a group that uses it and
/// a block source gets the name that the block source blocks, and a group that uses the block
/// source alone does not. The sets are compiled as the pass compiles them, with the reading,
/// the scope and the fingerprint of each checked source, and the search reads what the query
/// path reads. It names the allow rule as the one that decides, with the origin `source`.
/// Break: a check that leaves `action` unread, a scope that ignores the action, or a key of the
/// allow source without its action.
#[test]
fn an_allow_source_of_the_file_cancels_the_blocks_of_its_groups() {
    let blocking = settings::blocking::Blocking::from_text(
        "[[source]]\nid = \"ads\"\nurl = \"https://example.test/ads.txt\"\n\
         [[source]]\nid = \"fixes\"\nurl = \"https://example.test/fixes.txt\"\n\
         action = \"allow\"\n",
        std::path::Path::new("blocking.toml"),
    )
    .unwrap();
    let clients = {
        let raw: settings::raw::Clients = toml::from_str(
            "[[group]]\nname = \"default\"\nsources = [\"ads\"]\n\
             [[group]]\nname = \"both\"\nsources = \"all\"\n\
             [[client]]\nname = \"laptop\"\naddresses = [\"192.0.2.7\"]\ngroup = \"both\"\n",
        )
        .unwrap();
        settings::clients::validate(raw, std::path::Path::new("clients.toml")).unwrap()
    };
    // Each body names the same name, and each set is compiled from its checked source.
    let mut sets = blocklist::Sources::empty();
    for source in blocking.sources() {
        let mut compiler = blocklist::Compiler::new(source.reading());
        compiler.read_body(b"ads.example.com\n").unwrap();
        let (rules, counts) = compiler.finish();
        sets = sets.with(Arc::new(blocklist::Compiled {
            id: source.id().clone(),
            rules,
            scope: source.scope(),
            counts,
            inputs: source.inputs(),
        }));
    }
    let patterns =
        settings::patterns::compile(std::path::Path::new("."), &blocking, &clients).unwrap();
    let snapshot = settings::Snapshot::new(
        Revision::new(3),
        settings::Node::default(),
        settings::Server::default(),
        blocking,
        clients,
        patterns,
        std::sync::Arc::default(),
    );
    let service =
        pipeline::DnsService::new().with_sources(Arc::new(arc_swap::ArcSwap::from_pointee(sets)));
    service.reload(
        tadoru_core::Revision::new(3),
        build_settings(&snapshot, &Walking::default()),
    );

    let search = |client: &str| {
        let ask = pipeline::SearchAsk {
            name: dns_proto::Name::from_text("ads.example.com").unwrap(),
            qtype: dns_proto::RecordType::A,
            client: pipeline::SearchClient::Name(tadoru_core::ClientName::new(client).unwrap()),
        };
        match service.search(&ask) {
            pipeline::Searched::Found(search) => search,
            pipeline::Searched::NoClient => panic!("no client {client}"),
        }
    };
    let rule = |list: &str| pipeline::SearchRule {
        origin: query_log::BlockOrigin::Source,
        list: Some(list.to_owned()),
        text: Some(String::from("*.ads.example.com")),
    };

    let both = search("laptop");
    assert_eq!(both.group.as_str(), "both");
    assert_eq!(both.decision, pipeline::Decision::Allowed(rule("fixes")));
    let decides: Vec<(blocklist::Action, &pipeline::SearchRule)> = both
        .matches
        .iter()
        .filter(|entry| entry.effect == blocklist::Effect::Decides)
        .map(|entry| (entry.action, &entry.rule))
        .collect();
    assert_eq!(decides, [(blocklist::Action::Allow, &rule("fixes"))]);

    let alone = search("default");
    assert_eq!(alone.group.as_str(), "default");
    assert_eq!(alone.decision, pipeline::Decision::Blocked(rule("ads")));
}

/// The two built-in settings cross the same bridge, in both directions.
///
/// `blocking.toml` here writes the reverse of both defaults, so a group taking the baseline
/// takes a value the code does not fall back to by accident. One group then overrides each
/// setting the other way. Found by review, which found the resolution in
/// `build_groups` tested nowhere: the pipeline tests build a `Group` by hand, and the
/// config tests stop at `GroupConfig`.
#[test]
fn a_group_inherits_or_overrides_the_two_built_in_answers() {
    let blocking = {
        let raw: settings::raw::Blocking = toml::from_str(
            "canary = false\nprivate_relay = \"block\"\n\
         [[source]]\nid = \"ads\"\nurl = \"https://example.test/ads.txt\"\n",
        )
        .unwrap();
        settings::Blocking::validate(raw, std::path::Path::new("blocking.toml")).unwrap()
    };
    // Both reversed, so neither assertion below can pass on the default.
    assert!(!blocking.canary(), "the file is what sets the baseline");
    assert!(blocking.private_relay_blocked());

    let clients = {
        let raw: settings::raw::Clients = toml::from_str(
            "[[group]]\nname = \"default\"\nsources = \"all\"\n\
         [[group]]\nname = \"firefox\"\nsources = \"all\"\ncanary = true\n\
         [[group]]\nname = \"apple\"\nsources = \"all\"\nprivate_relay = \"allow\"\n",
        )
        .unwrap();
        settings::clients::validate(raw, std::path::Path::new("clients.toml")).unwrap()
    };

    let patterns =
        settings::patterns::compile(std::path::Path::new("."), &blocking, &clients).unwrap();
    let settings = build_settings(
        &settings::Snapshot::new(
            Revision::new(9),
            settings::Node::default(),
            settings::Server::default(),
            blocking,
            clients,
            patterns,
            std::sync::Arc::default(),
        ),
        &Walking::default(),
    );
    let groups = &settings.groups;

    // The default group wrote neither, so it takes both baselines.
    let default = groups.at(tadoru_core::GroupId::DEFAULT);
    assert!(!default.canary, "the baseline canary was lost");
    assert!(default.private_relay_blocked, "the baseline block was lost");

    // One group turns the canary back on for itself, and nothing else moves with it.
    let firefox = groups.at(tadoru_core::GroupId::at(1).unwrap());
    assert!(firefox.canary, "the group's canary was lost");
    assert!(
        firefox.private_relay_blocked,
        "one override moved the other setting"
    );

    // And the other lets Private Relay through, while keeping the baseline canary.
    let apple = groups.at(tadoru_core::GroupId::at(2).unwrap());
    assert!(
        !apple.private_relay_blocked,
        "the group's private_relay was lost"
    );
    assert!(!apple.canary, "one override moved the other setting");
}

/// The commit of a revision that turns `metrics_listen` on installs the recorder after the
/// listeners are served, so their buffers show on `/metrics` only through the call of
/// `Listeners::publish_buffers` there. A child process runs the real commit, because the
/// recorder is one for the process: the gauge of both directions of a plain address, a DoQ
/// address and an HTTP/3 address is on the page, with no buffer setting.
#[cfg(target_os = "linux")]
#[test]
fn the_commit_that_installs_the_recorder_shows_the_buffers() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tests::a_child_that_commits_with_metrics",
            "--ignored",
            "--test-threads=1",
            "--nocapture",
        ])
        .output()
        .unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "{said}");
    assert!(said.contains("1 passed"), "the child ran no test: {said}");
}

/// The child of `the_commit_that_installs_the_recorder_shows_the_buffers`.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "the_commit_that_installs_the_recorder_shows_the_buffers runs it in a child process"]
fn a_child_that_commits_with_metrics() {
    use listeners::testing::free_address;
    use server::handle::Direction;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let reload = test_reload(&runtime, dir.path());
    let (chain, key) = listeners::testing::placed_pair(dir.path(), 0);
    let (plain, quic, http3, metrics) = (
        free_address(),
        free_address(),
        free_address(),
        free_address(),
    );
    let raw: settings::raw::Node = toml::from_str(&format!(
        "listen = [\"{plain}\"]\nudp_workers = 1\nmetrics_listen = \"{metrics}\"\n\
         quic_listen = [\"{quic}\"]\nhttp3_listen = [\"{http3}\"]\n\
         tls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
        chain.display().to_string(),
        key.display().to_string(),
    ))
    .unwrap();
    let snapshot = settings::Snapshot::new(
        Revision::new(1),
        settings::Node::validate(raw, std::path::Path::new("node.toml")).unwrap(),
        settings::Server::default(),
        settings::Blocking::default(),
        settings::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        Arc::default(),
    );
    reload.bind_for(&snapshot).unwrap();
    reload.commit(&snapshot);

    let fresh = server::udp::bind_all("127.0.0.1:0".parse().unwrap(), 1).unwrap();
    let kernel = Direction::BOTH.map(|direction| fresh.handles()[0].buffer(direction).unwrap());
    let page = || -> String {
        use std::io::{Read, Write};
        let Ok(mut stream) = std::net::TcpStream::connect(metrics) else {
            return String::new();
        };
        let _ = stream
            .write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        let mut text = String::new();
        let _ = stream.read_to_string(&mut text);
        text
    };
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut text = page();
    while !text.contains(server::telemetry::UDP_SOCKET_BUFFER)
        && std::time::Instant::now() < deadline
    {
        std::thread::sleep(std::time::Duration::from_millis(50));
        text = page();
    }
    for address in [plain, quic, http3] {
        for (direction, size) in Direction::BOTH.into_iter().zip(kernel) {
            let series = format!(
                "{}{{address=\"{address}\",direction=\"{}\"}} {size}",
                server::telemetry::UDP_SOCKET_BUFFER,
                direction.label()
            );
            assert!(
                text.contains(&series),
                "{series} is not on the page:\n{text}"
            );
        }
    }
    drop(reload);
    runtime.shutdown_timeout(std::time::Duration::from_secs(5));
}

/// A reload with no listener bound, for the tests of its preflight.
fn test_reload(runtime: &tokio::runtime::Runtime, config_root: &std::path::Path) -> Reload {
    let cache = Arc::new(cache::Cache::new(
        TtlLimits::default(),
        cache::StaleLimits::OFF,
        1 << 20,
    ));
    let (listeners, _stopping) = listeners::Listeners::new(
        MAX_UDP_PAYLOAD,
        runtime.handle().clone(),
        config_root.to_path_buf(),
        crate::secrets::SecretBook::unset(),
    );
    let clock = clock::gate(std::time::Duration::ZERO);
    Reload {
        learned: learned::Start::new(config_root.to_path_buf(), Arc::default()),
        trust: trust_store::TrustStore::load(),
        listeners,
        config_root: config_root.to_path_buf(),
        service: DnsService::new().with_cache(Arc::clone(&cache)),
        cache,
        queries: None,
        walking: std::sync::Mutex::default(),
        metrics: Arc::default(),
        serving: nothing_served(&clock),
        telemetry: std::sync::OnceLock::new(),
        auth: None,
        ways: outbound_ways::Ways::new(&secrets::Held::Unset),
        release_check: None,
        client_identity: client_identity::ClientIdentity::open(
            config_root,
            &clock,
            runtime.handle().clone(),
            resolver::xot::XotClients::new(Arc::new(rustls::RootCertStore::empty())),
        ),
        clock,
        signatures: Arc::default(),
        runtime: runtime.handle().clone(),
        renewal: renewal::Renewal::new(config_root, RELEASE_VERSION),
        log: logging::build(None, None, std::io::sink).1,
        file: logging::FileSwitch::none(),
    }
}

/// The A records that `service` answers for `name`, asked over UDP from the loopback.
async fn addresses_of(service: &DnsService, name: &str) -> Vec<dns_proto::RData<'static>> {
    let question = dns_proto::Question {
        name: dns_proto::Name::from_text(name).unwrap(),
        qtype: dns_proto::RecordType::A,
        qclass: dns_proto::Class::IN,
    };
    let mut bytes = Vec::new();
    dns_proto::Message::query(0x1234, dns_proto::Opcode::QUERY, question)
        .write(&mut bytes)
        .unwrap();
    let context = pipeline::QueryContext::new(
        pipeline::PeerAddress::new(SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 5353)))
            .expect("not mapped"),
        SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 53)),
        pipeline::Transport::Udp,
        1232,
        pipeline::Relays::Ip {
            proxy_header: false,
            http: None,
        },
    );
    let mut out = Vec::new();
    service.handle(&bytes, context, &mut out).await;
    let answer = dns_proto::Message::parse(&out).unwrap().into_owned();
    answer
        .answers
        .into_iter()
        .map(|record| record.rdata)
        .collect()
}

/// The zones that an update publishes reach the query path: `commit_zones` puts the zone with
/// the new record in force, and the service answers it. Before, it does not.
#[test]
fn the_query_path_serves_an_update() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let reload = test_reload(&runtime, dir.path());
    let live = settings::Live::starting();
    live.publish(designation::tests::snapshot("", ""));
    let updated = designation::tests::snapshot("", "a IN A 192.0.2.9\n").zones;
    let before = runtime.block_on(addresses_of(&reload.service, "a.home.arpa"));
    assert!(before.is_empty(), "{before:?}");
    reload.commit_zones(&live, &updated);
    let after = runtime.block_on(addresses_of(&reload.service, "a.home.arpa"));
    let address = dns_proto::RData::A("192.0.2.9".parse().unwrap());
    assert_eq!(after, [address]);
}

/// A commit loads what each stub zone that learns its servers kept in `stub.zone` while the
/// start runs, before the pipeline reloads, so the first revision that the start serves, by
/// whichever commit, routes the stub from those servers.
#[test]
fn a_commit_of_the_start_loads_the_learned_stubs() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let held = Arc::new(pipeline::LearnedStubs::default());
    let reload = Reload {
        learned: learned::Start::new(dir.path().to_path_buf(), Arc::clone(&held)),
        ..test_reload(&runtime, dir.path())
    };
    let primaries: [SocketAddr; 1] = ["192.0.2.53:53".parse().unwrap()];
    let corp = learned::testing::corp();
    let file = learned::testing::learned_at(std::time::SystemTime::now(), &primaries);
    zone_store::learned_stubs::write(dir.path(), &corp, &file).unwrap();
    let wanted = [("corp", "corp.example", &primaries[..], true)];
    reload.commit(&learned::testing::revision(1, &wanted));
    assert_eq!(held.get(&corp).as_deref(), Some(&file));
}

/// The commit of a revision writes `dns_blocking_setting_disabled`, 0 for a `blocking.toml` of
/// today, where the setting `enabled` is true. The gauge of the switch is not written there: it
/// stays on its own clock.
///
/// Breaks it: delete the call of `report_setting` in `Reload::commit`, or write
/// `blocking.enabled()` in place of its negation.
#[test]
fn a_commit_writes_the_gauge_of_the_setting() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let reload = test_reload(&runtime, dir.path());
    let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
    let handle = recorder.handle();
    metrics::with_local_recorder(&recorder, || {
        reload.commit(&learned::testing::revision(1, &[]));
    });
    let text = handle.render();
    assert!(text.contains("dns_blocking_setting_disabled 0\n"), "{text}");
    assert!(!text.contains("dns_blocking_disabled "), "{text}");
}

/// `denial_without_soa_ttl` reaches the cache at the commit of a revision, and a revision that
/// names none sets 0 and drops the bare denial that the cache held. Break: keep `Ttl::ZERO` in
/// `cache_policy`.
#[test]
fn a_commit_sets_the_limit_of_a_bare_denial() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let reload = test_reload(&runtime, dir.path());
    let with = |revision: u64, text: &str| {
        let raw: settings::raw::Server = toml::from_str(text).unwrap();
        let server = settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
        settings::Snapshot::new(
            Revision::new(revision),
            settings::Node::default(),
            server,
            settings::Blocking::default(),
            Default::default(),
            std::collections::BTreeMap::new(),
            Arc::default(),
        )
    };
    reload.commit(&with(1, "denial_without_soa_ttl = 120\n"));
    assert_eq!(reload.cache.limits().denial_without_soa.seconds(), 120);
    let gone = dns_proto::Name::from_text("gone.example").unwrap();
    let generation = reload.service.cache_generation();
    let answer = tadoru_core::NegativeAnswer {
        name: gone.clone(),
        class: dns_proto::Class::IN,
        rtype: None,
        denial: tadoru_core::Denial::bare(),
        ttl: Ttl::ZERO,
    };
    let now = std::time::Instant::now();
    assert!(reload.cache.insert_bare_denial(
        generation,
        &answer,
        tadoru_core::Kept::UNCHECKED,
        now
    ));
    let key = tadoru_core::CacheKey::new(gone, dns_proto::Class::IN, generation);
    let held = reload.cache.get(&key, dns_proto::RecordType::A, now);
    assert_eq!(held.map(|hit| hit.stored.seconds()), Some(120));

    reload.commit(&with(2, ""));
    assert_eq!(reload.cache.limits().denial_without_soa, Ttl::ZERO);
    assert!(
        reload
            .cache
            .get(&key, dns_proto::RecordType::A, std::time::Instant::now())
            .is_none()
    );
    drop(reload);
    runtime.shutdown_timeout(std::time::Duration::from_secs(5));
}

/// A revision whose `blocking.toml` blocks `ads.example.com`, with the setting `enabled` as
/// given.
fn blocking_revision(revision: u64, enabled: bool) -> settings::Snapshot {
    let blocking = settings::Blocking::from_text(
        &format!("enabled = {enabled}\n\n[[block]]\nname = \"ads.example.com\"\n"),
        std::path::Path::new("blocking.toml"),
    )
    .expect("a checked file");
    settings::Snapshot::new(
        Revision::new(revision),
        settings::Node::default(),
        settings::Server::default(),
        blocking,
        Default::default(),
        std::collections::BTreeMap::new(),
        Arc::default(),
    )
}

/// A reload whose service reads `switch`.
fn reload_with_switch(
    runtime: &tokio::runtime::Runtime,
    config_root: &std::path::Path,
    switch: &Arc<arc_swap::ArcSwap<tadoru_core::Switch>>,
) -> Reload {
    let base = test_reload(runtime, config_root);
    Reload {
        service: base.service.clone().with_switch(Arc::clone(switch)),
        ..base
    }
}

/// Each pair of the setting `enabled` and the switch: a listed name is blocked only where both
/// say on, `dns_blocking_setting_disabled` follows the setting alone, and
/// `dns_blocking_disabled` the switch alone.
///
/// Breaks it: fill `pipeline::Blocking::enabled` with `true`, or write the gauge of the switch
/// from the setting.
#[test]
fn each_pair_of_the_setting_and_the_switch_gives_its_answer_and_both_gauges() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    for enabled in [true, false] {
        for switch_on in [true, false] {
            let dir = tempfile::tempdir().unwrap();
            let switch = Arc::new(arc_swap::ArcSwap::from_pointee(match switch_on {
                true => tadoru_core::Switch::On,
                false => tadoru_core::Switch::OffUntilRestart,
            }));
            let reload = reload_with_switch(&runtime, dir.path(), &switch);
            let recorder = metrics_exporter_prometheus::PrometheusBuilder::new().build_recorder();
            let handle = recorder.handle();
            metrics::with_local_recorder(&recorder, || {
                reload.commit(&blocking_revision(1, enabled));
                sample_switch(&switch);
            });
            let text = handle.render();
            let pair = format!("enabled = {enabled}, switch on = {switch_on}");
            assert!(
                text.contains(&format!(
                    "dns_blocking_setting_disabled {}\n",
                    u8::from(!enabled)
                )),
                "{pair}: {text}"
            );
            assert!(
                text.contains(&format!("dns_blocking_disabled {}\n", u8::from(!switch_on))),
                "{pair}: {text}"
            );
            let answers = runtime.block_on(addresses_of(&reload.service, "ads.example.com"));
            let blocked = answers == [dns_proto::RData::A(std::net::Ipv4Addr::UNSPECIFIED)];
            assert_eq!(blocked, enabled && switch_on, "{pair}: {answers:?}");
        }
    }
}

/// The commit warns at a start with the setting false, says nothing for a revision that keeps
/// it, logs a line for a revision that turns it on, and warns for one that turns it off. A
/// restart that keeps the setting false is blocking off from its first commit, and warns once.
///
/// Breaks it: warn only where the setting changes (the start says nothing), read the setting
/// before it from the new revision, or keep the pipeline at `true`.
#[test]
fn the_setting_warns_at_a_start_and_at_a_revision_that_turns_it_off() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let switch = Arc::new(arc_swap::ArcSwap::from_pointee(tadoru_core::Switch::On));
    let kept = aname::testing::Kept::default();
    let lines = |reload: &Reload, revision: u64, enabled: bool| {
        let before = kept.text().len();
        tracing::subscriber::with_default(kept.subscriber(tracing::Level::INFO), || {
            reload.commit(&blocking_revision(revision, enabled));
        });
        kept.text()[before..]
            .lines()
            .filter(|line| line.contains("the setting enabled"))
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    let blocked = |reload: &Reload| {
        runtime.block_on(addresses_of(&reload.service, "ads.example.com"))
            == [dns_proto::RData::A(std::net::Ipv4Addr::UNSPECIFIED)]
    };

    let reload = reload_with_switch(&runtime, dir.path(), &switch);
    let start = lines(&reload, 1, false);
    assert_eq!(start.len(), 1, "{start:?}");
    assert!(start[0].contains("WARN"), "{start:?}");
    assert!(
        start[0].contains("blocking is off for every client"),
        "{start:?}"
    );
    assert!(!blocked(&reload), "the setting false at a start");

    assert_eq!(
        lines(&reload, 2, false),
        [""; 0],
        "a revision that keeps it"
    );
    assert!(!blocked(&reload));

    let on = lines(&reload, 3, true);
    assert_eq!(on.len(), 1, "{on:?}");
    assert!(
        on[0].contains("INFO") && on[0].contains("on again"),
        "{on:?}"
    );
    assert!(blocked(&reload), "a reload that turns the setting on");

    let off = lines(&reload, 4, false);
    assert_eq!(off.len(), 1, "{off:?}");
    assert!(off[0].contains("WARN"), "{off:?}");
    assert!(
        off[0].contains("this revision turns blocking off"),
        "{off:?}"
    );
    assert!(!blocked(&reload));

    // A restart: a new process commits the revision that runs, as its first commit.
    let restarted = reload_with_switch(&runtime, dir.path(), &switch);
    let again = lines(&restarted, 4, false);
    assert_eq!(again.len(), 1, "{again:?}");
    assert!(
        again[0].contains("blocking is off for every client"),
        "{again:?}"
    );
    assert!(!blocked(&restarted), "a restart keeps it off");

    // And a start with the setting true says nothing about it.
    let fresh = reload_with_switch(&runtime, dir.path(), &switch);
    assert_eq!(lines(&fresh, 5, true), [""; 0]);
}

/// The lines of the default of `query_from`, end to end through the commit: a start whose zone
/// takes the default logs the info line and a warning for the network of `allow_recursion` that
/// the default leaves out, and not for the one it holds. A revision that keeps the zones logs
/// the warning again, and not the info line. Where `[zones]` writes the world, neither a
/// revision nor a start logs a line.
///
/// Breaks it: drop the call of `zone_reach::note` from the commit, read the zones that took the
/// default before from the new revision, or warn with `[zones]` written.
#[test]
fn the_default_of_query_from_logs_at_a_start_and_warns_at_each_revision() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let kept = aname::testing::Kept::default();
    let node =
        zone_reach::tests::node("allow_recursion = [\"192.168.1.0/24\", \"2001:db8:1234::/48\"]\n");
    let zones = Arc::new(zone_reach::tests::zones(None));
    let revision = |revision: u64, server: &str| {
        let raw: settings::raw::Server = toml::from_str(server).unwrap();
        settings::Snapshot::new(
            Revision::new(revision),
            node.clone(),
            settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap(),
            settings::Blocking::default(),
            Default::default(),
            std::collections::BTreeMap::new(),
            Arc::clone(&zones),
        )
    };
    let lines = |reload: &Reload, snapshot: &settings::Snapshot| {
        let before = kept.text().len();
        tracing::subscriber::with_default(kept.subscriber(tracing::Level::INFO), || {
            reload.commit(snapshot);
        });
        kept.text()[before..]
            .lines()
            .filter(|line| line.contains("query_from"))
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    let warned = |line: &str| {
        line.contains("WARN")
            && line.contains("allow_recursion names 2001:db8:1234::/48")
            && !line.contains("192.168.1.0/24")
    };
    let world = "[zones]\nquery_from = [\"0.0.0.0/0\", \"::/0\"]\n";

    let reload = test_reload(&runtime, dir.path());
    let start = lines(&reload, &revision(1, ""));
    assert_eq!(start.len(), 2, "{start:?}");
    assert!(
        start[0].contains("INFO")
            && start[0].contains("these zones answer only the private and local ranges"),
        "{start:?}"
    );
    assert!(warned(&start[1]), "{start:?}");

    let kept_zones = lines(&reload, &revision(2, ""));
    assert_eq!(kept_zones.len(), 1, "{kept_zones:?}");
    assert!(warned(&kept_zones[0]), "{kept_zones:?}");

    assert_eq!(lines(&reload, &revision(3, world)), [""; 0], "a revision");
    let fresh = test_reload(&runtime, dir.path());
    assert_eq!(lines(&fresh, &revision(4, world)), [""; 0], "a start");
    drop((reload, fresh));
    runtime.shutdown_timeout(std::time::Duration::from_secs(5));
}

/// Each commit writes what runs, from the binds and the gate rather than from the revision,
/// and warns once for each setting of the revision that waits for a restart. A setting that
/// applies at once names nothing.
#[test]
fn a_commit_writes_what_runs_and_warns_for_what_waits() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let gate = clock::gate(settings::Node::LONGEST_GRACE);
    let reload = Reload {
        serving: nothing_served(&gate),
        clock: gate,
        ..test_reload(&runtime, dir.path())
    };
    let address = listeners::testing::free_address();
    let kept = aname::testing::Kept::default();
    // The lines that each commit logged with "needs a restart".
    let commit = |revision: u64, lines: &str| {
        let text = format!("listen = [\"{address}\"]\nmetrics_listen = \"\"\n{lines}");
        let raw: settings::raw::Node = toml::from_str(&text).unwrap();
        let node = settings::Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
        let snapshot = settings::Snapshot::new(
            Revision::new(revision),
            node,
            settings::Server::default(),
            settings::Blocking::default(),
            settings::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            Arc::default(),
        );
        reload.listeners.bind_for(&snapshot, None).unwrap();
        let before = kept.text().len();
        tracing::subscriber::with_default(kept.subscriber(tracing::Level::WARN), || {
            reload.commit(&snapshot);
        });
        let logged = kept.text()[before..].to_string();
        logged
            .lines()
            .filter(|line| line.contains("needs a restart"))
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    let minutes = |count: u64| std::time::Duration::from_secs(count * 60);

    assert_eq!(
        commit(1, "udp_workers = 1\nclock_grace_minutes = 10"),
        [""; 0]
    );
    let first = tadoru_core::Serving {
        metrics: None,
        udp_workers: [(address, 1)].into(),
        devices: [((tadoru_core::ListenList::Listen, address), None)].into(),
        clock_grace: minutes(10),
        telemetry: None,
        retention: None,
    };
    assert_eq!(**reload.serving.load(), first);
    let at_once = "udp_workers = 1\nclock_grace_minutes = 10\nname = \"dns1\"";
    assert_eq!(commit(2, at_once), [""; 0], "a change that applies at once");

    let workers = commit(3, "udp_workers = 2\nclock_grace_minutes = 10");
    assert_eq!(workers.len(), 1, "{workers:?}");
    assert!(workers[0].contains("udp_workers"), "{workers:?}");
    assert!(
        workers[0].contains(&format!("{address} keeps 1")),
        "{workers:?}"
    );
    assert_eq!(
        **reload.serving.load(),
        first,
        "the address keeps its count"
    );

    let grace = commit(4, "udp_workers = 1\nclock_grace_minutes = 20");
    assert_eq!(grace.len(), 1, "{grace:?}");
    assert!(grace[0].contains("clock_grace_minutes"), "{grace:?}");
    assert_eq!(**reload.serving.load(), first, "the window only shortens");
}

/// The place of the query log that the start asked for stays in what is served across every
/// commit: one that changes the place warns and keeps it, an unrelated one keeps it, and a
/// commit before the start asked serves none. Break: build it from the revision at each commit.
#[test]
fn a_commit_keeps_the_place_of_the_query_log_that_the_start_asked_for() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let reload = test_reload(&runtime, dir.path());
    let address = listeners::testing::free_address();
    let kept = aname::testing::Kept::default();
    let commit = |revision: u64, lines: &str| {
        let text = format!("listen = [\"{address}\"]\nmetrics_listen = \"\"\n{lines}");
        let raw: settings::raw::Node = toml::from_str(&text).unwrap();
        let node = settings::Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
        let snapshot = settings::Snapshot::new(
            Revision::new(revision),
            node,
            settings::Server::default(),
            settings::Blocking::default(),
            settings::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            Arc::default(),
        );
        reload.listeners.bind_for(&snapshot, None).unwrap();
        let before = kept.text().len();
        tracing::subscriber::with_default(kept.subscriber(tracing::Level::WARN), || {
            reload.commit(&snapshot);
        });
        kept.text()[before..].to_string()
    };
    let served = || reload.serving.load().telemetry;

    commit(1, "telemetry_storage = \"memory\"\n");
    assert_eq!(served(), None, "before the start asks");
    reload.serve_telemetry(
        tadoru_core::TelemetryServed::Disk,
        settings::Server::default().retention_served(),
    );
    assert_eq!(served(), Some(tadoru_core::TelemetryServed::Disk));
    let logged = commit(
        2,
        "telemetry_storage = \"memory\"\ntelemetry_memory_mib = 128\n",
    );
    assert!(
        logged.contains("the query log keeps the place and the room of its start"),
        "{logged}"
    );
    assert_eq!(served(), Some(tadoru_core::TelemetryServed::Disk));
    commit(3, "telemetry_storage = \"memory\"\nname = \"dns1\"\n");
    assert_eq!(served(), Some(tadoru_core::TelemetryServed::Disk));
    // A second ask of the same process changes nothing.
    reload.serve_telemetry(
        tadoru_core::TelemetryServed::Memory { mib: 128 },
        settings::Server::default().retention_served(),
    );
    assert_eq!(served(), Some(tadoru_core::TelemetryServed::Disk));
    let logged = commit(4, "");
    assert!(
        !logged.contains("the query log keeps the place"),
        "back to the start: {logged}"
    );
}

/// The retention that a start asks of the store is the one that it serves, and each commit keeps it:
/// a commit that changes `retention_days` warns with the value that runs and the one asked for, and
/// a commit before the start asked serves none. After a restart, the start of the new revision
/// serves its own retention, and nothing waits. Breaks: serve the default retention at the start;
/// build it from the revision at each commit.
#[test]
fn a_commit_keeps_the_retention_that_the_start_asked_for() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let roots = roots_with(dir.path(), "");
    let server_of = |text: &str| {
        let raw: settings::raw::Server = toml::from_str(text).unwrap();
        settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap()
    };
    let started = server_of("retention_days = 7\nretention_mib = 128\nstats_retention_days = 90");
    let asked = telemetry_place::asked(&roots, &settings::Node::default(), &started);
    let retention = telemetry_place::retention_served(&asked);
    assert_eq!(retention, started.retention_served());
    assert_eq!(
        retention,
        tadoru_core::RetentionServed {
            days: 7,
            mib: 128,
            stats_days: 90,
        }
    );

    let reload = test_reload(&runtime, dir.path());
    let kept = aname::testing::Kept::default();
    // Each process binds an address of its own: the listener of one that ends can still hold its
    // address for a moment.
    let commit =
        |reload: &Reload, address: SocketAddr, revision: u64, server: &settings::Server| {
            let text = format!("listen = [\"{address}\"]\nmetrics_listen = \"\"\n");
            let raw: settings::raw::Node = toml::from_str(&text).unwrap();
            let node = settings::Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
            let snapshot = settings::Snapshot::new(
                Revision::new(revision),
                node,
                server.clone(),
                settings::Blocking::default(),
                settings::clients::Checked::default(),
                std::collections::BTreeMap::new(),
                Arc::default(),
            );
            reload.listeners.bind_for(&snapshot, None).unwrap();
            let before = kept.text().len();
            tracing::subscriber::with_default(kept.subscriber(tracing::Level::WARN), || {
                reload.commit(&snapshot);
            });
            kept.text()[before..].to_string()
        };

    let address = listeners::testing::free_address();
    commit(&reload, address, 1, &started);
    assert_eq!(
        reload.serving.load().retention,
        None,
        "before the start asks"
    );
    reload.serve_telemetry(telemetry_place::served(&asked), retention);
    assert_eq!(reload.serving.load().retention, Some(retention));
    let longer = server_of("retention_days = 8\nretention_mib = 128\nstats_retention_days = 90");
    let logged = commit(&reload, address, 2, &longer);
    assert!(
        logged.contains("the query log keeps the retention of its start")
            && logged.contains("setting=\"retention_days\"")
            && logged.contains("asked=8")
            && logged.contains("kept=7"),
        "{logged}"
    );
    assert_eq!(reload.serving.load().retention, Some(retention));
    assert_eq!(
        longer.waits_for_restart(&reload.serving.load()),
        ["retention_days"]
    );
    drop(reload);

    // The restart: a new process that starts with the revision of 8 days.
    let reload = test_reload(&runtime, dir.path());
    let asked = telemetry_place::asked(&roots, &settings::Node::default(), &longer);
    reload.serve_telemetry(
        telemetry_place::served(&asked),
        telemetry_place::retention_served(&asked),
    );
    let logged = commit(&reload, listeners::testing::free_address(), 3, &longer);
    assert!(!logged.contains("retention of its start"), "{logged}");
    assert_eq!(
        reload.serving.load().retention.map(|served| served.days),
        Some(8)
    );
    assert!(longer.waits_for_restart(&reload.serving.load()).is_empty());
}

/// A commit that gives a served address another device warns once, with each address that is
/// served with another device and the device it keeps, and `Serving` keeps the device of the
/// bind. A commit that gives back the device that runs warns no more.
#[cfg(target_os = "linux")]
#[test]
fn a_commit_warns_for_a_new_device_of_a_served_address() {
    // A kernel that refuses `lo` to a process with no capability skips the test, and fails it
    // where TADORU_REQUIRE_DEVICE_TESTS is set.
    if !listeners::testing::devices_bind("a_commit_warns_for_a_new_device_of_a_served_address") {
        return;
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    // A gate with the longest window, which each revision shortens, as at a start.
    let gate = clock::gate(settings::Node::LONGEST_GRACE);
    let reload = Reload {
        serving: nothing_served(&gate),
        clock: gate,
        ..test_reload(&runtime, dir.path())
    };
    let (plain, on_lo) = (
        listeners::testing::free_address(),
        listeners::testing::free_address(),
    );
    let kept = aname::testing::Kept::default();
    let commit = |revision: u64, listen: &str| {
        let text = format!("listen = [{listen}]\nmetrics_listen = \"\"\n");
        let raw: settings::raw::Node = toml::from_str(&text).unwrap();
        let node = settings::Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
        let snapshot = settings::Snapshot::new(
            Revision::new(revision),
            node,
            settings::Server::default(),
            settings::Blocking::default(),
            settings::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            Arc::default(),
        );
        reload.bind_for(&snapshot).unwrap();
        let before = kept.text().len();
        tracing::subscriber::with_default(kept.subscriber(tracing::Level::WARN), || {
            reload.commit(&snapshot);
        });
        let logged = kept.text()[before..].to_string();
        logged
            .lines()
            .filter(|line| line.contains("needs a restart"))
            .map(str::to_string)
            .collect::<Vec<_>>()
    };
    let lo = || Some(tadoru_core::Device::new("lo").unwrap());
    let served: std::collections::BTreeMap<_, _> = [
        ((tadoru_core::ListenList::Listen, plain), None),
        ((tadoru_core::ListenList::Listen, on_lo), lo()),
    ]
    .into();

    let first = format!("\"{plain}\", \"{on_lo}@lo\"");
    assert_eq!(commit(1, &first), [""; 0]);
    assert_eq!(reload.serving.load().devices, served);
    let moved = commit(2, &format!("\"{plain}@lo\", \"{on_lo}\""));
    assert_eq!(moved.len(), 1, "{moved:?}");
    assert!(moved[0].contains("listen"), "{moved:?}");
    assert!(
        moved[0].contains(&format!("{plain} keeps no device, {on_lo} keeps lo")),
        "{moved:?}"
    );
    assert_eq!(reload.serving.load().devices, served, "the binds keep them");
    assert_eq!(commit(3, &first), [""; 0], "the devices that run");
}

/// The discovery report and the designation follow an update of the TLS name. The local
/// answer of `dns.home.arpa` moves from 192.168.1.2 to 192.168.1.3.
#[test]
fn the_discovery_report_follows_an_update_of_the_tls_name() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let reload = test_reload(&runtime, dir.path());
    let live = settings::Live::starting();
    let first = designation::tests::snapshot(designation::tests::BOTH, "dns IN A 192.168.1.2\n");
    reload
        .listeners
        .publish_discovery(designation::built(&first).1);
    live.publish(first);
    let local = |reload: &Reload| {
        reload
            .listeners
            .discovery_report()
            .load()
            .local_answer
            .clone()
    };
    let two: std::net::IpAddr = "192.168.1.2".parse().unwrap();
    let three: std::net::IpAddr = "192.168.1.3".parse().unwrap();
    assert_eq!(local(&reload), [two]);
    let moved = designation::tests::snapshot(designation::tests::BOTH, "dns IN A 192.168.1.3\n");
    reload.commit_zones(&live, &moved.zones);
    assert_eq!(local(&reload), [three]);
    let designation = reload
        .service
        .settings()
        .designation
        .expect("a designation");
    let sets: Vec<_> = designation.sets().iter().map(|set| set.address()).collect();
    assert_eq!(sets, [three]);
}

/// A key file other users can read is refused at the bind, before any socket, and the same
/// files at a tight mode pass.
#[test]
fn a_generation_with_a_loose_key_file_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let reload = test_reload(&runtime, dir.path());
    let chain = certificates::testing::placed(
        dir.path(),
        "chain.pem",
        &certificates::testing::fixture("p256.crt"),
        0o644,
    );
    let key = certificates::testing::placed(
        dir.path(),
        "key.pem",
        &certificates::testing::fixture("p256.key"),
        0o644,
    );
    // A port that is free now, because the default listen of 127.0.0.1:5300 collides with
    // whatever else runs here, and the bind of the control at 0600 then fails.
    let text = node_naming(listeners::testing::free_address(), &chain, &key);
    let raw: settings::raw::Node = toml::from_str(&text).unwrap();
    let snapshot = settings::Snapshot::new(
        Revision::new(2),
        settings::Node::validate(raw, std::path::Path::new("node.toml")).unwrap(),
        settings::Server::default(),
        settings::Blocking::default(),
        settings::clients::Checked::default(),
        std::collections::BTreeMap::new(),
        std::sync::Arc::default(),
    );
    let refusal = reload
        .bind_for(&snapshot)
        .expect_err("a key other users can read is refused")
        .to_string();
    assert!(refusal.contains("tls_private_key_file"), "{refusal}");
    assert!(refusal.contains("mode 0644"), "{refusal}");

    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    reload
        .bind_for(&snapshot)
        .expect("the same files at 0600 pass");
}

/// The roots of a server under `dir`, made, with `node` as the text of `node.toml`.
fn roots_with(dir: &std::path::Path, node: &str) -> Roots {
    let decided = |name: &str| config::Decided {
        path: dir.join(name),
        source: config::Source::Flag,
    };
    let roots = Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();
    state::state_file::testing::state_file(&roots.state.path).unwrap();
    std::fs::write(roots.config.path.join("node.toml"), node).unwrap();
    roots
}

/// Whether something holds `address` over TCP.
fn held(address: SocketAddr) -> bool {
    std::net::TcpListener::bind(address).is_err()
}

/// The `node.toml` of `address`, with the two files of a certificate.
fn node_naming(address: SocketAddr, chain: &std::path::Path, key: &std::path::Path) -> String {
    format!(
        "listen = [\"{address}\"]\ntls_certificate_file = {:?}\ntls_private_key_file = {:?}\n",
        chain.display().to_string(),
        key.display().to_string(),
    )
}

/// A save runs the check half of the preflight once, and the bind half after it. A save whose
/// check refuses binds nothing and gives back nothing, and a check alone leaves what the last
/// save bound.
#[test]
fn a_save_runs_the_check_half_once_and_binds_after_it() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let first = listeners::testing::free_address();
    let roots = roots_with(dir.path(), &format!("listen = [\"{first}\"]\n"));
    let reload = Arc::new(test_reload(&runtime, &roots.config.path));
    let manager = with_hooks(config::ConfigManager::open(&roots).unwrap(), &reload);
    manager.adopt(UnixSeconds::new(100)).unwrap();
    let checks = || CHECKS.with(std::cell::Cell::get);
    let node = |id: &str, content: String| config::Command {
        id: config::CommandId::new(id).unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: config::Payload::ReplaceFile {
            path: std::path::PathBuf::from("node.toml"),
            content,
        },
    };

    // The save of an address that nothing held before it, so only its own bind holds it.
    let saved = listeners::testing::free_address();
    assert!(!held(saved));
    let before = checks();
    manager
        .submit(
            node("saved", format!("listen = [\"{saved}\"]\n")),
            UnixSeconds::new(200),
        )
        .unwrap();
    assert_eq!(checks(), before + 1, "the checks of one save");
    assert!(held(saved), "the save did not bind its listener");

    // A check alone, of a revision that passes it: it binds nothing, and what the save bound
    // stays bound.
    let third = listeners::testing::free_address();
    if let Err(problem) = reload.check_for(&listeners::testing::listening_on(3, &[third])) {
        panic!("the check refused a revision that passes it: {problem}");
    }
    assert_eq!(checks(), before + 2);
    assert!(!held(third), "a check bound an address");
    assert!(held(saved), "a check gave back what the save bound");

    // A save that the check refuses never reaches the bind of its new address, which another
    // socket holds, so a bind before the check would refuse with that bind instead.
    let second = listeners::testing::free_address();
    let _holder = std::net::TcpListener::bind(second).unwrap();
    let missing = dir.path().join("missing.pem");
    let refused = manager
        .submit(
            node("refused", node_naming(second, &missing, &missing)),
            UnixSeconds::new(300),
        )
        .expect_err("a certificate file that does not read")
        .to_string();
    assert!(refused.contains("tls_certificate_file"), "{refused}");
    assert!(!refused.contains("cannot listen on"), "{refused}");
    assert_eq!(checks(), before + 3, "the checks of a refused save");
    assert!(held(saved), "a refused check gave back what the save bound");
}

/// The dry run of a change runs the check half of the preflight and not its bind half.
/// A certificate file that does not read is refused by
/// the dry run and by the save in the same words. A new listener on a port that the test holds
/// passes the dry run, and the port stays the test's, while the save of it is refused.
#[test]
fn a_dry_run_checks_what_a_save_checks_and_binds_nothing() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let first = listeners::testing::free_address();
    let roots = roots_with(dir.path(), &format!("listen = [\"{first}\"]\n"));
    let reload = Arc::new(test_reload(&runtime, &roots.config.path));
    let manager = with_hooks(config::ConfigManager::open(&roots).unwrap(), &reload);
    manager.adopt(UnixSeconds::new(100)).unwrap();
    let node = |id: &str, content: String| config::Command {
        id: config::CommandId::new(id).unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: config::Payload::ReplaceFile {
            path: std::path::PathBuf::from("node.toml"),
            content,
        },
    };

    let missing = dir.path().join("missing.pem");
    let unreadable = || node("certificate", node_naming(first, &missing, &missing));
    let checked = manager
        .check(&unreadable(), true, UnixSeconds::new(200))
        .outcome
        .expect_err("a certificate file that does not read")
        .to_string();
    assert!(checked.contains("tls_certificate_file"), "{checked}");
    let saved = manager
        .submit(unreadable(), UnixSeconds::new(200))
        .expect_err("the save");
    assert_eq!(saved.to_string(), checked);

    // `console_listen` on a network address, which a build without the console refuses, in
    // the same words for the dry run and the save. A build with it serves the console there.
    let fixture = certificates::testing::fixture;
    let chain = certificates::testing::placed(dir.path(), "chain.pem", &fixture("p256.crt"), 0o644);
    let key = certificates::testing::placed(dir.path(), "key.pem", &fixture("p256.key"), 0o600);
    let console = listeners::testing::free_address();
    let with_console = || {
        let text = format!(
            "{}console_listen = [\"{console}\"]\n",
            node_naming(first, &chain, &key)
        );
        node("console", text)
    };
    let checked = manager
        .check(&with_console(), true, UnixSeconds::new(250))
        .outcome;
    let saved = manager.submit(with_console(), UnixSeconds::new(250));
    #[cfg(not(feature = "console"))]
    {
        let checked = checked.expect_err("no console in this build").to_string();
        assert!(
            checked.contains(&format!(
                "console_listen names {console}, and this build holds no console"
            )),
            "{checked}"
        );
        assert_eq!(saved.expect_err("the save").to_string(), checked);
    }
    #[cfg(feature = "console")]
    {
        assert!(
            matches!(checked, Ok(config::CheckedChange::Passed { .. })),
            "{checked:?}"
        );
        saved.expect("the console is served");
    }

    let held_port = listeners::testing::free_address();
    // The test keeps both sockets of the port to the end, so a bind of it by the dry run or
    // by the save always refuses. No check frees the port and binds it again, so no other
    // process can take it in between.
    let holder = std::net::TcpListener::bind(held_port).unwrap();
    let udp_holder = std::net::UdpSocket::bind(held_port).unwrap();
    let listening = || node("held", format!("listen = [\"{first}\", \"{held_port}\"]\n"));
    // A bind of the held port would refuse, so a pass is a dry run that bound nothing.
    let checked = manager
        .check(&listening(), true, UnixSeconds::new(300))
        .outcome;
    assert!(
        matches!(checked, Ok(config::CheckedChange::Passed { .. })),
        "{checked:?}"
    );
    let saved = manager
        .submit(listening(), UnixSeconds::new(300))
        .expect_err("the port is the test's")
        .to_string();
    assert!(saved.contains("cannot listen on"), "{saved}");
    drop((holder, udp_holder));
}

/// A revision the last run staged and did not flip, whose `node.toml` names a certificate file
/// that does not read, is written off by the recovery with the reason, and the pointer stays
/// where it was. The check half runs once. Control: the same revision with files that read is
/// activated.
#[test]
fn the_recovery_writes_off_a_staged_revision_whose_certificate_does_not_read() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    for unreadable in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let address = listeners::testing::free_address();
        let roots = roots_with(dir.path(), &format!("listen = [\"{address}\"]\n"));
        let manager = config::ConfigManager::open(&roots).unwrap();
        manager.adopt(UnixSeconds::new(100)).unwrap();
        let fixture = certificates::testing::fixture;
        let placed = certificates::testing::placed;
        let chain = match unreadable {
            true => dir.path().join("missing.pem"),
            false => placed(dir.path(), "chain.pem", &fixture("p256.crt"), 0o644),
        };
        let key = placed(dir.path(), "key.pem", &fixture("p256.key"), 0o600);

        // What a crash between the stage and the flip leaves: the row staged with revision 2.
        let mut files = manager.files_of(Revision::new(1)).unwrap();
        files.insert(
            std::path::PathBuf::from("node.toml"),
            (
                node_naming(address, &chain, &key).into_bytes(),
                config::Scope::Local,
            ),
        );
        let control = state::state_file::testing::control(&roots.state.path).unwrap();
        let id = config::CommandId::new("staged").unwrap();
        control
            .record(
                &id,
                &config::ChangeOrigin::Filesystem,
                &tadoru_core::Acting::server(),
                "node.toml",
                UnixSeconds::new(200),
            )
            .unwrap();
        let staged = manager
            .generations()
            .stage(Revision::new(2), Some(Revision::new(1)), &files, Vec::new())
            .unwrap();
        control
            .stage(&id, &staged.generation().to_bytes().unwrap())
            .unwrap();
        drop(manager);

        let reload = Arc::new(test_reload(&runtime, &roots.config.path));
        let manager = with_hooks(config::ConfigManager::open(&roots).unwrap(), &reload);
        let before = CHECKS.with(std::cell::Cell::get);
        let recovered = manager.recover(UnixSeconds::new(300)).unwrap();
        assert_eq!(CHECKS.with(std::cell::Cell::get), before + 1);
        let row = control.get(&id).unwrap().unwrap();
        if !unreadable {
            assert_eq!(
                recovered.finished,
                std::slice::from_ref(&id),
                "{recovered:?}"
            );
            assert_eq!(
                manager.generations().current().unwrap(),
                Some(Revision::new(2))
            );
            assert_eq!(row.state, tadoru_core::CommandState::Activated);
            continue;
        }
        let [(written_off, problem)] = recovered.unfinishable.as_slice() else {
            panic!("{recovered:?}");
        };
        assert_eq!(*written_off, id);
        assert!(recovered.finished.is_empty(), "{recovered:?}");
        assert_eq!(
            *problem,
            format!(
                "node.toml: tls_certificate_file names {}, which does not open: No such file \
                 or directory (os error 2)",
                chain.display()
            )
        );
        assert_eq!(row.state, tadoru_core::CommandState::Failed);
        assert_eq!(row.problem.as_ref(), Some(problem));
        assert_eq!(
            manager.generations().current().unwrap(),
            Some(Revision::new(1))
        );
    }
}

/// In a build without the feature `console`, a generation asking for the console on a network
/// address is refused by the preflight, and the refusal says what to build. The whole point is
/// that the operator learns at apply time rather than at the next restart, so the check has to
/// be in the write path and not only in `main`. A build with the feature binds it. The same
/// generation with the API alone on that network, over TLS, is bound in both, so the refusal
/// is about the console and not about every door.
#[test]
fn a_generation_that_puts_the_console_on_the_network_needs_the_feature() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let reload = test_reload(&runtime, dir.path());
    let chain = certificates::testing::placed(
        dir.path(),
        "chain.pem",
        &certificates::testing::fixture("p256.crt"),
        0o644,
    );
    let key = certificates::testing::placed(
        dir.path(),
        "key.pem",
        &certificates::testing::fixture("p256.key"),
        0o600,
    );

    // A port that is free over UDP and TCP now, because a generation cannot ask for port
    // zero and a fixed port collides with whatever else runs here. The ports of the tests of
    // the listeners, which no socket bound to port 0 takes: the first version took a port
    // that the kernel lent to such a socket, and another test that bound port 0 could take
    // it before `bind_for` did.
    let free = listeners::testing::free_address;
    let snapshot = |revision: u64, door: &str| {
        let text = format!(
            "listen = [\"{}\"]\n{door} = [\"{}\"]\ntls_certificate_file = {:?}\n\
             tls_private_key_file = {:?}\n",
            free(),
            free(),
            chain.display().to_string(),
            key.display().to_string(),
        );
        let raw: settings::raw::Node = toml::from_str(&text).unwrap();
        settings::Snapshot::new(
            Revision::new(revision),
            settings::Node::validate(raw, std::path::Path::new("node.toml")).unwrap(),
            settings::Server::default(),
            settings::Blocking::default(),
            settings::clients::Checked::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        )
    };

    let asked = snapshot(2, "console_listen");
    #[cfg(not(feature = "console"))]
    {
        let refusal = reload
            .bind_for(&asked)
            .expect_err("the console on a network address is refused")
            .to_string();
        assert!(refusal.contains("console_listen"), "{refusal}");
        assert!(
            refusal.contains("Build with the console feature, or use api_listen"),
            "{refusal}"
        );
        assert_eq!(reload.listeners.serving(), 0, "it bound something anyway");
    }
    #[cfg(feature = "console")]
    reload
        .bind_for(&asked)
        .expect("the console is bound, with its certificate");

    reload
        .bind_for(&snapshot(3, "api_listen"))
        .expect("the API alone is bound, with its certificate");
}

/// A walk that starts again after a generation that forwarded gets a new store, and a walk
/// that goes on keeps the one it has.
#[test]
fn a_switch_back_to_recursion_starts_a_new_store_of_cuts() {
    let mut walking = Walking::default();
    let budget = walking.delegations.budget();
    let hints = walking.hints.clone();
    assert!(
        needs_new_store(&walking, budget, &hints, true),
        "no walk ran before"
    );
    assert!(
        !needs_new_store(&walking, budget, &hints, false),
        "forwarding keeps it"
    );
    let walk = resolver::Iteration::new(
        resolver::UpstreamClient::new(),
        Arc::clone(&walking.delegations),
        resolver::Limits::default(),
    );
    walking.previous = Some(pipeline::WalkBase::Stubs(walk.clone()));
    assert!(
        needs_new_store(&walking, budget, &hints, true),
        "a walk for the stubs alone keeps no store for the root"
    );
    walking.previous = Some(pipeline::WalkBase::Root(walk));
    assert!(
        !needs_new_store(&walking, budget, &hints, true),
        "a walk that goes on keeps it"
    );
    assert!(
        needs_new_store(&walking, budget + 1, &hints, true),
        "another budget"
    );
}

/// The settings of a revision carry its stub zones and the rules of their routes, the same
/// stubs rather than a copy, so a request routes to the stubs that the revision checked.
#[test]
fn the_settings_carry_the_stubs_of_the_revision() {
    let apex = dns_proto::Name::from_text("lab.example").unwrap();
    let servers = zone::StubServers::read(
        &apex,
        "lab.example. 300 IN NS ns.lab.example.\nns.lab.example. 300 IN A 192.0.2.9\n",
    )
    .unwrap();
    let stub = zone::StubZone::new(
        zone::ZoneId::new("lab-example").unwrap(),
        apex.clone(),
        true,
        zone::StubSource::Static(servers),
    )
    .unwrap();
    let stubs = Arc::new(zone::Stubs::new(vec![stub], &zone::Zones::default()).unwrap());
    let rule = tadoru_core::StubRule::new(
        apex.clone(),
        tadoru_core::Dnssec::Insecure { note: None },
        false,
    );
    let snapshot = settings::Snapshot::new(
        Revision::new(1),
        settings::Node::default(),
        settings::Server::default(),
        settings::Blocking::default(),
        Default::default(),
        std::collections::BTreeMap::new(),
        std::sync::Arc::default(),
    )
    .with_stubs(Arc::clone(&stubs), vec![rule.clone()]);
    let settings = build_settings(&snapshot, &Walking::default());
    assert!(
        Arc::ptr_eq(&settings.stubs, &stubs),
        "the stubs were dropped or copied"
    );
    assert_eq!(settings.stub_rules, [rule]);
    let inside = dns_proto::Name::from_text("host.lab.example").unwrap();
    assert!(settings.stubs.covering(&inside).is_some());
}

/// A server in forward mode gets a walk for its stub zones alone, with no root hints, and a
/// recursive server gets none, because its walk from the root is the one the stubs take.
/// A walk bound to a stub from that base walks
/// nothing outside the stub.
#[tokio::test]
async fn a_forwarding_revision_gets_a_walk_for_its_stubs_alone() {
    let snapshot = |text: &str| {
        let raw: settings::raw::Server = toml::from_str(text).unwrap();
        let server = settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
        settings::Snapshot::new(
            Revision::new(1),
            settings::Node::default(),
            server,
            settings::Blocking::default(),
            Default::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        )
    };
    let forwarding = build_settings(&snapshot(""), &Walking::default());
    assert!(forwarding.recurse().is_none());
    let Some(pipeline::WalkBase::Stubs(base)) = &forwarding.walk else {
        panic!("a walk for the stubs: {:?}", forwarding.walk);
    };
    assert!(base.hints().is_empty(), "{:?}", base.hints());
    assert!(std::ptr::eq(forwarding.stub_base().expect("a base"), base));

    let recursive = build_settings(&snapshot("resolution = \"recurse\"\n"), &Walking::default());
    let Some(pipeline::WalkBase::Root(walk)) = &recursive.walk else {
        panic!("a walk from the root: {:?}", recursive.walk);
    };
    assert!(!walk.hints().is_empty());
    assert!(std::ptr::eq(recursive.recurse().expect("a walk"), walk));
    assert!(std::ptr::eq(recursive.stub_base().expect("a base"), walk));

    let apex = dns_proto::Name::from_text("corp.example").unwrap();
    let start = resolver::StubStart::new(
        apex.clone(),
        vec![(
            dns_proto::Name::from_text("dc1.corp.example").unwrap(),
            vec![std::net::IpAddr::from([192, 0, 2, 53])],
        )],
    )
    .unwrap();
    let stub = resolver::StubWalk::new(base, start, None).unwrap();
    let outside = resolver::Request::new(dns_proto::Question {
        name: dns_proto::Name::from_text("www.example.net").unwrap(),
        qtype: dns_proto::RecordType::A,
        qclass: dns_proto::Class::IN,
    });
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    assert!(matches!(
        stub.resolve(&outside, deadline).await,
        Err(resolver::IterationError::OutsideStub { apex: at }) if at == apex
    ));
}

/// The walk of a revision keeps what the walk of the revision before it measured of the
/// servers, in forward mode as in recursive mode, and across a switch between the two. Review
/// found the walk for the stubs forgetting it at each reload.
#[test]
fn a_reload_keeps_the_health_of_the_servers_of_the_walk() {
    let snapshot = |text: &str| {
        let raw: settings::raw::Server = toml::from_str(text).unwrap();
        let server = settings::Server::validate(raw, std::path::Path::new("server.toml")).unwrap();
        settings::Snapshot::new(
            Revision::new(1),
            settings::Node::default(),
            server,
            settings::Blocking::default(),
            Default::default(),
            std::collections::BTreeMap::new(),
            std::sync::Arc::default(),
        )
    };
    let health =
        |settings: &pipeline::Settings| Arc::clone(settings.stub_base().expect("a walk").health());
    let mut walking = Walking::default();
    for text in ["", "", "resolution = \"recurse\"\n", ""] {
        let first = build_settings(&snapshot(text), &walking);
        walking.previous = first.walk.clone();
        let next = build_settings(&snapshot(""), &walking);
        assert!(Arc::ptr_eq(&health(&first), &health(&next)), "{text:?}");
    }
}

/// `--frozen-at` appends a freeze frame, and writes none where the journal ends in that freeze
/// already. Its help and each page that names it say both. Break: the help or a page that says
/// it always appends a frame.
#[test]
fn the_help_and_the_pages_of_frozen_at_name_both_cases() {
    use clap::CommandFactory as _;
    let both = "where the journal ends in that freeze already, it writes no frame";
    let command = Args::command();
    let help = command
        .find_subcommand("zone")
        .and_then(|zone| zone.find_subcommand("journal"))
        .and_then(|journal| journal.find_subcommand("settle-freeze"))
        .and_then(|settle| {
            settle
                .get_arguments()
                .find(|argument| argument.get_long() == Some("frozen-at"))
        })
        .and_then(|argument| argument.get_help())
        .map(ToString::to_string)
        .expect("the help of --frozen-at");
    let folded = |text: &str| text.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(folded(&help).to_lowercase().contains(both), "{help}");
    let manual = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the workspace root is one directory up")
        .join("docs/server");
    for (page, words) in [
        ("cli.md", both),
        ("zones.md", both),
        (
            "troubleshooting.md",
            "where the journal ends in that freeze already, writes no frame",
        ),
    ] {
        let text = std::fs::read_to_string(manual.join(page)).expect("the page reads");
        assert!(
            folded(&text).to_lowercase().contains(words),
            "docs/server/{page} does not say {words:?}"
        );
    }
}

/// The commands of `tadoru zone witness` and `zone journal settle-freeze` parse. The parser
/// takes neither and both flags of `settle-freeze`, so the command gives its own message
/// itself, before it reads a root (`cli::tests::witness_commands`).
#[test]
fn the_commands_of_the_witness_parse() {
    use clap::Parser as _;
    let parses = |words: &[&str]| {
        Args::try_parse_from(std::iter::once("tadoru").chain(words.iter().copied())).is_ok()
    };
    assert!(parses(&["zone", "witness", "list"]));
    assert!(parses(&["zone", "witness", "accept"]));
    assert!(parses(&[
        "zone",
        "witness",
        "accept",
        "--max-expire",
        "604800"
    ]));
    assert!(parses(&["zone", "witness", "raise", "home.arpa", "40"]));
    assert!(parses(&[
        "zone",
        "witness",
        "raise",
        "home.arpa",
        "40",
        "--max-expire",
        "3600"
    ]));
    assert!(parses(&["zone", "witness", "reset", "home.arpa"]));
    let raise = [
        "zone",
        "witness",
        "raise",
        "home.arpa",
        "40",
        "--old-serials",
    ];
    assert!(parses(&[&raise[..], &["10..39"]].concat()));
    assert!(
        parses(&[&raise[..], &["4294967295..3"]].concat()),
        "an arc across 0"
    );
    for bad in ["10", "10..", "..39", "10..x", "10-39", "10..4294967296"] {
        assert!(!parses(&[&raise[..], &[bad]].concat()), "{bad} is no arc");
    }
    assert!(
        !parses(&["zone", "witness", "raise", "home.arpa"]),
        "no serial"
    );
    assert!(!parses(&["zone", "witness", "reset"]), "no apex");
    assert!(
        !parses(&["zone", "witness", "list", "home.arpa"]),
        "list takes no apex"
    );
    let settle = ["zone", "journal", "settle-freeze", "home-arpa"];
    assert!(
        parses(&settle),
        "neither flag parses, and the command refuses it"
    );
    assert!(parses(&[&settle[..], &["--not-frozen"]].concat()));
    assert!(parses(&[&settle[..], &["--frozen-at", "7"]].concat()));
    assert!(
        parses(&[&settle[..], &["--not-frozen", "--frozen-at", "7"]].concat()),
        "both flags parse, and the command refuses them"
    );
    assert!(!parses(&[&settle[..], &["--frozen-at", "x"]].concat()));
}

/// `cache flush` takes a name or `--all`, not both and not neither, and `--below` goes with a
/// name.
#[test]
fn a_flush_takes_a_name_or_all() {
    use clap::Parser as _;
    let parses = |words: &[&str]| {
        Args::try_parse_from(std::iter::once("tadoru").chain(words.iter().copied())).is_ok()
    };
    assert!(parses(&["cache", "flush", "example.com"]));
    assert!(parses(&["cache", "flush", "example.com", "--below"]));
    assert!(parses(&["cache", "flush", "--all"]));
    assert!(!parses(&["cache", "flush"]), "neither");
    assert!(!parses(&["cache", "flush", "example.com", "--all"]), "both");
    assert!(
        !parses(&["cache", "flush", "--all", "--below"]),
        "below with no name"
    );
    assert!(parses(&["cache", "show"]));
    assert!(parses(&[
        "cache", "show", "com", "--limit", "10", "--after", "a", "--json"
    ]));
}
