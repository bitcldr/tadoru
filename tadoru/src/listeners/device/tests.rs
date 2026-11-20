//! Tests of the devices of the DNS listeners.
//!
//! The tests with `lo` and `127.0.0.1` run on every Linux host with no privilege. The tests with
//! a dummy, a VRF or a pair of virtual Ethernet devices run in a child process in a user and
//! network namespace of its own, which makes the devices, so nothing of the host changes. They
//! skip where the host has no `unshare`, `ip` or `nsenter`, or allows no user namespace, and fail
//! instead where `TADORU_REQUIRE_DEVICE_TESTS=1` is set, as in CI.

use std::io::{Read, Write};
use std::net::SocketAddr;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use config::{Node, Server, Snapshot};
use pipeline::DnsService;

use super::*;
use crate::listeners::tests::free_address;

/// Set to `1` where the tests of a device must run, as in CI: a skip then fails.
const REQUIRE: &str = "TADORU_REQUIRE_DEVICE_TESTS";

/// Set in the child process of [`in_namespace`], which runs the body of the test.
const CHILD: &str = "TADORU_DEVICE_TEST_CHILD";

/// The line that the child writes when the body of its test ran to its end.
const RAN: &str = "tadoru-device-test: ran";

/// The start of the line that the child writes where it could not make its devices.
const SKIPPED: &str = "tadoru-device-test: skipped:";

/// The longest a child process takes. Each wait inside it has its own deadline, far shorter.
const CHILD_DEADLINE: Duration = Duration::from_secs(120);

/// The wait of a client for an answer or a refusal. Either comes in a few milliseconds over a
/// virtual device, so a wait that runs out fails the test.
const WAIT: Duration = Duration::from_secs(5);

/// The source of the certificate of the encrypted listeners, which binds no file.
const ACME: &str = "acme_names = [\"dns.example.test\"]\nacme_terms_agreed = true\n\
                    acme_challenge = \"tls-alpn-01\"\n";

/// A snapshot of `node.toml` text, read through the check of the file.
fn snapshot(revision: u64, text: &str) -> Snapshot {
    let raw: config::raw::Node = toml::from_str(&format!("metrics_listen = \"\"\n{text}")).unwrap();
    let node =
        Node::validate(raw, std::path::Path::new("node.toml")).unwrap_or_else(|e| panic!("{e}"));
    Snapshot::new(
        revision,
        node,
        Server::default(),
        config::Blocking::default(),
        config::clients::Checked::default(),
        BTreeMap::new(),
        std::sync::Arc::default(),
    )
}

/// The probe and the bind of a revision, in the order of `Reload::bind_for`, and its commit.
fn apply(listeners: &Listeners, snapshot: &Snapshot, service: &DnsService) -> Result<(), String> {
    listeners.probe_devices(&snapshot.node)?;
    listeners.bind_for(snapshot, None)?;
    listeners.commit(snapshot, service);
    Ok(())
}

/// The devices that the sockets of each running listener read back from the kernel: each UDP
/// socket, then the TCP socket.
fn read_back(listeners: &Listeners) -> BTreeMap<(Kind, SocketAddr), Vec<Option<String>>> {
    let running = match listeners.running.lock() {
        Ok(running) => running,
        Err(poisoned) => poisoned.into_inner(),
    };
    running
        .iter()
        .map(|(key, served)| {
            let udp = served
                .handles
                .udp
                .iter()
                .filter_map(server::handle::WeakUdp::upgrade)
                .map(|handle| handle.device().unwrap());
            let tcp = served
                .handles
                .tcp
                .iter()
                .filter_map(server::handle::WeakTcp::upgrade)
                .map(|handle| handle.device().unwrap());
            (*key, udp.chain(tcp).collect())
        })
        .collect()
}

/// A query for `example.test`, which the pipeline answers from its own data.
fn query() -> Vec<u8> {
    let mut query = vec![0x33, 0x44, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    query.extend_from_slice(b"\x07example\x04test\x00\x00\x01\x00\x01");
    query
}

/// What a client gets from `address` over UDP: the answer, or the error of the kernel. A wait
/// that runs out panics, so no outcome rests on silence.
fn over_udp(address: SocketAddr) -> std::io::Result<Vec<u8>> {
    let any = match address {
        SocketAddr::V4(_) => SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), 0),
        SocketAddr::V6(_) => SocketAddr::new(std::net::Ipv6Addr::UNSPECIFIED.into(), 0),
    };
    let socket = std::net::UdpSocket::bind(any).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    socket.connect(address).unwrap();
    socket.send(&query())?;
    let mut answer = vec![0; 512];
    match socket.recv(&mut answer) {
        Ok(length) => Ok(answer[..length].to_vec()),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            panic!("no answer and no refusal from {address} over UDP in {WAIT:?}")
        }
        Err(error) => Err(error),
    }
}

/// What a client gets from `address` over TCP: the answer of one query, or the error of the
/// connect. A wait that runs out panics.
fn over_tcp(address: SocketAddr) -> std::io::Result<Vec<u8>> {
    let mut stream = match std::net::TcpStream::connect_timeout(&address, WAIT) {
        Ok(stream) => stream,
        Err(error) if error.kind() == std::io::ErrorKind::TimedOut => {
            panic!("no connection and no refusal from {address} over TCP in {WAIT:?}")
        }
        Err(error) => return Err(error),
    };
    stream.set_read_timeout(Some(WAIT)).unwrap();
    let query = query();
    let length = u16::try_from(query.len()).unwrap().to_be_bytes();
    stream.write_all(&[&length[..], &query].concat()).unwrap();
    let mut length = [0; 2];
    stream.read_exact(&mut length).unwrap();
    let mut answer = vec![0; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut answer).unwrap();
    Ok(answer)
}

/// Whether `answer` answers [`query`]: its id, and the bit of a response.
fn answers(answer: &[u8]) -> bool {
    answer.len() >= 12 && answer[..2] == [0x33, 0x44] && answer[2] & 0x80 != 0
}

/// A runtime of its own, for a body that a child process runs outside the test harness's.
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

/// Skip a test with `why`, or fail it where [`REQUIRE`] is set.
fn skip(test: &str, why: &str) {
    assert!(
        std::env::var_os(REQUIRE).is_none(),
        "{test} cannot run: {why}, and {REQUIRE} is set"
    );
    // Past the capture of the test harness, which takes `eprintln!` alone, so a run that skips
    // says so (review DG-P-007).
    let _ = writeln!(std::io::stderr(), "{test} skipped: {why}");
}

/// Whether this kernel gives a socket the device `lo` for a process with no capability. Where it
/// refuses, as Linux 5.6 does, the test skips, and fails where [`REQUIRE`] is set.
pub(crate) fn devices_bind(test: &str) -> bool {
    let probe = ListenEntry::new(
        SocketAddr::from(([127, 0, 0, 1], 0)),
        Some(Device::new("lo").unwrap()),
    );
    match server::device::probe_udp(&probe) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            skip(test, &error.to_string());
            false
        }
        Err(error) => panic!("{test}: a probe of lo failed: {error}"),
    }
}

/// The path of the tool `name`: on the path of the process, or in `/usr/sbin` or `/sbin`, where
/// `ip` lives on a host whose path of a user leaves them out.
fn tool(name: &str) -> String {
    let found = std::env::var_os("PATH")
        .into_iter()
        .flat_map(|path| std::env::split_paths(&path).collect::<Vec<_>>())
        .chain(["/usr/sbin".into(), "/sbin".into()])
        .map(|directory| directory.join(name))
        .find(|path| path.is_file());
    found.map_or_else(|| name.to_owned(), |path| path.display().to_string())
}

/// Run `command` with `args`, and give its error output where it fails.
fn run(command: &str, args: &[&str]) -> Result<(), String> {
    let output = Command::new(tool(command))
        .args(args)
        .output()
        .map_err(|error| format!("{command}: {error}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{command} {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

/// The commands that make the devices of a namespace: `lo` up, and the sysctls that the tests
/// read set to their defaults by hand, so a host that changed them changes nothing here
/// (review LD-P-008).
fn namespace_base() -> Result<(), String> {
    run("ip", &["link", "set", "lo", "up"])?;
    for (sysctl, value) in [
        ("net/ipv4/ip_nonlocal_bind", "0"),
        ("net/ipv6/ip_nonlocal_bind", "0"),
        ("net/ipv4/udp_l3mdev_accept", "0"),
        ("net/ipv4/tcp_l3mdev_accept", "0"),
    ] {
        std::fs::write(format!("/proc/sys/{sysctl}"), value)
            .map_err(|error| format!("{sysctl}: {error}"))?;
    }
    Ok(())
}

/// Run the test `name` again in a child process, in a user and a network namespace of its own,
/// where `setup` makes its devices and `body` runs.
///
/// The child writes [`RAN`] when `body` ran to its end, and a line of [`SKIPPED`] where `setup`
/// failed. So the parent tells a setup that failed, which skips, from a body that failed, which
/// fails the test, and from a namespace that could not be made, which skips too. The child has
/// [`CHILD_DEADLINE`] to end, and is killed after it.
fn in_namespace(name: &str, setup: fn() -> Result<(), String>, body: fn()) {
    if std::env::var_os(CHILD).is_some() {
        if let Err(why) = setup() {
            println!("{SKIPPED} {why}");
            return;
        }
        body();
        println!("{RAN}");
        return;
    }
    let path = format!(
        "{}::{name}",
        module_path!()
            .split_once("::")
            .map_or(module_path!(), |(_, path)| path)
    );
    let started = Command::new(tool("unshare"))
        .args(["--user", "--map-root-user", "--net", "--"])
        .arg(std::env::current_exe().unwrap())
        .args([path.as_str(), "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match started {
        Ok(child) => child,
        Err(error) => return skip(name, &format!("unshare: {error}")),
    };
    // Read both pipes beside the wait, so a child that writes much never blocks on a full pipe.
    // Through a channel with a deadline, because a process that the child left behind can hold a
    // pipe open past the end of the child.
    let (sent, texts) = std::sync::mpsc::channel();
    for (which, mut pipe) in [
        (
            0,
            Box::new(child.stdout.take().unwrap()) as Box<dyn Read + Send>,
        ),
        (1, Box::new(child.stderr.take().unwrap())),
    ] {
        let sent = sent.clone();
        std::thread::spawn(move || {
            let mut text = String::new();
            let _ = pipe.read_to_string(&mut text);
            let _ = sent.send((which, text));
        });
    }
    let deadline = Instant::now() + CHILD_DEADLINE;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("{name}: the child did not end in {CHILD_DEADLINE:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut read = [String::new(), String::new()];
    for _ in 0..2 {
        let left = deadline.saturating_duration_since(Instant::now());
        let (which, text) = texts.recv_timeout(left).unwrap_or_else(|_| {
            panic!("{name}: a process of the child held its output past {CHILD_DEADLINE:?}")
        });
        read[which] = text;
    }
    let [out, err] = read;
    // The harness of the child writes the name of the test before the line, on the same line.
    if out.lines().any(|line| line.ends_with(RAN)) && status.success() {
        return;
    }
    if let Some(why) = out
        .lines()
        .find_map(|line| line.split_once(SKIPPED).map(|(_, why)| why))
    {
        return skip(name, why.trim());
    }
    assert!(
        !out.contains("running 0 tests"),
        "{name}: the child found no test named {path}"
    );
    if !out.contains("running 1 test") {
        // `unshare` itself failed, before the test binary ran: no user namespace here.
        return skip(
            name,
            &format!("no user and network namespace: {}", err.trim()),
        );
    }
    panic!("{name}: the body failed in its namespace ({status})\n{out}\n{err}");
}

/// An entry with `@lo` in each of the six lists binds sockets that read back `lo`, and
/// `devices` names each with it. Control: the same addresses with no device read back none.
#[tokio::test]
async fn each_list_binds_its_sockets_to_the_device_of_the_entry() {
    if !devices_bind("each_list_binds_its_sockets_to_the_device_of_the_entry") {
        return;
    }
    let kinds = [
        (Kind::Plain, 3),
        (Kind::Tls, 1),
        (Kind::Https, 1),
        (Kind::Http, 1),
        (Kind::Quic, 1),
        (Kind::Http3, 1),
    ];
    for (device, read) in [("@lo", Some("lo")), ("", None)] {
        let (listeners, _stopping) = Listeners::new(
            1232,
            tokio::runtime::Handle::current(),
            std::env::temp_dir(),
            crate::secrets::SecretBook::unset(),
        );
        let service = DnsService::new();
        let addresses = [(); 6].map(|()| free_address());
        let [plain, tls, https, http, quic, http3] = addresses;
        let lists = format!(
            "listen = [\"{plain}{device}\"]\nudp_workers = 2\ntls_listen = [\"{tls}{device}\"]\n\
             https_listen = [\"{https}{device}\"]\nhttp_listen = [\"{http}{device}\"]\n\
             quic_listen = [\"{quic}{device}\"]\nhttp3_listen = [\"{http3}{device}\"]\n{ACME}"
        );
        apply(&listeners, &snapshot(1, &lists), &service).unwrap();
        let wanted: BTreeMap<_, _> = kinds
            .iter()
            .zip(addresses)
            .map(|((kind, sockets), address)| {
                ((*kind, address), vec![read.map(str::to_owned); *sockets])
            })
            .collect();
        assert_eq!(read_back(&listeners), wanted, "{device:?}");
        let device = read.map(|name| Device::new(name).unwrap());
        let named: BTreeMap<_, _> = ListenList::ALL
            .into_iter()
            .zip(addresses)
            .map(|(list, address)| ((list, address), device.clone()))
            .collect();
        assert_eq!(listeners.devices(), named);
    }
}

/// A device that does not exist refuses a revision, for a new address and for a served one, in
/// the probe and in the bind of a new address, with words that name the entry. The served
/// listener keeps its socket and answers.
#[tokio::test]
async fn a_device_that_does_not_exist_refuses_the_revision() {
    if !devices_bind("a_device_that_does_not_exist_refuses_the_revision") {
        return;
    }
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let (served, new) = (free_address(), free_address());
    apply(
        &listeners,
        &snapshot(1, &format!("listen = [\"{served}\"]")),
        &service,
    )
    .unwrap();
    let before = read_back(&listeners);
    let absent = "no device named \"tdr-absent0\" exists on this host (No such device (os error \
                  19))";

    let moved = snapshot(2, &format!("listen = [\"{served}@tdr-absent0\"]"));
    assert_eq!(
        listeners.probe_devices(&moved.node),
        Err(format!(
            "cannot listen on {served}@tdr-absent0 over UDP, in place of {served} that is served: \
             {absent}"
        ))
    );
    let added = snapshot(
        2,
        &format!("listen = [\"{served}\", \"{new}@tdr-absent0\"]"),
    );
    let refused = format!("cannot listen on {new}@tdr-absent0 over UDP: {absent}");
    assert_eq!(listeners.probe_devices(&added.node), Err(refused.clone()));
    assert_eq!(
        listeners.bind_for(&added, None),
        Err(refused),
        "the bind of the address"
    );

    assert_eq!(read_back(&listeners), before);
    assert_eq!(
        listeners.devices(),
        [((ListenList::Listen, served), None)].into()
    );
    let answer = tokio::task::spawn_blocking(move || over_udp(served))
        .await
        .unwrap();
    assert!(answers(&answer.unwrap()), "the served address stopped");
}

/// A change of the device of a served address passes its probe with `lo`, and the commit keeps
/// the socket of the bind: it reads back the device of before, and `waits_for_restart` names the
/// list until a restart. The removal of the device of a served address waits the same way.
#[tokio::test]
async fn a_new_device_of_a_served_address_keeps_the_socket() {
    if !devices_bind("a_new_device_of_a_served_address_keeps_the_socket") {
        return;
    }
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let service = DnsService::new();
    let (plain, on_lo) = (free_address(), free_address());
    let serving = |listeners: &Listeners| tadoru_core::Serving {
        metrics: None,
        udp_workers: listeners.udp_workers(),
        devices: listeners.devices(),
        clock_grace: Duration::from_secs(600),
        telemetry: None,
    };
    let first = snapshot(1, &format!("listen = [\"{plain}\", \"{on_lo}@lo\"]"));
    apply(&listeners, &first, &service).unwrap();
    assert!(
        first
            .node
            .waits_for_restart(&serving(&listeners))
            .is_empty()
    );
    let before = read_back(&listeners);

    let second = snapshot(2, &format!("listen = [\"{plain}@lo\", \"{on_lo}\"]"));
    apply(&listeners, &second, &service).unwrap();
    assert_eq!(read_back(&listeners), before, "a socket was bound again");
    assert_eq!(
        listeners.devices(),
        [
            ((ListenList::Listen, plain), None),
            (
                (ListenList::Listen, on_lo),
                Some(Device::new("lo").unwrap())
            ),
        ]
        .into()
    );
    assert_eq!(
        second.node.waits_for_restart(&serving(&listeners)),
        ["listen"]
    );
    let back = snapshot(3, &format!("listen = [\"{plain}\", \"{on_lo}@lo\"]"));
    apply(&listeners, &back, &service).unwrap();
    assert!(
        back.node.waits_for_restart(&serving(&listeners)).is_empty(),
        "changed back"
    );
}

/// In a namespace: a VRF that does not hold `127.0.0.1` refuses the probe of a served address and
/// the probe and the bind of a new one, and a dummy device that holds `fe80::2` refuses the
/// removal of its device from a served address of it, which binds only with a device (review
/// LD-P-001). Two UDP workers on port 0 of that link-local address keep its device (review
/// LD-P-002). The served sockets stay.
#[test]
fn a_probe_in_a_namespace_refuses_what_the_kernel_refuses() {
    in_namespace(
        "a_probe_in_a_namespace_refuses_what_the_kernel_refuses",
        || {
            namespace_base()?;
            run(
                "ip",
                &["link", "add", "tdr-vrf", "type", "vrf", "table", "4242"],
            )?;
            run("ip", &["link", "set", "tdr-vrf", "up"])?;
            run("ip", &["link", "add", "tdr-ll", "type", "dummy"])?;
            run(
                "ip",
                &["-6", "addr", "add", "fe80::2/64", "dev", "tdr-ll", "nodad"],
            )?;
            run("ip", &["link", "set", "tdr-ll", "up"])
        },
        || {
            let runtime = runtime();
            let (listeners, _stopping) = Listeners::new(
                1232,
                runtime.handle().clone(),
                std::env::temp_dir(),
                crate::secrets::SecretBook::unset(),
            );
            let service = DnsService::new();
            let (served, new) = (free_address(), free_address());
            let link: SocketAddr = format!("[fe80::2]:{}", free_address().port())
                .parse()
                .unwrap();
            let first = snapshot(1, &format!("listen = [\"{served}\", \"{link}@tdr-ll\"]"));
            apply(&listeners, &first, &service).unwrap();
            let before = read_back(&listeners);

            let unavailable = |address: SocketAddr| {
                format!(
                    "{} is not an address of this host in the routing table of the device \
                     \"tdr-vrf\", which is the table of its VRF where it has one (Cannot assign \
                     requested address (os error 99))",
                    address.ip()
                )
            };
            let moved = snapshot(
                2,
                &format!("listen = [\"{served}@tdr-vrf\", \"{link}@tdr-ll\"]"),
            );
            assert_eq!(
                listeners.probe_devices(&moved.node),
                Err(format!(
                    "cannot listen on {served}@tdr-vrf over UDP, in place of {served} that is \
                     served: {}",
                    unavailable(served)
                ))
            );
            let added = snapshot(
                2,
                &format!("listen = [\"{served}\", \"{link}@tdr-ll\", \"{new}@tdr-vrf\"]"),
            );
            let refused = format!(
                "cannot listen on {new}@tdr-vrf over UDP: {}",
                unavailable(new)
            );
            assert_eq!(listeners.probe_devices(&added.node), Err(refused.clone()));
            assert_eq!(listeners.bind_for(&added, None), Err(refused), "the bind");

            let removed = snapshot(2, &format!("listen = [\"{served}\", \"{link}\"]"));
            assert_eq!(
                listeners.probe_devices(&removed.node),
                Err(format!(
                    "cannot listen on {link} over UDP, in place of {link}@tdr-ll that is served: \
                     fe80::2 is a link-local address, which binds only with a device or a scope \
                     (Invalid argument (os error 22))"
                ))
            );
            // The served listeners still answer, each on the socket and the device of its bind.
            assert_eq!(read_back(&listeners), before, "a served socket changed");
            assert!(answers(&over_udp(served).unwrap()), "{served} stopped");
            // The index from `ip`: the `/sys` of this process is that of the host's namespace.
            let shown = Command::new(tool("ip"))
                .args(["-o", "link", "show", "tdr-ll"])
                .output()
                .unwrap();
            let index: u32 = String::from_utf8_lossy(&shown.stdout)
                .split(':')
                .next()
                .unwrap()
                .trim()
                .parse()
                .unwrap();
            let scoped = SocketAddr::V6(std::net::SocketAddrV6::new(
                "fe80::2".parse().unwrap(),
                link.port(),
                0,
                index,
            ));
            assert!(answers(&over_udp(scoped).unwrap()), "{link}@tdr-ll stopped");

            let two = server::udp::bind_all_with(
                &ListenEntry::new(
                    "[fe80::2]:0".parse().unwrap(),
                    Some(Device::new("tdr-ll").unwrap()),
                ),
                2,
                server::handle::Buffers::KERNEL,
            )
            .unwrap();
            for handle in two.handles() {
                assert_eq!(handle.device().unwrap().as_deref(), Some("tdr-ll"));
            }
        },
    );
}

/// In a namespace: a revision that gives a served address the device `tdr-gone` passes its probe
/// and waits for a restart. Once the device is deleted, a later revision that asks for the same
/// device, such as one that changes the name of the node, is not refused, because the revision in
/// force passed that probe (review LD-A-004). A revision that asks for another device that does
/// not exist is still refused.
#[test]
fn a_device_that_waits_is_not_probed_again() {
    in_namespace(
        "a_device_that_waits_is_not_probed_again",
        || {
            namespace_base()?;
            run("ip", &["link", "add", "tdr-gone", "type", "dummy"])?;
            run("ip", &["link", "set", "tdr-gone", "up"])
        },
        || {
            let runtime = runtime();
            let (listeners, _stopping) = Listeners::new(
                1232,
                runtime.handle().clone(),
                std::env::temp_dir(),
                crate::secrets::SecretBook::unset(),
            );
            let service = DnsService::new();
            let served = free_address();
            apply(
                &listeners,
                &snapshot(1, &format!("listen = [\"{served}\"]")),
                &service,
            )
            .unwrap();
            let waiting = format!("listen = [\"{served}@tdr-gone\"]\n");
            apply(&listeners, &snapshot(2, &waiting), &service).unwrap();
            run("ip", &["link", "del", "tdr-gone"]).unwrap();

            let later = snapshot(3, &format!("{waiting}name = \"dns1\""));
            assert_eq!(listeners.probe_devices(&later.node), Ok(()));
            apply(&listeners, &later, &service).unwrap();
            assert_eq!(
                listeners.devices(),
                [((ListenList::Listen, served), None)].into()
            );
            let other = snapshot(4, &format!("listen = [\"{served}@tdr-absent0\"]"));
            assert_eq!(
                listeners.probe_devices(&other.node),
                Err(format!(
                    "cannot listen on {served}@tdr-absent0 over UDP, in place of {served} that \
                     is served: no device named \"tdr-absent0\" exists on this host (No such \
                     device (os error 19))"
                ))
            );
            assert!(answers(&over_udp(served).unwrap()), "{served} stopped");
        },
    );
}

/// In a namespace, with a second namespace behind a pair of virtual Ethernet devices: a query
/// that arrives on `tdr-va` from the peer is refused over UDP and over TCP by a listener on the
/// address of `tdr-va` that is bound to the dummy device `tdr-b`, and answered by a listener on
/// the same address bound to `tdr-va`. The dummy device does not hold the address, and the bind
/// takes it, as the kernel takes an address of the host in the routing table of the device
/// (review LD-P-009).
#[test]
fn a_query_on_another_device_is_refused() {
    in_namespace(
        "a_query_on_another_device_is_refused",
        || {
            namespace_base()?;
            run("nsenter", &["--version"])?;
            run("ip", &["link", "add", "tdr-b", "type", "dummy"])?;
            run("ip", &["link", "set", "tdr-b", "up"])?;
            run(
                "ip",
                &[
                    "link", "add", "tdr-va", "type", "veth", "peer", "name", "tdr-vb",
                ],
            )?;
            run("ip", &["addr", "add", "10.9.0.1/24", "dev", "tdr-va"])?;
            run("ip", &["link", "set", "tdr-va", "up"])
        },
        || {
            let peer = Peer::start();
            let runtime = runtime();
            let (listeners, _stopping) = Listeners::new(
                1232,
                runtime.handle().clone(),
                std::env::temp_dir(),
                crate::secrets::SecretBook::unset(),
            );
            let service = DnsService::new();
            let (other, own): (SocketAddr, SocketAddr) = (
                "10.9.0.1:5300".parse().unwrap(),
                "10.9.0.1:5301".parse().unwrap(),
            );
            let first = snapshot(
                1,
                &format!("listen = [\"{other}@tdr-b\", \"{own}@tdr-va\"]"),
            );
            apply(&listeners, &first, &service).unwrap();

            let (udp, tcp) = peer.ask(other);
            let refused = |result: std::io::Result<Vec<u8>>| {
                result
                    .expect_err("an answer from the listener of another device")
                    .kind()
                    == std::io::ErrorKind::ConnectionRefused
            };
            assert!(refused(udp), "over UDP");
            assert!(refused(tcp), "over TCP");
            let (udp, tcp) = peer.ask(own);
            assert!(answers(&udp.unwrap()), "over UDP on its device");
            assert!(answers(&tcp.unwrap()), "over TCP on its device");
        },
    );
}

/// A second network namespace, held by a process of its own, with `tdr-vb`, the peer of
/// `tdr-va`, at `10.9.0.2`. A client of it runs on a thread that joined it.
struct Peer {
    _process: Held,
    /// The id of the process that holds the namespace.
    pid: String,
    namespace: std::fs::File,
}

/// A process that is killed where it drops, so a step of the test that fails leaves no process
/// that holds the namespace or an output of the child.
struct Held(std::process::Child);

impl Drop for Held {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Peer {
    fn start() -> Self {
        let mut process = Held(
            Command::new(tool("unshare"))
                .args(["--net", "--", "sh", "-c", "echo ready; exec sleep 300"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        let mut ready = [0; 6];
        process
            .0
            .stdout
            .as_mut()
            .unwrap()
            .read_exact(&mut ready)
            .unwrap();
        assert_eq!(&ready, b"ready\n");
        let pid = process.0.id().to_string();
        let namespace = std::fs::File::open(format!("/proc/{pid}/ns/net")).unwrap();
        let peer = Self {
            _process: process,
            pid,
            namespace,
        };
        peer.link();
        peer.inside(&["link", "set", "lo", "up"]);
        peer
    }

    /// Run `ip` with `args` in the namespace of the peer.
    fn inside(&self, args: &[&str]) {
        let ip = tool("ip");
        let mut all = vec!["-t", self.pid.as_str(), "-n", ip.as_str()];
        all.extend_from_slice(args);
        run("nsenter", &all).unwrap();
    }

    /// Move `tdr-vb` into the namespace of the peer, with `10.9.0.2`, and set it up.
    fn link(&self) {
        run("ip", &["link", "set", "tdr-vb", "netns", &self.pid]).unwrap();
        self.inside(&["addr", "add", "10.9.0.2/24", "dev", "tdr-vb"]);
        self.inside(&["link", "set", "tdr-vb", "up"]);
    }

    /// What a client of the peer gets from `address`, over UDP and over TCP.
    fn ask(&self, address: SocketAddr) -> (std::io::Result<Vec<u8>>, std::io::Result<Vec<u8>>) {
        let namespace = self.namespace.try_clone().unwrap();
        std::thread::spawn(move || {
            use std::os::fd::AsFd;
            rustix::thread::move_into_link_name_space(
                namespace.as_fd(),
                Some(rustix::thread::LinkNameSpaceType::Network),
            )
            .unwrap();
            (over_udp(address), over_tcp(address))
        })
        .join()
        .unwrap()
    }
}

/// A device on an entry of `https_listen`, `http3_listen`, `tls_listen` or `quic_listen` changes no
/// help page of DoH: the pages read the port of each entry, and the page of each port and of a
/// proxy is the one of the same lists with no device.
#[test]
fn a_device_changes_no_help_page() {
    use server::https::help::Door;
    let lists = |device: &str| {
        format!(
            "tls_server_name = \"dns.example.net\"\n\
             tls_listen = [\"192.0.2.1:853{device}\"]\nquic_listen = [\"192.0.2.1:853{device}\"]\n\
             https_listen = [\"192.0.2.1:443{device}\", \"192.0.2.1:8443{device}\"]\n\
             http3_listen = [\"192.0.2.1:9443{device}\"]\n{ACME}"
        )
    };
    let text = |pages: &server::https::help::Pages, door| {
        pages
            .of(door)
            .map(|page| String::from_utf8(page.body().to_vec()).unwrap())
    };
    let bare = super::super::help::pages(&snapshot(1, &lists("")).node).expect("on by default");
    let on_eth = super::super::help::pages(&snapshot(1, &lists("@eth0")).node).expect("on");
    for door in [
        Door::Direct(443),
        Door::Direct(8443),
        Door::Direct(9443),
        Door::Direct(853),
        Door::Proxy,
    ] {
        assert_eq!(text(&on_eth, door), text(&bare, door), "{door:?}");
    }
    assert!(text(&on_eth, Door::Direct(8443)).is_some_and(|page| page.contains(":8443/")));
}

/// The index of the device `name`, as `ip` shows it: the number before the first colon of
/// `ip -o link show`. Read outside the code under test, for the words that a test expects.
fn index_of(name: &str) -> u32 {
    let output = Command::new(tool("ip"))
        .args(["-o", "link", "show", name])
        .output()
        .unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    text.split_once(':')
        .and_then(|(index, _)| index.trim().parse().ok())
        .unwrap_or_else(|| panic!("no index of {name} in {text:?}"))
}

/// Make the dummy device `name`, up, with `network` on it.
fn dummy(name: &str, network: &str) -> Result<(), String> {
    run("ip", &["link", "add", name, "type", "dummy"])?;
    run("ip", &["link", "set", name, "up"])?;
    run("ip", &["addr", "add", network, "dev", name])
}

/// The pair of virtual Ethernet devices `tdr-va` and `tdr-vb`, with `10.9.0.1` on `tdr-va`.
fn pair() -> Result<(), String> {
    run(
        "ip",
        &[
            "link", "add", "tdr-va", "type", "veth", "peer", "name", "tdr-vb",
        ],
    )?;
    run("ip", &["addr", "add", "10.9.0.1/24", "dev", "tdr-va"])?;
    run("ip", &["link", "set", "tdr-va", "up"])
}

/// The changes of a pass, in the order of their listeners.
fn sorted(mut changes: Vec<Change>) -> Vec<Change> {
    changes.sort_by_key(|change| (change.kind, change.address));
    changes
}

/// The change of the listener of `kind` on `address` with `device`, of the list `setting`.
fn change(
    kind: Kind,
    address: &str,
    device: &str,
    setting: &'static str,
    lines: Vec<Line>,
) -> Change {
    let address = address.parse().unwrap();
    Change {
        kind,
        address,
        setting,
        entry: ListenEntry::new(address, Some(Device::new(device).unwrap())),
        lines,
    }
}

/// A count of sockets, `udp` of UDP and `tcp` of TCP.
fn counts(udp: usize, tcp: usize) -> SocketCounts {
    SocketCounts { udp, tcp }
}

/// The entry of the health of the listener of `list` on `address`, bound to `device`, with its
/// live `sockets`, each state with its sockets, and the entry that a restart binds.
fn fault(
    list: ListenList,
    address: &str,
    device: &str,
    sockets: SocketCounts,
    states: Vec<(DeviceHeld, SocketCounts)>,
    restart: Option<&str>,
) -> DeviceFault {
    DeviceFault {
        list,
        entry: ListenEntry::new(address.parse().unwrap(), Some(Device::new(device).unwrap())),
        restart: restart.map(|text| ListenEntry::parse(text, 53).unwrap()),
        sockets,
        states: states
            .into_iter()
            .map(|(held, sockets)| DeviceState { held, sockets })
            .collect(),
    }
}

/// What the health of the devices holds now.
fn report(listeners: &Listeners) -> Vec<DeviceFault> {
    (**listeners.device_report().load()).clone()
}

/// A warning for `sockets`.
fn warn(sockets: &str, words: String) -> Line {
    Line::Warn {
        sockets: sockets.to_owned(),
        words,
    }
}

/// The words, written by hand, of sockets that hold the index `index`, which no device has, where
/// no device is named `device`.
fn gone(index: u32, device: &str) -> String {
    format!(
        "these sockets hold the index {index}, which no device has now, and no device is named \
         \"{device}\". A socket bound to an index that no device has takes no packet. Restart the \
         server once a device has that name"
    )
}

/// The words, written by hand, of sockets that hold the index `index`, which no device has, where
/// the device `device` has the index `named`.
fn made_again(index: u32, named: u32, device: &str) -> String {
    format!(
        "these sockets hold the index {index}, which no device has now, and the device named \
         \"{device}\" has the index {named}. A socket bound to an index that no device has takes \
         no packet. Restart the server to bind them to that device"
    )
}

/// The info line, written by hand, of a listener whose sockets hold the device `device` again.
fn back(device: &str) -> Line {
    Line::Info {
        words: format!(
            "every socket of this listener holds the index of the device named \"{device}\" again"
        ),
    }
}

/// In a namespace, a pass reads the index that each socket holds against the index of the name of
/// its entry. Control: a fresh bind gives no change. Once `tdr-again` is deleted, both of its
/// listeners say that no device has their index, with each transport and count of their sockets,
/// and `http_listen`, of TCP alone, too. The same state gives no line at the next pass. Once
/// `tdr-again` is made again under its name, a device of that name exists, and the sockets still
/// hold the old index, which the pass names with the new one. A rename of `tdr-name` gives the new
/// name, and a rename back gives the info line (task 18).
///
/// Then a revision removes the listener of `5301` and binds it again between the read of a pass
/// and its write. The pass writes nothing into the new bind, which then reads its device.
#[test]
fn a_device_made_again_is_found_by_its_index() {
    in_namespace(
        "a_device_made_again_is_found_by_its_index",
        || {
            namespace_base()?;
            dummy("tdr-again", "10.9.2.1/24")?;
            dummy("tdr-name", "10.9.3.1/24")
        },
        || {
            let runtime = runtime();
            let (listeners, _stopping) = Listeners::new(
                1232,
                runtime.handle().clone(),
                std::env::temp_dir(),
                crate::secrets::SecretBook::unset(),
            );
            let service = DnsService::new();
            let lists = "listen = [\"10.9.2.1:5301@tdr-again\", \"10.9.3.1:5303@tdr-name\"]\n\
                         udp_workers = 2\nhttp_listen = [\"10.9.2.1:5302@tdr-again\"]\n";
            apply(&listeners, &snapshot(1, lists), &service).unwrap();
            assert_eq!(listeners.check_devices(), Vec::new(), "a fresh bind");
            assert_eq!(report(&listeners), Vec::new(), "a fresh bind");
            // The entries of the health of both listeners of `tdr-again`, whose sockets are all in
            // the state `held` (task 18b).
            let both_held = |held: DeviceHeld| {
                vec![
                    fault(
                        ListenList::Listen,
                        "10.9.2.1:5301",
                        "tdr-again",
                        counts(2, 1),
                        vec![(held.clone(), counts(2, 1))],
                        None,
                    ),
                    fault(
                        ListenList::HttpListen,
                        "10.9.2.1:5302",
                        "tdr-again",
                        counts(0, 1),
                        vec![(held, counts(0, 1))],
                        None,
                    ),
                ]
            };

            let old = index_of("tdr-again");
            run("ip", &["link", "del", "tdr-again"]).unwrap();
            let both = |words: String| {
                vec![
                    change(
                        Kind::Plain,
                        "10.9.2.1:5301",
                        "tdr-again",
                        "listen",
                        vec![warn("UDP 2 of 2, TCP 1 of 1", words.clone())],
                    ),
                    change(
                        Kind::Http,
                        "10.9.2.1:5302",
                        "tdr-again",
                        "http_listen",
                        vec![warn("HTTP 1 of 1", words)],
                    ),
                ]
            };
            assert_eq!(
                sorted(listeners.check_devices()),
                sorted(both(gone(old, "tdr-again")))
            );
            assert_eq!(
                report(&listeners),
                both_held(DeviceHeld::Gone { index: old })
            );
            // The pass keeps the state of each socket, which a read that fails later keeps
            // (review DG-X-101).
            let key = (Kind::Plain, "10.9.2.1:5301".parse().unwrap());
            assert_eq!(
                listeners.running.lock().unwrap()[&key].seen.sockets,
                vec![server::device::Held::Gone { index: old }; 3]
            );
            assert_eq!(
                listeners.check_devices(),
                Vec::new(),
                "the same state again"
            );
            assert_eq!(
                report(&listeners),
                both_held(DeviceHeld::Gone { index: old }),
                "the same state again"
            );

            dummy("tdr-again", "10.9.2.1/24").unwrap();
            let new = index_of("tdr-again");
            assert_ne!(new, old, "a device made again has another index");
            assert_eq!(
                sorted(listeners.check_devices()),
                sorted(both(made_again(old, new, "tdr-again")))
            );
            let made = both_held(DeviceHeld::MadeAgain {
                index: old,
                named: new,
            });
            assert_eq!(report(&listeners), made);

            let name = index_of("tdr-name");
            run("ip", &["link", "set", "tdr-name", "down"]).unwrap();
            run("ip", &["link", "set", "tdr-name", "name", "tdr-moved"]).unwrap();
            assert_eq!(
                listeners.check_devices(),
                vec![change(
                    Kind::Plain,
                    "10.9.3.1:5303",
                    "tdr-name",
                    "listen",
                    vec![warn(
                        "UDP 2 of 2, TCP 1 of 1",
                        format!(
                            "these sockets hold the index {name}, whose device is named \
                             \"tdr-moved\" now, and no device is named \"tdr-name\""
                        )
                    )]
                )]
            );
            let renamed = fault(
                ListenList::Listen,
                "10.9.3.1:5303",
                "tdr-name",
                counts(2, 1),
                vec![(
                    DeviceHeld::Renamed {
                        index: name,
                        name: String::from("tdr-moved"),
                        named: None,
                    },
                    counts(2, 1),
                )],
                None,
            );
            assert_eq!(
                report(&listeners),
                vec![made[0].clone(), renamed, made[1].clone()],
                "in the order of the lists, then of the addresses"
            );
            run("ip", &["link", "set", "tdr-moved", "name", "tdr-name"]).unwrap();
            assert_eq!(
                listeners.check_devices(),
                vec![change(
                    Kind::Plain,
                    "10.9.3.1:5303",
                    "tdr-name",
                    "listen",
                    vec![back("tdr-name")]
                )]
            );
            assert_eq!(
                report(&listeners),
                made,
                "the sockets hold the device again"
            );

            let rebinding = Arc::clone(&listeners);
            let serving = service.clone();
            let without = snapshot(
                2,
                "listen = [\"10.9.3.1:5303@tdr-name\"]\nudp_workers = 2\n\
                 http_listen = [\"10.9.2.1:5302@tdr-again\"]\n",
            );
            let with = snapshot(3, lists);
            *listeners.device_between.lock().unwrap() = Some(Box::new(move || {
                apply(&rebinding, &without, &serving).unwrap();
                apply(&rebinding, &with, &serving).unwrap();
            }));
            assert_eq!(
                listeners.check_devices(),
                Vec::new(),
                "a pass wrote what it read of a bind into the bind that replaced it"
            );
            // The old observation of `5301` is not the health of its new bind (review DH-P-005).
            assert_eq!(report(&listeners), vec![made[1].clone()]);
            assert_eq!(
                listeners.check_devices(),
                Vec::new(),
                "the new bind does not hold the device made again"
            );
            assert_eq!(report(&listeners), vec![made[1].clone()]);

            // A revision that stops `5302` takes it out of the health at once, with no pass.
            let stopped = snapshot(
                4,
                "listen = [\"10.9.2.1:5301@tdr-again\", \"10.9.3.1:5303@tdr-name\"]\n\
                 udp_workers = 2\n",
            );
            apply(&listeners, &stopped, &service).unwrap();
            assert_eq!(report(&listeners), Vec::new(), "a stopped listener");
        },
    );
}

/// In a namespace: a revision changes the device of a served entry from `tdr-old` to `tdr-new`,
/// which waits for a restart, so the sockets keep `tdr-old`. Once `tdr-old` is deleted, the
/// warning names the entry of the revision in force as what a restart binds, not the device of the
/// bind (review DG-X-102). Control: an entry whose device the revision keeps gets the advice to
/// wait for its device. A reload inside a pass changes the advice of that entry, and the pass
/// says so.
#[test]
fn the_advice_names_the_entry_of_the_revision_in_force() {
    in_namespace(
        "the_advice_names_the_entry_of_the_revision_in_force",
        || {
            namespace_base()?;
            dummy("tdr-old", "10.9.8.1/24")?;
            // `10.9.8.1` stays an address of the host once `tdr-old` goes, for the probe of a
            // later revision.
            dummy("tdr-new", "10.9.8.1/32")
        },
        || {
            let runtime = runtime();
            let (listeners, _stopping) = Listeners::new(
                1232,
                runtime.handle().clone(),
                std::env::temp_dir(),
                crate::secrets::SecretBook::unset(),
            );
            let service = DnsService::new();
            let first = "listen = [\"10.9.8.1:5301@tdr-old\", \"10.9.8.1:5302@tdr-old\"]\n\
                         udp_workers = 1\n";
            apply(&listeners, &snapshot(1, first), &service).unwrap();
            let waits = "listen = [\"10.9.8.1:5301@tdr-new\", \"10.9.8.1:5302@tdr-old\"]\n\
                         udp_workers = 1\n";
            apply(&listeners, &snapshot(2, waits), &service).unwrap();
            let old = index_of("tdr-old");
            run("ip", &["link", "del", "tdr-old"]).unwrap();
            let gone = format!(
                "these sockets hold the index {old}, which no device has now, and no device is \
                 named \"tdr-old\". A socket bound to an index that no device has takes no packet."
            );
            assert_eq!(
                sorted(listeners.check_devices()),
                vec![
                    change(
                        Kind::Plain,
                        "10.9.8.1:5301",
                        "tdr-old",
                        "listen",
                        vec![warn(
                            "UDP 1 of 1, TCP 1 of 1",
                            format!(
                                "{gone} A restart binds 10.9.8.1:5301@tdr-new, which the revision \
                                 in force names"
                            )
                        )]
                    ),
                    change(
                        Kind::Plain,
                        "10.9.8.1:5302",
                        "tdr-old",
                        "listen",
                        vec![warn(
                            "UDP 1 of 1, TCP 1 of 1",
                            format!("{gone} Restart the server once a device has that name")
                        )]
                    ),
                ]
            );
            // The entries of the health carry the same advice: the entry that a restart binds
            // where the revision in force names another device, and none where it names the device
            // of the bind (review DH-A-102).
            let entry = |address: &str, restart: Option<&str>| {
                fault(
                    ListenList::Listen,
                    address,
                    "tdr-old",
                    counts(1, 1),
                    vec![(DeviceHeld::Gone { index: old }, counts(1, 1))],
                    restart,
                )
            };
            assert_eq!(
                report(&listeners),
                vec![
                    entry("10.9.8.1:5301", Some("10.9.8.1:5301@tdr-new")),
                    entry("10.9.8.1:5302", None),
                ]
            );

            // A revision that changes the device of `5302` runs between the read of a pass and its
            // write. The pass gives the advice of that revision, though its sockets read as before,
            // and the next pass gives nothing (review DG-Z-001).
            let reloading = Arc::clone(&listeners);
            let serving = service.clone();
            let moved = snapshot(
                3,
                "listen = [\"10.9.8.1:5301@tdr-new\", \"10.9.8.1:5302@tdr-new\"]\n\
                 udp_workers = 1\n",
            );
            *listeners.device_between.lock().unwrap() = Some(Box::new(move || {
                apply(&reloading, &moved, &serving).unwrap();
            }));
            assert_eq!(
                listeners.check_devices(),
                vec![change(
                    Kind::Plain,
                    "10.9.8.1:5302",
                    "tdr-old",
                    "listen",
                    vec![warn(
                        "UDP 1 of 1, TCP 1 of 1",
                        format!(
                            "{gone} A restart binds 10.9.8.1:5302@tdr-new, which the revision in \
                             force names"
                        )
                    )]
                )]
            );
            let moved = vec![
                entry("10.9.8.1:5301", Some("10.9.8.1:5301@tdr-new")),
                entry("10.9.8.1:5302", Some("10.9.8.1:5302@tdr-new")),
            ];
            assert_eq!(
                report(&listeners),
                moved,
                "the advice of the revision in force"
            );
            assert_eq!(
                listeners.check_devices(),
                Vec::new(),
                "the same advice again"
            );
            assert_eq!(report(&listeners), moved, "the same advice again");
        },
    );
}

/// The lines of a pass, against words written by hand: one warning for each state of the sockets
/// that do not hold the device of the name, with the count of each transport against the sockets
/// of that transport that the pass read, so a listener with sockets in mixed states names the ones
/// that are not well (review DG-P-003). An info line where every socket holds it again.
#[test]
fn the_lines_of_a_pass_name_each_state_and_its_sockets() {
    use server::device::Held as Kernel;
    let device = Device::new("wg0").unwrap();
    let observed = |faults: Vec<(Kernel, SocketCounts)>| Observed {
        faults: faults.into_iter().collect(),
        totals: counts(3, 1),
        sockets: Vec::new(),
    };

    // One UDP worker of three holds the index of a device that is gone, and the rest of the
    // listener holds the device of the name.
    assert_eq!(
        lines(
            Kind::Plain,
            &device,
            &observed(vec![(
                Kernel::MadeAgain { index: 7, named: 9 },
                counts(1, 0)
            )]),
            None
        ),
        vec![warn("UDP 1 of 3", made_again(7, 9, "wg0"))]
    );
    // Two states at once, in the order of the states.
    assert_eq!(
        lines(
            Kind::Plain,
            &device,
            &observed(vec![
                (
                    Kernel::Renamed {
                        index: 8,
                        name: String::from("wg9"),
                        named: Some(9),
                    },
                    counts(2, 1)
                ),
                (Kernel::Gone { index: 7 }, counts(1, 0)),
            ]),
            None
        ),
        vec![
            warn("UDP 1 of 3", gone(7, "wg0")),
            warn(
                "UDP 2 of 3, TCP 1 of 1",
                String::from(
                    "these sockets hold the index 8, whose device is named \"wg9\" now, and the \
                     device named \"wg0\" has the index 9"
                )
            ),
        ]
    );
    assert_eq!(
        lines(Kind::Plain, &device, &observed(Vec::new()), None),
        vec![back("wg0")]
    );

    // The revision in force names another entry for the address: the advice names it, for each
    // state (review DG-X-102).
    let wanted = ListenEntry::new(
        "192.0.2.1:53".parse().unwrap(),
        Some(Device::new("eth1").unwrap()),
    );
    let restart = " A restart binds 192.0.2.1:53@eth1, which the revision in force names";
    assert_eq!(
        lines(
            Kind::Plain,
            &device,
            &observed(vec![
                (Kernel::Gone { index: 7 }, counts(1, 0)),
                (Kernel::MadeAgain { index: 7, named: 9 }, counts(0, 1)),
                (
                    Kernel::Renamed {
                        index: 7,
                        name: String::from("wg9"),
                        named: None,
                    },
                    counts(2, 0)
                ),
            ]),
            Some(&wanted)
        ),
        vec![
            warn(
                "UDP 1 of 3",
                format!(
                    "these sockets hold the index 7, which no device has now, and no device is \
                     named \"wg0\". A socket bound to an index that no device has takes no \
                     packet.{restart}"
                )
            ),
            warn(
                "TCP 1 of 1",
                format!(
                    "these sockets hold the index 7, which no device has now, and the device \
                     named \"wg0\" has the index 9. A socket bound to an index that no device has \
                     takes no packet.{restart}"
                )
            ),
            warn(
                "UDP 2 of 3",
                format!(
                    "these sockets hold the index 7, whose device is named \"wg9\" now, and no \
                     device is named \"wg0\".{restart}"
                )
            ),
        ]
    );
}

/// A socket whose read fails keeps the state that the pass before saw, so a pass where one read
/// fails and another reads `Same` neither recovers nor lowers a count (review DG-X-101). Control:
/// the same pass with a read that gives `Same` in place of the error recovers that socket. A
/// socket whose handle expired keeps its state and is not counted, and a pass with no live handle
/// gives nothing.
#[test]
fn a_failed_read_keeps_the_state_of_the_pass_before() {
    use server::device::Held as Kernel;
    let gone = Kernel::Gone { index: 7 };
    let last = vec![gone.clone(), Kernel::Same];
    let failed = || Some(Err(std::io::Error::other("a read that fails")));

    let kept = fold(
        vec![
            (Protocol::Udp, failed()),
            (Protocol::Tcp, Some(Ok(Kernel::Same))),
        ],
        &last,
    )
    .unwrap();
    assert_eq!(
        kept.faults,
        [(gone.clone(), counts(1, 0))]
            .into_iter()
            .collect::<Faults>()
    );
    assert_eq!(kept.totals, counts(1, 1));
    assert_eq!(kept.sockets, last);

    let recovered = fold(
        vec![
            (Protocol::Udp, Some(Ok(Kernel::Same))),
            (Protocol::Tcp, Some(Ok(Kernel::Same))),
        ],
        &last,
    )
    .unwrap();
    assert_eq!(recovered.faults, Faults::new());
    assert_eq!(recovered.sockets, vec![Kernel::Same, Kernel::Same]);

    let expired = fold(
        vec![
            (Protocol::Udp, None),
            (Protocol::Tcp, Some(Ok(Kernel::Same))),
        ],
        &last,
    )
    .unwrap();
    assert_eq!(expired.faults, Faults::new());
    assert_eq!(expired.totals, counts(0, 1));
    assert_eq!(expired.sockets, last);

    assert!(fold(vec![(Protocol::Udp, None), (Protocol::Tcp, None)], &last).is_none());
    // A first pass with no state before reads a failed read as `Same`, the state of the bind.
    let first = fold(vec![(Protocol::Udp, failed())], &[]).unwrap();
    assert_eq!(first.sockets, vec![Kernel::Same]);
}

/// The entry of the health of a listener comes from the observation that gives its lines: each
/// state with its sockets by protocol, in the order of the lines, and the live sockets, written by
/// hand (task 18b). The advice of a restart is the entry that the lines name. Control: where every
/// live socket holds the device, there is no entry, and the lines give the info line.
/// Break: count the TCP sockets of a state as UDP in `fault_of`, or leave its advice out.
#[test]
fn the_entry_of_the_health_is_the_observation_of_the_lines() {
    use server::device::Held as Kernel;
    let device = Device::new("wg0").unwrap();
    let address: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let entry = ListenEntry::new(address, Some(device.clone()));
    let observed = Observed {
        faults: [
            (Kernel::MadeAgain { index: 7, named: 9 }, counts(2, 0)),
            (Kernel::Gone { index: 7 }, counts(0, 1)),
            (
                Kernel::Renamed {
                    index: 8,
                    name: String::from("wg9"),
                    named: None,
                },
                counts(1, 0),
            ),
        ]
        .into_iter()
        .collect(),
        totals: counts(4, 1),
        sockets: Vec::new(),
    };
    let sockets: Vec<String> = lines(Kind::Plain, &device, &observed, None)
        .into_iter()
        .map(|line| match line {
            Line::Warn { sockets, .. } => sockets,
            Line::Info { words } => words,
        })
        .collect();
    assert_eq!(sockets, ["TCP 1 of 1", "UDP 2 of 4", "UDP 1 of 4"]);
    let wanted = "192.0.2.1:53@eth1";
    let expected = fault(
        ListenList::Listen,
        "192.0.2.1:53",
        "wg0",
        counts(4, 1),
        vec![
            (DeviceHeld::Gone { index: 7 }, counts(0, 1)),
            (DeviceHeld::MadeAgain { index: 7, named: 9 }, counts(2, 0)),
            (
                DeviceHeld::Renamed {
                    index: 8,
                    name: String::from("wg9"),
                    named: None,
                },
                counts(1, 0),
            ),
        ],
        Some(wanted),
    );
    let restart = ListenEntry::parse(wanted, 53).unwrap();
    assert_eq!(
        fault_of(ListenList::Listen, &entry, &observed, Some(&restart)),
        Some(expected.clone())
    );
    assert_eq!(
        fault_of(ListenList::Listen, &entry, &observed, None),
        Some(DeviceFault {
            restart: None,
            ..expected
        })
    );

    let well = Observed {
        faults: Faults::new(),
        totals: counts(4, 1),
        sockets: Vec::new(),
    };
    assert_eq!(fault_of(ListenList::Listen, &entry, &well, None), None);
    assert_eq!(lines(Kind::Plain, &device, &well, None), vec![back("wg0")]);
}

/// A socket whose read fails keeps its fault in the entry of the health, as in the lines (review
/// DG-X-101). Control: the same pass with a read that gives `Same` leaves no entry.
/// Break: read a failed read as `Same` in `fold`.
#[test]
fn a_failed_read_keeps_the_entry_of_the_health() {
    use server::device::Held as Kernel;
    let entry = ListenEntry::new(
        "192.0.2.1:53".parse().unwrap(),
        Some(Device::new("wg0").unwrap()),
    );
    let last = vec![Kernel::Gone { index: 7 }, Kernel::Same];
    let kept = fold(
        vec![
            (
                Protocol::Udp,
                Some(Err(std::io::Error::other("a read that fails"))),
            ),
            (Protocol::Tcp, Some(Ok(Kernel::Same))),
        ],
        &last,
    )
    .unwrap();
    assert_eq!(
        fault_of(ListenList::Listen, &entry, &kept, None),
        Some(fault(
            ListenList::Listen,
            "192.0.2.1:53",
            "wg0",
            counts(1, 1),
            vec![(DeviceHeld::Gone { index: 7 }, counts(1, 0))],
            None,
        ))
    );
    let recovered = fold(
        vec![
            (Protocol::Udp, Some(Ok(Kernel::Same))),
            (Protocol::Tcp, Some(Ok(Kernel::Same))),
        ],
        &last,
    )
    .unwrap();
    assert_eq!(fault_of(ListenList::Listen, &entry, &recovered, None), None);
}

/// A pass whose faults are those of the pass before gives no change, and its entry of the health
/// still carries the live sockets that it read, as where a socket that holds the device expired
/// (review DH-P-005). Control: the first pass gives a change. The bind of what it prepared is the
/// bind that it read.
/// Break: keep the entry of the pass before where nothing changed.
#[test]
fn a_pass_with_the_same_faults_gives_its_live_sockets_to_the_health() {
    use server::device::Held as Kernel;
    let device = Device::new("wg0").unwrap();
    let address: SocketAddr = "192.0.2.1:53".parse().unwrap();
    let bind = Arc::new(());
    let look = || Look {
        key: (Kind::Plain, address),
        bind: Arc::clone(&bind),
        device: device.clone(),
        udp: Vec::new(),
        tcp: None,
        last: Vec::new(),
    };
    let gone = Kernel::Gone { index: 7 };
    let observed = |totals: SocketCounts, sockets: Vec<Kernel>| Observed {
        faults: [(gone.clone(), counts(1, 0))].into_iter().collect(),
        totals,
        sockets,
    };
    let first = prepare(
        look(),
        ListenList::Listen,
        observed(counts(2, 1), vec![gone.clone(), Kernel::Same, Kernel::Same]),
        &Seen::default(),
        None,
    );
    assert!(first.change.is_some(), "the first pass that sees the fault");
    assert_eq!(
        first.seen.report.as_ref().map(|fault| fault.sockets),
        Some(counts(2, 1))
    );
    let second = prepare(
        look(),
        ListenList::Listen,
        observed(counts(1, 1), vec![gone.clone(), Kernel::Same, Kernel::Same]),
        &first.seen,
        None,
    );
    assert_eq!(second.change, None);
    assert_eq!(
        second.seen.report,
        Some(fault(
            ListenList::Listen,
            "192.0.2.1:53",
            "wg0",
            counts(1, 1),
            vec![(DeviceHeld::Gone { index: 7 }, counts(1, 0))],
            None,
        ))
    );
    assert!(Arc::ptr_eq(&second.seen.bind, &bind));
}

/// In a namespace: both devices of two listeners are deleted, and a pass panics once it prepared
/// the first of them. Neither what was seen nor the health changed, so the next pass gives both
/// changes and both entries (review DH-P-001). Control: the hook ran, so the pass did panic.
/// Break: write what a pass saw of each bind as it is prepared.
#[test]
fn a_pass_that_panics_while_it_prepares_changes_nothing() {
    in_namespace(
        "a_pass_that_panics_while_it_prepares_changes_nothing",
        || {
            namespace_base()?;
            dummy("tdr-p1", "10.9.9.1/24")?;
            dummy("tdr-p2", "10.9.10.1/24")
        },
        || {
            let runtime = runtime();
            let (listeners, _stopping) = Listeners::new(
                1232,
                runtime.handle().clone(),
                std::env::temp_dir(),
                crate::secrets::SecretBook::unset(),
            );
            let service = DnsService::new();
            let lists =
                "listen = [\"10.9.9.1:5301@tdr-p1\", \"10.9.10.1:5302@tdr-p2\"]\nudp_workers = 1\n";
            apply(&listeners, &snapshot(1, lists), &service).unwrap();
            let (p1, p2) = (index_of("tdr-p1"), index_of("tdr-p2"));
            run("ip", &["link", "del", "tdr-p1"]).unwrap();
            run("ip", &["link", "del", "tdr-p2"]).unwrap();

            *listeners.device_prepared.lock().unwrap() = Some(Box::new(|| {
                panic!("a pass of a test that panics once it prepared one bind");
            }));
            let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                listeners.check_devices()
            }));
            assert!(panicked.is_err(), "the pass did not panic");
            assert_eq!(report(&listeners), Vec::new(), "the health after the panic");
            {
                let running = listeners
                    .running
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                for served in running.values() {
                    assert_eq!(served.seen.faults, Faults::new(), "seen after the panic");
                    assert_eq!(served.seen.sockets, Vec::new(), "seen after the panic");
                }
            }

            assert_eq!(
                sorted(listeners.check_devices()),
                vec![
                    change(
                        Kind::Plain,
                        "10.9.9.1:5301",
                        "tdr-p1",
                        "listen",
                        vec![warn("UDP 1 of 1, TCP 1 of 1", gone(p1, "tdr-p1"))]
                    ),
                    change(
                        Kind::Plain,
                        "10.9.10.1:5302",
                        "tdr-p2",
                        "listen",
                        vec![warn("UDP 1 of 1, TCP 1 of 1", gone(p2, "tdr-p2"))]
                    ),
                ]
            );
            assert_eq!(
                report(&listeners),
                vec![
                    fault(
                        ListenList::Listen,
                        "10.9.9.1:5301",
                        "tdr-p1",
                        counts(1, 1),
                        vec![(DeviceHeld::Gone { index: p1 }, counts(1, 1))],
                        None,
                    ),
                    fault(
                        ListenList::Listen,
                        "10.9.10.1:5302",
                        "tdr-p2",
                        counts(1, 1),
                        vec![(DeviceHeld::Gone { index: p2 }, counts(1, 1))],
                        None,
                    ),
                ]
            );
        },
    );
}

/// In a namespace: a listener on `tdr-t1` keeps its sockets after the device is made again, and
/// a socket bound on the new device is counted with them, so the pass reads one UDP socket that
/// holds the device of the name beside two that do not. Once that socket closes, the next pass
/// gives no change, as its faults are the same, and it still stores the entry of the health with
/// the live sockets that it read (reviews DH-X-102 and DH-A-103). Control: the pass before gave its
/// change and the totals with that socket.
/// Break: store the report only where a pass gives a change.
#[test]
fn a_pass_with_no_change_stores_the_live_sockets_of_the_health() {
    in_namespace(
        "a_pass_with_no_change_stores_the_live_sockets_of_the_health",
        || {
            namespace_base()?;
            dummy("tdr-t1", "10.9.11.1/24")
        },
        || {
            let runtime = runtime();
            let (listeners, _stopping) = Listeners::new(
                1232,
                runtime.handle().clone(),
                std::env::temp_dir(),
                crate::secrets::SecretBook::unset(),
            );
            let service = DnsService::new();
            let lists = "listen = [\"10.9.11.1:5301@tdr-t1\"]\nudp_workers = 1\n";
            apply(&listeners, &snapshot(1, lists), &service).unwrap();
            let old = index_of("tdr-t1");
            run("ip", &["link", "del", "tdr-t1"]).unwrap();
            dummy("tdr-t1", "10.9.11.1/24").unwrap();
            let new = index_of("tdr-t1");

            // A socket on the device of the name now, among the sockets of the listener.
            let entry = ListenEntry::parse("10.9.11.1:0@tdr-t1", 53).unwrap();
            let bound =
                server::udp::bind_all_with(&entry, 1, server::handle::Buffers::KERNEL).unwrap();
            let key = (Kind::Plain, "10.9.11.1:5301".parse().unwrap());
            listeners
                .running
                .lock()
                .unwrap()
                .get_mut(&key)
                .unwrap()
                .handles
                .udp
                .push(bound.handles()[0].downgrade());

            let made = DeviceHeld::MadeAgain {
                index: old,
                named: new,
            };
            let health = |udp: usize| {
                vec![fault(
                    ListenList::Listen,
                    "10.9.11.1:5301",
                    "tdr-t1",
                    counts(udp, 1),
                    vec![(made.clone(), counts(1, 1))],
                    None,
                )]
            };
            assert_eq!(
                listeners.check_devices(),
                vec![change(
                    Kind::Plain,
                    "10.9.11.1:5301",
                    "tdr-t1",
                    "listen",
                    vec![warn(
                        "UDP 1 of 2, TCP 1 of 1",
                        made_again(old, new, "tdr-t1")
                    )]
                )]
            );
            assert_eq!(
                report(&listeners),
                health(2),
                "with the socket on the new device"
            );

            drop(bound);
            assert_eq!(listeners.check_devices(), Vec::new(), "the same faults");
            assert_eq!(report(&listeners), health(1), "once that socket closed");
        },
    );
}

/// In a namespace, with a peer behind a pair of virtual Ethernet devices: a listener on `tdr-va`
/// answers the peer over UDP and over TCP. Once the pair is deleted and made again with its names
/// and addresses, the listener refuses both, and a pass says that its sockets hold an index that
/// no device has. Control: a second bind of the same entry, on the device made again, answers the
/// same query of the peer on the same path, so the refusal is the old index and not the network
/// (review DG-P-003). Each wait is bounded by the clients.
#[test]
fn a_listener_whose_device_was_made_again_takes_no_query() {
    in_namespace(
        "a_listener_whose_device_was_made_again_takes_no_query",
        || {
            namespace_base()?;
            run("nsenter", &["--version"])?;
            pair()
        },
        || {
            let peer = Peer::start();
            let runtime = runtime();
            let listeners = || {
                Listeners::new(
                    1232,
                    runtime.handle().clone(),
                    std::env::temp_dir(),
                    crate::secrets::SecretBook::unset(),
                )
            };
            let service = DnsService::new();
            let own: SocketAddr = "10.9.0.1:5301".parse().unwrap();
            let lists = snapshot(1, &format!("listen = [\"{own}@tdr-va\"]\nudp_workers = 2"));
            let (old, _stopping) = listeners();
            apply(&old, &lists, &service).unwrap();
            let (udp, tcp) = peer.ask(own);
            assert!(answers(&udp.unwrap()), "over UDP before");
            assert!(answers(&tcp.unwrap()), "over TCP before");

            let before = index_of("tdr-va");
            run("ip", &["link", "del", "tdr-va"]).unwrap();
            pair().unwrap();
            peer.link();
            let after = index_of("tdr-va");
            assert_eq!(
                old.check_devices(),
                vec![change(
                    Kind::Plain,
                    "10.9.0.1:5301",
                    "tdr-va",
                    "listen",
                    vec![warn(
                        "UDP 2 of 2, TCP 1 of 1",
                        made_again(before, after, "tdr-va")
                    )]
                )]
            );
            let refused = |result: std::io::Result<Vec<u8>>| {
                result
                    .expect_err("an answer from a socket on an index that no device has")
                    .kind()
                    == std::io::ErrorKind::ConnectionRefused
            };
            let (udp, tcp) = peer.ask(own);
            assert!(refused(udp), "over UDP after");
            assert!(refused(tcp), "over TCP after");

            let (fresh, _stopping) = listeners();
            apply(&fresh, &lists, &service).unwrap();
            let (udp, tcp) = peer.ask(own);
            assert!(answers(&udp.unwrap()), "over UDP of a new bind");
            assert!(answers(&tcp.unwrap()), "over TCP of a new bind");
        },
    );
}

/// Wait until each of `tasks`, which were aborted, has ended, so its sockets are closed. The wait
/// fails after [`WAIT`].
async fn ended(tasks: &[tokio::task::AbortHandle]) {
    let deadline = Instant::now() + WAIT;
    while !tasks.iter().all(tokio::task::AbortHandle::is_finished) {
        assert!(
            Instant::now() < deadline,
            "an aborted task did not end in {WAIT:?}"
        );
        tokio::task::yield_now().await;
    }
}

/// The tick and the changes of the next pass of the watch. A pass that does not come within a
/// second of the paused clock fails, as does a watch that ended.
async fn next_pass(
    passes: &mut tokio::sync::mpsc::UnboundedReceiver<(tokio::time::Instant, Vec<Change>)>,
) -> (tokio::time::Instant, Vec<Change>) {
    let (at, changes) = tokio::time::timeout(Duration::from_secs(1), passes.recv())
        .await
        .expect("no pass of the watch within its period")
        .expect("the watch ended");
    (at, sorted(changes))
}

/// In a namespace, on the paused clock of a current-thread runtime: the watch makes its passes at
/// its start plus 10 seconds, 20 and so on, and the signal of a test carries the tick and the
/// changes of each (reviews DG-P-005 and DG-X-103). Three UDP workers and the socket of a QUIC
/// endpoint on `tdr-w1`, and a listener with no device. A listener removed says nothing more, and
/// its sockets close once its tasks end. A listener added is read. A new bind of an address starts
/// with nothing seen. A listener whose every handle expired keeps what was seen. A pass that panics
/// sends nothing, and the next period passes (review DG-A-102).
#[test]
fn the_watch_reads_each_listener_once_a_period() {
    in_namespace(
        "the_watch_reads_each_listener_once_a_period",
        || {
            namespace_base()?;
            dummy("tdr-w1", "10.9.5.1/24")?;
            dummy("tdr-w2", "10.9.6.1/24")
        },
        || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .start_paused(true)
                .build()
                .unwrap()
                .block_on(watching());
        },
    );
}

/// The body of [`the_watch_reads_each_listener_once_a_period`], inside its runtime.
async fn watching() {
    let (listeners, _stopping) = Listeners::new(
        1232,
        tokio::runtime::Handle::current(),
        std::env::temp_dir(),
        crate::secrets::SecretBook::unset(),
    );
    let (told, mut passes) = tokio::sync::mpsc::unbounded_channel();
    *listeners.device_passes.lock().unwrap() = Some(told);
    let service = DnsService::new();
    let (none, tls) = (free_address(), free_address());
    let (plain, quic, other) = ("10.9.5.1:5301", "10.9.5.1:8853", "10.9.6.1:5302");
    // `tls_listen` answers the challenge of ACME, with no device.
    let lists = |listen: &str| {
        format!(
            "listen = [{listen}]\nudp_workers = 3\nquic_listen = [\"{quic}@tdr-w1\"]\n\
             tls_listen = [\"{tls}\"]\n{ACME}"
        )
    };
    let key = |address: &str| (Kind::Plain, address.parse::<SocketAddr>().unwrap());
    let first = lists(&format!("\"{plain}@tdr-w1\", \"{none}\""));
    apply(&listeners, &snapshot(1, &first), &service).unwrap();
    let start = tokio::time::Instant::now();
    let _watch = watch_devices(&tokio::runtime::Handle::current(), Arc::clone(&listeners));
    // The period that the manual names, written by hand, so a change of it fails here.
    let period = Duration::from_secs(10);
    let tick = |k: u32| start + period * k;

    // The first pass that comes is the one at one period, so no pass came before it.
    tokio::time::advance(period).await;
    assert_eq!(next_pass(&mut passes).await, (tick(1), Vec::new()));

    let w1 = index_of("tdr-w1");
    run("ip", &["link", "del", "tdr-w1"]).unwrap();
    tokio::time::advance(period).await;
    assert_eq!(
        next_pass(&mut passes).await,
        (
            tick(2),
            sorted(vec![
                change(
                    Kind::Plain,
                    plain,
                    "tdr-w1",
                    "listen",
                    vec![warn("UDP 3 of 3, TCP 1 of 1", gone(w1, "tdr-w1"))]
                ),
                change(
                    Kind::Quic,
                    quic,
                    "tdr-w1",
                    "quic_listen",
                    vec![warn("QUIC 1 of 1", gone(w1, "tdr-w1"))]
                ),
            ])
        )
    );
    tokio::time::advance(period).await;
    assert_eq!(next_pass(&mut passes).await, (tick(3), Vec::new()));

    // `plain` removed, `other` added. The commit aborts the tasks of `plain`.
    let (removed, aborted) = {
        let running = listeners.running.lock().unwrap();
        let served = &running[&key(plain)];
        let tasks: Vec<_> = served
            .tasks
            .iter()
            .map(tokio::task::JoinHandle::abort_handle)
            .collect();
        (served.handles.udp.clone(), tasks)
    };
    let second = lists(&format!("\"{none}\", \"{other}@tdr-w2\""));
    apply(&listeners, &snapshot(2, &second), &service).unwrap();
    ended(&aborted).await;
    tokio::time::advance(period).await;
    assert_eq!(next_pass(&mut passes).await, (tick(4), Vec::new()));
    assert!(
        removed
            .iter()
            .all(|weak| server::handle::WeakUdp::upgrade(weak).is_none()),
        "a socket of a removed listener is open after a pass"
    );

    // `tdr-w1` made again, and `plain` bound again on it.
    dummy("tdr-w1", "10.9.5.1/24").unwrap();
    let w1_again = index_of("tdr-w1");
    let third = lists(&format!(
        "\"{plain}@tdr-w1\", \"{none}\", \"{other}@tdr-w2\""
    ));
    apply(&listeners, &snapshot(3, &third), &service).unwrap();
    tokio::time::advance(period).await;
    assert_eq!(
        next_pass(&mut passes).await,
        (
            tick(5),
            vec![change(
                Kind::Quic,
                quic,
                "tdr-w1",
                "quic_listen",
                vec![warn("QUIC 1 of 1", made_again(w1, w1_again, "tdr-w1"))]
            )]
        )
    );

    // `other` loses its device, then every task of it ends.
    let w2 = index_of("tdr-w2");
    run("ip", &["link", "del", "tdr-w2"]).unwrap();
    tokio::time::advance(period).await;
    assert_eq!(
        next_pass(&mut passes).await,
        (
            tick(6),
            vec![change(
                Kind::Plain,
                other,
                "tdr-w2",
                "listen",
                vec![warn("UDP 3 of 3, TCP 1 of 1", gone(w2, "tdr-w2"))]
            )]
        )
    );
    let (tasks, expired) = {
        let mut running = listeners.running.lock().unwrap();
        let served = running.get_mut(&key(other)).unwrap();
        (
            std::mem::take(&mut served.tasks),
            (served.handles.udp.clone(), served.handles.tcp.clone()),
        )
    };
    for task in tasks {
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
    }
    assert!(
        expired.0.iter().all(|weak| weak.upgrade().is_none())
            && expired.1.as_ref().and_then(|weak| weak.upgrade()).is_none(),
        "a socket of an ended task is open"
    );
    for k in [7, 8] {
        tokio::time::advance(period).await;
        assert_eq!(next_pass(&mut passes).await, (tick(k), Vec::new()), "{k}");
    }
    // The health keeps the last entry of a listener whose every handle expired, as the log keeps
    // its state, and the entry of `quic` that is still made again (review DH-P-005).
    assert_eq!(
        report(&listeners),
        vec![
            fault(
                ListenList::Listen,
                other,
                "tdr-w2",
                counts(3, 1),
                vec![(DeviceHeld::Gone { index: w2 }, counts(3, 1))],
                None,
            ),
            fault(
                ListenList::QuicListen,
                quic,
                "tdr-w1",
                counts(1, 0),
                vec![(
                    DeviceHeld::MadeAgain {
                        index: w1,
                        named: w1_again,
                    },
                    counts(1, 0),
                )],
                None,
            ),
        ]
    );

    // A pass that panics sends nothing, and the watch makes the pass of the next period. The test
    // waits for the pass to run before the next period, so that period is not one that it missed.
    let panicked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let panicking = Arc::clone(&panicked);
    *listeners.device_between.lock().unwrap() = Some(Box::new(move || {
        panicking.store(true, std::sync::atomic::Ordering::SeqCst);
        panic!("a pass of a test that panics");
    }));
    tokio::time::advance(period).await;
    let deadline = Instant::now() + WAIT;
    while !panicked.load(std::sync::atomic::Ordering::SeqCst) {
        assert!(
            Instant::now() < deadline,
            "the pass did not run in {WAIT:?}"
        );
        tokio::task::yield_now().await;
    }
    tokio::time::advance(period).await;
    assert_eq!(next_pass(&mut passes).await, (tick(10), Vec::new()));
}
