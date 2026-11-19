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
    eprintln!("{test} skipped: {why}");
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
        let ip = tool("ip");
        let inside = |args: &[&str]| {
            let mut all = vec!["-t", pid.as_str(), "-n", ip.as_str()];
            all.extend_from_slice(args);
            run("nsenter", &all).unwrap();
        };
        run("ip", &["link", "set", "tdr-vb", "netns", &pid]).unwrap();
        inside(&["addr", "add", "10.9.0.2/24", "dev", "tdr-vb"]);
        inside(&["link", "set", "tdr-vb", "up"]);
        inside(&["link", "set", "lo", "up"]);
        let namespace = std::fs::File::open(format!("/proc/{pid}/ns/net")).unwrap();
        Self {
            _process: process,
            namespace,
        }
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
