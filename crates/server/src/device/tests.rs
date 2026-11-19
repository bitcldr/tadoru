//! Tests of the device of a listening socket. The binds take `lo` and `127.0.0.1`, which every
//! Linux host has, so they need no privilege on Linux 5.7 and later. The tests with a dummy or a
//! VRF device are in the binary, in a network namespace of their own
//! (`tadoru/src/listeners/device.rs`).

use std::io::Write as _;

use super::*;
use crate::handle::Buffers;

/// Set to `1` where the tests of a device must run, as in CI: a skip then fails.
#[cfg(target_os = "linux")]
const REQUIRE: &str = "TADORU_REQUIRE_DEVICE_TESTS";

fn entry(address: &str, device: Option<&str>) -> ListenEntry {
    ListenEntry::new(
        address.parse().unwrap(),
        device.map(|name| Device::new(name).unwrap()),
    )
}

/// Whether this kernel lets a process with no capability give a socket the device `lo`. Where it
/// refuses, as Linux 5.6 does, the test that asks skips, and fails where [`REQUIRE`] is set.
#[cfg(target_os = "linux")]
fn devices_bind(test: &str) -> bool {
    match probe_udp(&entry("127.0.0.1:0", Some("lo"))) {
        Ok(_) => true,
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            assert!(
                std::env::var_os(REQUIRE).is_none(),
                "{test}: {error}, and {REQUIRE} is set"
            );
            // Past the capture of the test harness, which takes `eprintln!` alone, so a run that
            // skips says so (review DG-P-007).
            let _ = writeln!(std::io::stderr(), "{test} skipped: {error}");
            false
        }
        Err(error) => panic!("{test}: a probe of lo failed: {error}"),
    }
}

/// Each bind of an entry with a device gives its sockets that device, which the handles read
/// back: two UDP workers of `listen`, which keep the device where the second binds the port that
/// the first got, a TCP listener, and the socket of a QUIC endpoint. Control: an entry with no
/// device binds sockets with none.
#[cfg(target_os = "linux")]
#[test]
fn each_bind_gives_its_sockets_the_device_of_the_entry() {
    if !devices_bind("each_bind_gives_its_sockets_the_device_of_the_entry") {
        return;
    }
    for (address, device) in [
        ("127.0.0.1:0", Some("lo")),
        ("[::1]:0", Some("lo")),
        ("127.0.0.1:0", None),
    ] {
        let entry = entry(address, device);
        let udp = crate::udp::bind_all_with(&entry, 2, Buffers::KERNEL).unwrap();
        assert_eq!(udp.handles().len(), 2);
        assert_ne!(udp.address().port(), 0);
        for handle in udp.handles() {
            assert_eq!(handle.device().unwrap().as_deref(), device, "{address}");
            assert_eq!(handle.address().unwrap(), udp.address(), "{address}");
        }
        let tcp = crate::tcp::bind_with(&entry, 16).unwrap();
        assert_eq!(
            tcp.handle().device().unwrap().as_deref(),
            device,
            "{address}"
        );
        let quic = crate::quic::bind_with(&entry, Buffers::KERNEL).unwrap();
        assert_eq!(
            quic.handle().device().unwrap().as_deref(),
            device,
            "{address}"
        );
    }
}

/// A device that does not exist refuses each bind and each probe, with words that name it and
/// keep the error of the kernel and its kind.
#[cfg(target_os = "linux")]
#[test]
fn a_device_that_does_not_exist_is_refused_by_name() {
    if !devices_bind("a_device_that_does_not_exist_is_refused_by_name") {
        return;
    }
    let kind = io::Error::from_raw_os_error(Errno::NODEV.raw_os_error()).kind();
    let absent = entry("127.0.0.1:0", Some("tdr-absent0"));
    let words =
        "no device named \"tdr-absent0\" exists on this host (No such device (os error 19))";
    let errors = [
        crate::udp::bind_all_with(&absent, 2, Buffers::KERNEL)
            .err()
            .unwrap(),
        crate::tcp::bind_with(&absent, 16).err().unwrap(),
        crate::quic::bind_with(&absent, Buffers::KERNEL)
            .err()
            .unwrap(),
        probe_udp(&absent).unwrap_err(),
        probe_tcp(&absent).unwrap_err(),
    ];
    for error in errors {
        assert_eq!(error.to_string(), words);
        assert_eq!(error.kind(), kind, "the kind of ENODEV");
    }
}

/// A probe binds a port of its own and gives it back: the address it answers binds again at
/// once over its transport, which a socket that the probe left open would refuse.
#[cfg(target_os = "linux")]
#[test]
fn a_probe_gives_back_the_port_that_it_bound() {
    if !devices_bind("a_probe_gives_back_the_port_that_it_bound") {
        return;
    }
    for device in [Some("lo"), None] {
        let probe = entry("127.0.0.1:53", device);
        let udp = probe_udp(&probe).unwrap();
        assert_eq!(udp.ip(), probe.address().ip());
        assert_ne!(udp.port(), 0, "{device:?}");
        assert_ne!(udp.port(), 53, "the probe touched the port of the entry");
        std::net::UdpSocket::bind(udp).expect("the probe over UDP left its socket open");

        let tcp = probe_tcp(&probe).unwrap();
        assert_ne!(tcp.port(), 0, "{device:?}");
        assert_ne!(tcp.port(), 53, "the probe touched the port of the entry");
        std::net::TcpListener::bind(tcp).expect("the probe over TCP left its socket open");
    }
}

/// An address with a scope and a device is refused before any bind, by every bind and by the
/// probes, because the scope would bind the socket to its own device in place of the one named.
#[test]
fn a_scope_and_a_device_are_refused_together() {
    let both = entry("[fe80::1%1]:0", Some("lo"));
    let words = "[fe80::1%1]:0@lo names the scope %1 and the device \"lo\". The scope of an \
                 address names a device too, so write one of them";
    let errors = [
        crate::udp::bind_all_with(&both, 2, Buffers::KERNEL)
            .err()
            .unwrap(),
        crate::tcp::bind_with(&both, 16).err().unwrap(),
        crate::quic::bind_with(&both, Buffers::KERNEL)
            .err()
            .unwrap(),
        probe_udp(&both).unwrap_err(),
        probe_tcp(&both).unwrap_err(),
    ];
    for error in errors {
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(error.to_string(), words);
    }
}

/// The words of `EPERM` keep the error and the release, name Linux 5.6 as one cause, and leave
/// the release out where it was not read. Every other refusal of the device keeps the error.
#[test]
fn the_words_of_a_refused_device_keep_the_error() {
    let device = Device::new("wg0").unwrap();
    let refused = io::Error::from_raw_os_error(Errno::PERM.raw_os_error());
    let with = device_refused(&refused, &device, Some("5.4.0-1".to_owned()));
    assert_eq!(
        with.to_string(),
        "the kernel refused to bind the socket to the device \"wg0\" (Operation not permitted \
         (os error 1)). One cause is Linux 5.6 or older, which lets only a process with \
         CAP_NET_RAW do it, and the packaged unit grants CAP_NET_BIND_SERVICE alone. A security \
         policy of the host can refuse it too. This kernel is 5.4.0-1"
    );
    assert_eq!(with.kind(), io::ErrorKind::PermissionDenied);
    let without = device_refused(&refused, &device, None);
    assert!(
        without
            .to_string()
            .ends_with("A security policy of the host can refuse it too"),
        "{without}"
    );

    let other = io::Error::from_raw_os_error(Errno::NOBUFS.raw_os_error());
    assert_eq!(
        device_refused(&other, &device, None).to_string(),
        format!("cannot bind the socket to the device \"wg0\" ({other})")
    );
}

/// An address that the routing table of the device does not hold, a link-local or loopback IPv6
/// address that the device does not hold, and a link-local address with no device and no scope,
/// get words that say so, with the error kept. Every other refusal of a bind is given back as it
/// is (review LD-A-002).
#[test]
fn the_words_of_a_refused_address_say_where_the_kernel_looked() {
    let unavailable = || io::Error::from_raw_os_error(Errno::ADDRNOTAVAIL.raw_os_error());
    let error = unavailable().to_string();
    let named = address_refused(unavailable(), &entry("10.20.0.1:853", Some("vrf-blue")));
    assert_eq!(
        named.to_string(),
        format!(
            "10.20.0.1 is not an address of this host in the routing table of the device \
             \"vrf-blue\", which is the table of its VRF where it has one ({error})"
        )
    );
    assert_eq!(named.kind(), unavailable().kind());
    assert_eq!(
        address_refused(unavailable(), &entry("10.20.0.1:853", None)).to_string(),
        error,
        "with no device the error of today"
    );
    for (address, ip) in [("[fe80::2]:53", "fe80::2"), ("[::1]:53", "::1")] {
        assert_eq!(
            address_refused(unavailable(), &entry(address, Some("eth0"))).to_string(),
            format!(
                "the device \"eth0\" does not hold {ip}, and a link-local or a loopback IPv6 \
                 address binds only on the device that holds it ({error})"
            ),
            "{address}"
        );
    }
    assert_eq!(
        address_refused(unavailable(), &entry("[2001:db8::2]:53", Some("eth0"))).to_string(),
        format!(
            "2001:db8::2 is not an address of this host in the routing table of the device \
             \"eth0\", which is the table of its VRF where it has one ({error})"
        ),
        "a global IPv6 address is looked for in the table"
    );

    let invalid = || io::Error::from_raw_os_error(Errno::INVAL.raw_os_error());
    let error = invalid().to_string();
    assert_eq!(
        address_refused(invalid(), &entry("[fe80::2]:53", None)).to_string(),
        format!(
            "fe80::2 is a link-local address, which binds only with a device or a scope ({error})"
        )
    );
    for kept in [
        entry("[fe80::2%3]:53", None),
        entry("[fe80::2]:53", Some("eth0")),
        entry("[2001:db8::2]:53", None),
    ] {
        assert_eq!(
            address_refused(invalid(), &kept).to_string(),
            error,
            "{kept}"
        );
    }
    let taken = io::Error::from_raw_os_error(Errno::ADDRINUSE.raw_os_error());
    let words = taken.to_string();
    assert_eq!(
        address_refused(taken, &entry("10.20.0.1:853", Some("eth0"))).to_string(),
        words
    );
}

/// The sockets of a listener on `lo` hold the device of that name: each of two UDP workers and a
/// TCP listener read `Same`, over IPv4 and over IPv6. Asked about another name, the same sockets
/// read the name of the device that they hold, with the index 1 of `lo`, which the kernel gives the
/// loopback device of each namespace. So the check compares the index of the socket and not the existence of a name.
/// A socket with no device cannot hold one, and the read says so.
#[cfg(target_os = "linux")]
#[test]
fn a_socket_reads_the_device_that_it_holds_against_its_entry() {
    if !devices_bind("a_socket_reads_the_device_that_it_holds_against_its_entry") {
        return;
    }
    let lo = Device::new("lo").unwrap();
    let absent = Device::new("tdr-none0").unwrap();
    let renamed = Held::Renamed {
        index: 1,
        name: String::from("lo"),
        named: None,
    };
    // IPv4 and IPv6: the read takes the socket option of either family (review DG-A-105).
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let on_lo = entry(address, Some("lo"));
        let udp = crate::udp::bind_all_with(&on_lo, 2, Buffers::KERNEL).unwrap();
        let tcp = crate::tcp::bind_with(&on_lo, 16).unwrap();
        let mut held = Vec::new();
        for handle in udp.handles() {
            held.push((handle.held(&lo).unwrap(), handle.held(&absent).unwrap()));
        }
        held.push((
            tcp.handle().held(&lo).unwrap(),
            tcp.handle().held(&absent).unwrap(),
        ));
        assert_eq!(held, vec![(Held::Same, renamed.clone()); 3], "{address}");
    }

    let none = crate::udp::bind_all_with(&entry("127.0.0.1:0", None), 1, Buffers::KERNEL).unwrap();
    let error = none.handles()[0].held(&lo).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{error}");
}
