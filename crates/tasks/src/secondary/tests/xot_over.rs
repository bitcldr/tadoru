//! The transport of a copy that a try loads: the header of `secondary.zone` and the stamp of the
//! book name the transport of the entry that the try chose, across a restart, and a plain try
//! writes no line. Two entries of two protocols at one address and port each name their own. On
//! the real clock, as quinn needs.

use std::net::Ipv4Addr;

use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use zone::copy::{CopyHeader, CopyOver, StoredOver};

use super::xot::*;
use super::*;

/// The header of the copy of `copy.test` on the disk.
fn header(running: &Running) -> CopyHeader {
    let text = std::fs::read_to_string(running.copy_file("copy.test")).unwrap();
    CopyHeader::read(&text).unwrap()
}

/// The transport of the stamp that the book holds for `copy.test`.
fn held_over(running: &Running) -> StoredOver {
    let held = running.manager.zones().held_copy(&zone_id("copy.test"));
    held.expect("the applier holds a copy").stamp().over()
}

/// One port of `ip` with TCP carried to `tls` and UDP carried to `quic`, so an entry of TLS and an
/// entry of QUIC share one address and one port.
struct Front {
    address: SocketAddr,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for Front {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl Front {
    async fn start(ip: Ipv4Addr, tls: SocketAddr, quic: SocketAddr) -> Self {
        // The port of a new TCP listener can be taken over UDP, so a few tries, each only past a
        // port in use. Any other failure, or the last try, fails the test.
        let mut tries = 0..64;
        let (tcp, outer) = loop {
            let tcp = TcpListener::bind((ip, 0)).await.unwrap();
            let port = tcp.local_addr().unwrap().port();
            match UdpSocket::bind((ip, port)).await {
                Ok(udp) => break (tcp, Arc::new(udp)),
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
                    assert!(
                        tries.next().is_some(),
                        "no free port for TCP and UDP: {error}"
                    );
                }
                Err(error) => panic!("the UDP socket of port {port}: {error}"),
            }
        };
        let address = tcp.local_addr().unwrap();
        let carry = tokio::spawn(async move {
            while let Ok((mut client, _)) = tcp.accept().await {
                tokio::spawn(async move {
                    if let Ok(mut target) = TcpStream::connect(tls).await {
                        let _ = tokio::io::copy_bidirectional(&mut client, &mut target).await;
                    }
                });
            }
        });
        let inner = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        inner.connect(quic).await.unwrap();
        let client = Arc::new(std::sync::Mutex::new(None));
        let up = {
            let (outer, inner, client) =
                (Arc::clone(&outer), Arc::clone(&inner), Arc::clone(&client));
            tokio::spawn(async move {
                let mut buffer = vec![0u8; 65_536];
                while let Ok((read, from)) = outer.recv_from(&mut buffer).await {
                    *client.lock().unwrap() = Some(from);
                    let _ = inner.send(&buffer[..read]).await;
                }
            })
        };
        let down = tokio::spawn(async move {
            let mut buffer = vec![0u8; 65_536];
            while let Ok(read) = inner.recv(&mut buffer).await {
                let to = *client.lock().unwrap();
                if let Some(to) = to {
                    let _ = outer.send_to(&buffer[..read], to).await;
                }
            }
        });
        Self {
            address,
            tasks: vec![carry, up, down],
        }
    }

    /// The entry of `scheme` for this port, by `name` and the address.
    fn entry(&self, scheme: &str, name: &str) -> String {
        format!(
            "{scheme}://{name}:{} ({})",
            self.address.port(),
            self.address.ip()
        )
    }
}

/// A try over TLS, and one over QUIC, loads a copy whose header and stamp name its transport,
/// and a start over the copy reads it back. Breaks: `tcp` passed to the stage of the load; a start
/// that takes `tcp`.
#[tokio::test]
async fn a_load_over_tls_or_quic_names_its_transport_across_a_restart() {
    let source = source(10).await;
    for over in [CopyOver::Tls, CopyOver::Quic] {
        let (authority, clients) = trusted();
        let tls = TlsPrimary::start(ip(2), &source, dot(&authority)).await;
        let quic = QuicPrimary::start(ip(3), &source, dot(&authority)).await;
        let (entry, address) = match over {
            CopyOver::Tls => (tls.entry(), tls.relay.address),
            _ => (quic.entry(), quic.relay.address),
        };
        let running = started_xot(&[("copy.test", encrypted(&[entry], ""))], clients);
        running.tries_end(1, Duration::from_secs(60)).await;
        let (outcome, _, detail, _) = running.last("copy.test");
        assert_eq!(outcome, CopyOutcome::Loaded, "{detail}");
        let header = header(&running);
        assert_eq!(
            (header.from(), header.over()),
            (address, StoredOver::Known(over))
        );
        assert_eq!(held_over(&running), StoredOver::Known(over));
        let line = format!("\n;over={}\n", over.word());
        let text = std::fs::read_to_string(running.copy_file("copy.test")).unwrap();
        assert!(text.contains(&line), "{text}");
        let running = running.restarted().await;
        assert_eq!(held_over(&running), StoredOver::Known(over), "a restart");
    }
}

/// A plain try loads a copy with no line of the transport, and its stamp names `tcp`. Break:
/// the line written for every load.
#[tokio::test(start_paused = true)]
async fn a_plain_load_writes_no_line_of_the_transport() {
    let (_primary, running) = one(TIMERS).await;
    running.tries_end(1, Duration::from_secs(60)).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Loaded, "{detail}");
    let text = std::fs::read_to_string(running.copy_file("copy.test")).unwrap();
    assert!(!text.contains(";over="), "{text}");
    assert_eq!(header(&running).over(), StoredOver::Known(CopyOver::Tcp));
    assert_eq!(held_over(&running), StoredOver::Known(CopyOver::Tcp));
}

/// Two entries at one address and port, one of TLS and one of QUIC. The first names a host
/// that the certificate does not hold, so it fails, and the second loads. The header and the stamp
/// name the protocol of the second entry, in both orders, with the shared address as the primary.
/// Breaks: the protocol of the first entry whose address is the primary (the first order reads
/// `tls`); the protocol read from the link after it went back.
#[tokio::test]
async fn two_entries_at_one_port_each_name_their_own_transport() {
    let source = source(10).await;
    for (first, second, over) in [
        ("tls", "quic", CopyOver::Quic),
        ("quic", "tls", CopyOver::Tls),
    ] {
        let (authority, clients) = trusted();
        let tls = TlsPrimary::start(ip(2), &source, dot(&authority)).await;
        let quic = QuicPrimary::start(ip(3), &source, dot(&authority)).await;
        let front = Front::start(ip(9), tls.fake.address, quic.relay.address).await;
        let entries = [front.entry(first, "other.test"), front.entry(second, NAME)];
        let running = started_xot(&[("copy.test", encrypted(&entries, ""))], clients);
        running.tries_end(1, Duration::from_secs(60)).await;
        let (outcome, _, detail, _) = running.last("copy.test");
        assert_eq!(
            outcome,
            CopyOutcome::Loaded,
            "{first} then {second}: {detail}"
        );
        assert!(detail.contains("before it"), "{detail}");
        let header = header(&running);
        assert_eq!(
            (header.from(), header.over()),
            (front.address, StoredOver::Known(over)),
            "{first} then {second}"
        );
        assert_eq!(held_over(&running), StoredOver::Known(over));
    }
}

/// A primary that answers REFUSED to every query of `catalog.test`, so a try of that zone ends at
/// once. A primary that does not answer holds a try for three sends of 2 seconds each.
async fn refuses() -> Primary {
    let served = Served {
        refused: true,
        ..Served::at(1)
    };
    Primary::new(&[("catalog.test", served)]).await
}

/// A member of a secondary catalog zone whose `[member]` writes a TLS list asks that list over
/// TLS: the refresh task loads its copy over TLS, the header names the transport, and no octet
/// that the member sent shows its name in clear. The member's own file writes no primaries, and
/// the catalog asks for its own copy over plain DNS, from a primary that refuses. Break: the
/// channel of a member read from its own file, which asks the TLS address over plain DNS.
#[tokio::test]
async fn a_member_of_a_tls_table_loads_over_tls() {
    let source = source(10).await;
    let refuses = refuses().await;
    let (authority, clients) = trusted();
    let tls = TlsPrimary::start(ip(2), &source, dot(&authority)).await;
    let catalog = format!(
        "name = \"catalog.test\"\nkind = \"secondary_catalog\"\nprimaries = [\"{}\"]\n\
         member_names = [\"copy.test\"]\nmin_retry = 3600\nmax_retry = 3600\n\
         [member]\nprimaries = [\"{}\"]\n",
        refuses.address,
        tls.entry()
    );
    let member = String::from(
        "name = \"copy.test\"\nkind = \"secondary\"\nmember_of = \"catalog-test\"\n\
         member_label = \"xcagvnti\"\n",
    );
    let running = started_xot(&[("catalog.test", catalog), ("copy.test", member)], clients);
    running.tries_end(2, Duration::from_secs(60)).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Loaded, "{detail}");
    assert_eq!(header(&running).over(), StoredOver::Known(CopyOver::Tls));
    let accepted = tls.relay.accepted();
    assert!(!accepted.is_empty());
    for connection in accepted {
        assert!(!shows(&connection.octets(), "copy.test"));
    }
}

/// A member asks with the pins of the table of its primaries in force, `[member]` or its profile.
/// With a pin of another key, its try fails on the pin and loads nothing. A revision that rotates
/// the pins of that table to the pin of the leaf of the primary starts a try at once, which loads
/// the copy over TLS. The member's own file stays as the catalog wrote it, with no `primaries`.
/// Break: the channel of a member kept from an older revision, which asks with the old pins.
#[tokio::test]
async fn a_member_asks_with_the_rotated_pins_of_its_table() {
    let refuses = refuses().await;
    for profile in [false, true] {
        let source = source(10).await;
        let (authority, clients) = trusted();
        let leaf = authority.issue(&[NAME]);
        let setup = resolver::testing::xot::Setup::dot(leaf.certified());
        let tls = TlsPrimary::start(ip(4), &source, setup).await;
        let list = |pin: dns_proto::KeyPin| {
            format!(
                "primaries = [\"{}\"]\nprimary_pins = [\"{pin}\"]\n",
                tls.entry()
            )
        };
        let catalog = |pin: dns_proto::KeyPin| {
            let head = format!(
                "name = \"catalog.test\"\nkind = \"secondary_catalog\"\n\
                 primaries = [\"{}\"]\nmember_names = [\"copy.test\"]\n\
                 min_retry = 3600\nmax_retry = 3600\n",
                refuses.address
            );
            let slow = "min_retry = 3600\nmax_retry = 3600\n";
            match profile {
                false => format!("{head}[member]\n{}{slow}", list(pin)),
                // `[member]` gives the same primary with a pin that the profile replaces.
                true => format!(
                    "{head}[member]\n{}{slow}[[group]]\nname = \"fast\"\n{}",
                    list(dns_proto::KeyPin::new([8; 32])),
                    list(pin)
                ),
            }
        };
        let member = format!(
            "name = \"copy.test\"\nkind = \"secondary\"\nmember_of = \"catalog-test\"\n\
             member_label = \"xcagvnti\"\n{}",
            match profile {
                true => "member_groups = [\"fast\"]\n",
                false => "",
            }
        );
        let other = dns_proto::KeyPin::new([9; 32]);
        let running = started_xot(
            &[
                ("catalog.test", catalog(other)),
                ("copy.test", member.clone()),
            ],
            clients,
        );
        running.tries_end(2, Duration::from_secs(60)).await;
        let (outcome, _, detail, _) = running.last("copy.test");
        assert_ne!(outcome, CopyOutcome::Loaded, "{profile}: {detail}");
        assert!(detail.contains("tls-pin"), "{profile}: {detail}");
        running.revise(
            "rotate",
            Payload::ReplaceFile {
                path: meta_path("catalog.test"),
                content: catalog(leaf.pin()),
            },
        );
        running.tries_end(3, Duration::from_secs(60)).await;
        let (outcome, _, detail, _) = running.last("copy.test");
        assert_eq!(outcome, CopyOutcome::Loaded, "{profile}: {detail}");
        assert_eq!(header(&running).over(), StoredOver::Known(CopyOver::Tls));
        let generations = running.manager.generations();
        let files = generations
            .files(generations.current().unwrap().unwrap())
            .unwrap();
        let own = &files[&meta_path("copy.test")].0;
        assert_eq!(String::from_utf8_lossy(own), member, "{profile}");
    }
}
