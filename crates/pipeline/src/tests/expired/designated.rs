//! The designation of a node whose name a copy of a secondary holds. The build takes the address of
//! the name as the copy serves it, whatever its deadline, and the answer of `_dns.resolver.arpa`
//! reads the stop of the zone of the name at the clock of the query. So the answer follows the
//! deadline cell with no build, as the lookup of the name by the client does.

use super::*;

/// `home.arpa`, a primary that gives `dns.home.arpa` the plain address that [`context`] arrives on.
fn home() -> Arc<Zones> {
    zones_from(&[(
        "home-arpa",
        "home.arpa.",
        "$TTL 300\n@ IN SOA ns.home.arpa. admin.home.arpa. ( 7 3600 600 604800 300 )\n\
         @ IN NS ns.home.arpa.\nns IN A 192.0.2.9\ndns IN A 192.0.2.53\n",
    )])
}

/// A service over `zones` with the designation that the binary builds from them: DoT on 853 at
/// the one address that the local zones give `dns.home.arpa`. Panics where they give none.
fn designated_over(zones: Arc<Zones>) -> DnsService {
    let target = Name::from_text("dns.home.arpa").unwrap();
    let listening = designation::Listening {
        address: "192.0.2.53".parse().unwrap(),
        dot: vec![853],
        https: Vec::new(),
        doq: Vec::new(),
        http3: Vec::new(),
    };
    let [address] = designation::local_answer(&zones, &target)[..] else {
        panic!("one local address at the build");
    };
    let built = designation::Designation::new(&target, &[listening], "/").keeping(address);
    assert!(built.is_some(), "a set at the build");
    DnsService::new().built_with(Settings {
        designation: built,
        encrypted_recursion: everybody(),
        zones,
        ..settings()
    })
}

/// Whether the answer of `_dns.resolver.arpa` from `service` names the DoT record, and the code of
/// the lookup of `dns.home.arpa` for A.
async fn discovery(service: &DnsService) -> (bool, Rcode) {
    let records = answer_from(service, &query_for(DESIGNATION, RecordType::SVCB)).await;
    let named = records.rcode() == Rcode::NOERROR
        && records
            .answers
            .iter()
            .any(|record| matches!(record.rdata, RData::Svcb(_)));
    let lookup = query_for(b"\x03dns\x04home\x04arpa\x00", RecordType::A);
    (named, answer_from(service, &lookup).await.rcode())
}

/// A designation built while the copy serves, then asked past the cell, with no publish and no
/// build: the answer names no record, as the lookup of the name gets SERVFAIL. The cell moves
/// 1,000 s ahead, and the record is back. Break: drop the read of the stop at the clock of the
/// query in `designated`, and the answer past the cell names an address of an expired copy.
#[tokio::test]
async fn a_designation_built_before_the_deadline_names_nothing_past_it() {
    let (zones, cell) = recovered(&home(), "home.arpa");
    let service = designated_over(zones);
    assert_eq!(discovery(&service).await, (true, Rcode::NOERROR), "fresh");
    cell.set(SystemTime::now() - Duration::from_secs(60));
    assert_eq!(
        discovery(&service).await,
        (false, Rcode::SERVFAIL),
        "past the cell"
    );
    cell.set(SystemTime::now() + Duration::from_secs(LEFT));
    assert_eq!(
        discovery(&service).await,
        (true, Rcode::NOERROR),
        "the cell later"
    );
}

/// The reverse: a designation built while the cell is 60 s past. The build takes the address as
/// the copy serves it, and the answer names no record past the cell. The cell moves 1,000 s ahead
/// with no build, and the answer names the record. The published stop gives no designation at
/// the build. Breaks: drop the read of the stop at the clock of the query in `designated`, and the
/// first answer names the record. Read the stop at a clock of the build in `local_answer`, and
/// the build gives no designation.
#[tokio::test]
async fn a_designation_built_past_the_deadline_names_its_record_once_the_cell_moves_later() {
    let (set, cells) = stopped_as(&home(), &[expired("home.arpa")], Stop::Expired);
    let service = designated_over(Arc::new(set));
    assert_eq!(
        discovery(&service).await,
        (false, Rcode::SERVFAIL),
        "past the cell"
    );
    cells[0].set(SystemTime::now() + Duration::from_secs(LEFT));
    assert_eq!(
        discovery(&service).await,
        (true, Rcode::NOERROR),
        "the cell later"
    );
    let (published, _) = stopped_as(&home(), &[expired("home.arpa")], Stop::Published);
    let target = Name::from_text("dns.home.arpa").unwrap();
    assert!(designation::local_answer(&published, &target).is_empty());
}
