use dns_proto::Serial;
use resolver::look::{DsAnswer, DsTtl, ListedServer, ParentMissing};
use signer::KeyRole::{Csk, Ksk, Zsk};
use signer::RolloverState::{Active, Incoming};
use signer::{
    ClockSays, FIRST_DS_WAIT, FirstDs, FirstDsFacts, KeyMode, KeyRole, NewKeyAlgorithm,
    ParentServerSeen, RolloverState, SigningAlgorithm, WaitKind, Waited, Word, first_ds_key,
    judge_first_ds,
};
use zone::ZoneId;

use super::*;

// Only a build with debug assertions has the routes of a walk to loopback.
#[cfg(debug_assertions)]
mod real_parent;

const TEXT: &str = "\
$TTL 300
@ SOA ns1 admin 20 3600 600 86400 300
@ NS ns1
@ NS ns.other.test.
@ NS ns.sub
ns1 A 127.0.0.1
sub NS ns.sub
ns.sub AAAA 2001:db8::5
";

fn name(text: &str) -> Name<'static> {
    Name::from_text(text).unwrap()
}

fn version() -> Zone {
    let id = ZoneId::new("own").unwrap();
    Zone::read(id, name("example.test"), TEXT).unwrap()
}

fn ip(last: u8) -> IpAddr {
    IpAddr::from([192, 0, 2, last])
}

fn at(last: u8) -> SocketAddr {
    SocketAddr::new(ip(last), 53)
}

fn six(last: u16) -> SocketAddr {
    SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, last], 53))
}

fn says(from: u8, delegated: Delegated) -> ParentReply {
    ParentReply {
        address: ip(from),
        ds: DsAnswer::Absent,
        referred: None,
        delegated,
        has_spoken: true,
        ttl: DsTtl::default(),
        all_asked: true,
    }
}

fn refers(from: u8, names: &[&str], glue: &[(&str, u8)]) -> ParentReply {
    let names = names.iter().map(|text| name(text)).collect();
    let glue = glue.iter().map(|(text, last)| (name(text), ip(*last)));
    let glue = glue.collect();
    says(from, Delegated::Referral { names, glue })
}

/// The sources with `replies` of the whole parent, and nothing else.
fn sources<'a>(version: &'a Zone, replies: &'a [ParentReply]) -> ServerSources<'a> {
    ServerSources {
        parent: ParentSource::Asked {
            replies,
            naming: naming(&parent_of(Vec::new()), replies),
            is_ended: true,
        },
        version,
        notify: &[],
        history: &[],
        lost: false,
        family: Family::Enabled,
    }
}

/// `servers` as the addresses of the names, with nothing missing.
fn found(servers: &[&[u8]]) -> ZoneAddresses {
    let of_one = |of_one: &&[u8]| of_one.iter().map(|last| ip(*last)).collect();
    ZoneAddresses {
        servers: servers.iter().map(of_one).collect(),
        ..ZoneAddresses::default()
    }
}

fn names(count: usize, delegated: usize) -> ServerNames {
    let of = |at| NamedServer {
        name: name(&format!("ns{at}.test")),
        glue: Vec::new(),
        own: None,
    };
    ServerNames {
        names: (0..count).map(of).collect(),
        delegated,
    }
}

/// The names of each server of the parent and of the version in force, each once, with the glue of
/// each reply. A name inside the zone has the addresses that the version gives it, below a cut too.
/// Breaks: only the first reply counts. The version is not read. A name below a cut has none.
#[test]
fn each_source_gives_its_names() {
    let version = version();
    let replies = [
        refers(100, &["ns1.example.test"], &[("ns1.example.test", 1)]),
        refers(
            101,
            &["ns1.example.test", "old.test"],
            &[("ns1.example.test", 2)],
        ),
    ];
    let names = sources(&version, &replies).names();
    assert_eq!(names.delegated, 2);
    let rows: Vec<_> = (names.names.into_iter())
        .map(|one| (one.name.to_string(), one.glue, one.own))
        .collect();
    let local = IpAddr::from([127, 0, 0, 1]);
    let expected = [
        ("ns1.example.test.", vec![ip(1), ip(2)], Some(vec![local])),
        ("old.test.", vec![], None),
        ("ns.other.test.", vec![], None),
        ("ns.sub.example.test.", vec![], Some(vec![six(5).ip()])),
    ];
    let expected = expected.map(|(name, glue, own)| (String::from(name), glue, own));
    assert_eq!(rows[..2], expected[..2]);
    assert!(rows[2..].iter().all(|row| expected[2..].contains(row)));
    assert_eq!(rows.len(), 4);
}

/// The name is below one cut and its glue stands under another one, where the server of the parent
/// has a new address beside it.
/// Break: only the glue of the cut above the name counts.
#[test]
fn the_glue_under_another_cut_is_an_address_of_the_name() {
    let text = "\
$TTL 300
@ SOA ns1 admin 20 3600 600 86400 300
@ NS ns1
ns1 A 127.0.0.1
x NS ns.other.test.
y NS ns.x
ns.x A 192.0.2.7
";
    let id = ZoneId::new("own").unwrap();
    let version = Zone::read(id, name("example.test"), text).unwrap();
    let server = "ns.x.example.test";
    let replies = [refers(100, &[server], &[(server, 8)])];
    let names = sources(&version, &replies).names();
    let own = names.names.iter().find(|one| one.name == name(server));
    assert_eq!(own.unwrap().own, Some(vec![ip(7)]));
    assert_eq!(own.unwrap().glue, [ip(8)]);
}

/// Breaks: a NOTIFY target loses its port. A server that serves the parent too is left out. A server
/// that the version alone names goes to the history.
#[test]
fn the_list_joins_each_source() {
    let version = version();
    let target = SocketAddr::new(ip(1), 5353);
    let replies = [says(100, Delegated::ServesZone), refers(101, &["a"], &[])];
    let sources = ServerSources {
        notify: &[target],
        history: &[at(1), at(9)],
        ..sources(&version, &replies)
    };
    let list = sources.listed(&names(2, 1), &found(&[&[1], &[2]]));
    let expected = [
        (at(1), false),
        (at(2), false),
        (at(9), true),
        (at(100), false),
        (target, false),
    ];
    assert_eq!(list.servers, expected.into());
    assert_eq!(list.delegated, [at(1), at(100)].into());
    assert_eq!(
        (list.is_listed, list.is_ended, list.lost),
        (true, true, false)
    );
}

/// Each thing that a source cannot say makes the list not whole, and nothing else does.
/// Breaks: one of the rows is not read.
#[test]
fn what_a_source_cannot_say_makes_the_list_not_whole() {
    let version = version();
    let good = [refers(100, &["ns.test"], &[])];
    let one = found(&[&[1]]);
    let lacks = |why| ZoneAddresses {
        missing: vec![Missing {
            server: name("ns0.test"),
            address: None,
            why,
        }],
        ..one.clone()
    };
    let usual = || sources(&version, &good);
    let part = |naming, is_ended| ParentSource::Asked {
        replies: &good,
        naming,
        is_ended,
    };
    let mut cut = good.clone();
    cut[0].all_asked = false;
    let none = ParentSource::NoneByRule;
    let of_parent = |parent| ServerSources { parent, ..usual() };
    let lost = ServerSources {
        lost: true,
        ..usual()
    };
    let rows = [
        ("usual", usual(), &one, (true, true, false)),
        (
            "no parent by rule",
            of_parent(none),
            &one,
            (true, true, false),
        ),
        (
            "part of the parent",
            of_parent(part(Naming::Open, true)),
            &one,
            (false, true, false),
        ),
        (
            "a cut look",
            of_parent(part(Naming::Whole, false)),
            &one,
            (true, false, false),
        ),
        (
            "a server not asked",
            sources(&version, &cut),
            &one,
            (true, false, false),
        ),
        ("lost before", lost, &one, (false, true, false)),
        (
            "no lookup",
            usual(),
            &lacks(Unasked::Lookup),
            (false, true, false),
        ),
        (
            "a bound",
            usual(),
            &lacks(Unasked::OverBound),
            (true, false, true),
        ),
        (
            "no time",
            usual(),
            &lacks(Unasked::Spent),
            (true, false, true),
        ),
        (
            "another route",
            usual(),
            &lacks(Unasked::Elsewhere),
            (false, true, true),
        ),
    ];
    for (what, sources, found, expected) in rows {
        let list = sources.listed(&names(1, 1), found);
        assert_eq!(
            (list.is_listed, list.is_ended, list.lost),
            expected,
            "{what}"
        );
        assert_eq!(list.servers.len(), 1, "{what}");
        assert!(list.not_to_ask.is_empty(), "{what}");
    }
}

fn parent_lacks(server: &str, address: Option<IpAddr>, why: Unasked) -> ParentMissing {
    ParentMissing {
        server: name(server),
        address,
        why,
        is_above: false,
        has_answered: false,
    }
}

/// The servers `a.test`, at 192.0.2.100, and `b.test`, at 192.0.2.101, with `missing`.
fn parent_of(missing: Vec<ParentMissing>) -> ParentServers {
    let of = |(text, last)| ListedServer {
        name: name(text),
        delegated: true,
        at_apex: true,
        addresses: vec![ip(last)],
    };
    ParentServers {
        zone: name("test"),
        servers: [("a.test", 100), ("b.test", 101)].map(of).into(),
        missing,
    }
}

/// An address that this host cannot ask leaves nothing open where the same server said the same at
/// another one. A person can speak for a server that nobody here reached, and for no other gap.
/// Breaks: any server that gave a referral is enough. An answer of the zone above counts always. A
/// lookup that failed is one that nobody reached. A look with no referral is one for a person.
#[test]
fn a_server_of_the_parent_is_known_at_one_of_its_addresses() {
    let six = Some(six(1).ip());
    let both = [100, 101].map(|from| refers(from, &["ns.test"], &[]));
    let silent = |from| ParentReply {
        ds: DsAnswer::Silent,
        has_spoken: false,
        ..says(from, Delegated::Unknown)
    };
    let one_silent = [both[0].clone(), silent(101)];
    let above = |has_answered, why| ParentMissing {
        is_above: true,
        has_answered,
        ..parent_lacks("r.test", six, why)
    };
    let mut rows = vec![
        ("nothing lacks", &both[..], vec![], Naming::Whole),
        ("no reply", &[], vec![], Naming::Open),
        ("a silent server", &one_silent, vec![], Naming::Unreached),
        (
            "a silent address",
            &one_silent,
            vec![parent_lacks("b.test", Some(ip(101)), Unasked::NoReply)],
            Naming::Unreached,
        ),
    ];
    let none = [silent(100), silent(101)];
    rows.push(("no referral", &none, vec![], Naming::Open));
    let other = [both[0].clone(), says(101, Delegated::Unknown)];
    rows.push(("an answer with no referral", &other, vec![], Naming::Open));
    let denies = [both[0].clone(), says(101, Delegated::Denied)];
    rows.push(("a denial", &denies, vec![], Naming::Open));
    let denied = [says(100, Delegated::Denied), says(101, Delegated::Denied)];
    rows.push(("a denial of each", &denied, vec![], Naming::Open));
    // It said something, and nothing about the DS or the servers of the zone.
    let spoke = [
        both[0].clone(),
        ParentReply {
            has_spoken: true,
            ..silent(101)
        },
    ];
    rows.push(("an answer of no use", &spoke, vec![], Naming::Open));
    for why in [Unasked::Family, Unasked::NoRoute, Unasked::Unsendable] {
        let lacks = |server| vec![parent_lacks(server, six, why)];
        rows.extend([
            ("the same server", &both[..], lacks("a.test"), Naming::Whole),
            ("another server", &both, lacks("c.test"), Naming::Unreached),
            (
                "silent there",
                &one_silent,
                lacks("b.test"),
                Naming::Unreached,
            ),
            ("above", &both, vec![above(true, why)], Naming::Whole),
            (
                "not above",
                &both,
                vec![above(false, why)],
                Naming::Unreached,
            ),
        ]);
    }
    for why in [
        Unasked::Lookup,
        Unasked::NoAddress,
        Unasked::Elsewhere,
        Unasked::OverBound,
        Unasked::Spent,
        Unasked::NoApexSet,
        Unasked::Unclear,
        Unasked::Differs,
    ] {
        let lacks = vec![parent_lacks("a.test", six, why)];
        rows.push(("another gap", &both, lacks, Naming::Open));
        rows.push(("above", &both, vec![above(true, why)], Naming::Open));
    }
    for (what, replies, missing, expected) in rows {
        let parent = parent_of(missing);
        assert_eq!(naming(&parent, replies), expected, "{what} {parent:?}");
        // The look names who keeps the list open. A silent server of the list has its own reply for that.
        let named = !crate::evidence::unreached(&parent, replies).is_empty();
        let is_named = expected == Naming::Unreached && !parent.missing.is_empty();
        assert!(
            named == is_named || expected == Naming::Open,
            "{what} {parent:?}"
        );
    }
}

/// Only where nothing else lacks can a person fill the list by a word about the parent.
/// Break: a server that the store lost does not count.
#[test]
fn a_gap_of_the_parent_alone_is_told_apart() {
    let version = version();
    let good = [refers(100, &["ns.test"], &[])];
    let file = csk();
    for (naming, lost, expected) in [
        (Naming::Whole, false, (true, false)),
        (Naming::Unreached, false, (false, true)),
        (Naming::Unreached, true, (false, false)),
        (Naming::Open, false, (false, false)),
    ] {
        let sources = ServerSources {
            parent: ParentSource::Asked {
                replies: &good,
                naming,
                is_ended: true,
            },
            lost,
            ..sources(&version, &good)
        };
        let seen = (sources.listed(&names(1, 1), &found(&[&[1]]))).seen(Vec::new(), &file);
        let found = (seen.servers.is_listed, seen.lacks_parent_alone);
        assert_eq!(found, expected, "{naming:?} {lost}");
    }
}

/// A server that this host cannot ask is in the list with no answer, so the look holds each wait and a
/// person can speak for that one server.
/// Breaks: it is missing in the list. It makes the list not whole, which no person can fill.
#[test]
fn a_server_that_nobody_here_can_ask_is_silent() {
    let version = version();
    let good = [refers(100, &["ns0.test"], &[])];
    let v6 = [six(1)];
    let ipv4 = |notify, history| ServerSources {
        notify,
        history,
        family: Family::Disabled,
        ..sources(&version, &good)
    };
    let lacks = |why| ZoneAddresses {
        missing: vec![Missing {
            server: name("ns0.test"),
            address: Some(six(1).ip()),
            why,
        }],
        ..found(&[&[1]])
    };
    let file = csk();
    let own = keys(&file);
    for (what, sources, found) in [
        ("a target", ipv4(&v6, &[]), found(&[&[1]])),
        ("a history", ipv4(&[], &v6), found(&[&[1]])),
        ("a family", sources(&version, &good), lacks(Unasked::Family)),
        (
            "no query",
            sources(&version, &good),
            lacks(Unasked::Unsendable),
        ),
        (
            "no route",
            sources(&version, &good),
            lacks(Unasked::NoRoute),
        ),
    ] {
        let list = sources.listed(&names(1, 1), &found);
        assert!(list.servers().eq([at(1)]), "{what}");
        let seen = list.seen(vec![reply(&own, 20, &own)], &file);
        assert_eq!(words(&seen, &file), SILENT, "{what}");
        let word = |current: &[SocketAddr]| {
            let since = Serial::new(20);
            seen.servers.shows_keys(&file, since, current).word
        };
        assert_eq!(word(&[at(1)]), Word::Silent, "{what}");
        assert_eq!(word(&v6), Word::Confirms, "{what}");
    }
}

/// A person can speak for a server that says nothing at all, and for no other one.
/// Breaks: only the answers that count are read. A server with no route or a closed port is one that
/// said something.
#[test]
fn a_person_speaks_only_for_a_server_that_said_nothing() {
    let file = csk();
    for (heard, keys, is_filled) in [
        (Heard::NoReply, KeysReply::Missing, true),
        (Heard::Refused, KeysReply::Missing, true),
        (Heard::NoRoute, KeysReply::Missing, true),
        (Heard::Closed, KeysReply::Missing, true),
        (Heard::Other, KeysReply::Missing, false),
        // Such as an SOA with no signature, and no reply to the DNSKEY question.
        (Heard::Authority, KeysReply::Missing, false),
        (Heard::Authority, KeysReply::Unjudged, false),
    ] {
        let one = ServerReply {
            heard,
            soa: [None, None],
            keys: keys.clone(),
            denial: None,
            ..reply(&[], 20, &[])
        };
        let seen = list(false).seen(vec![one], &file);
        assert_eq!(words(&seen, &file), SILENT, "{heard:?}");
        let since = Serial::new(20);
        let word = seen.servers.shows_keys(&file, since, &[at(1)]).word;
        assert_eq!(word == Word::Confirms, is_filled, "{heard:?} {keys:?}");
        assert_ne!(word, Word::OldAgain, "{heard:?}");
    }
}

/// What a name of the version alone lacks makes the list not whole, and the history of the parent
/// lacks nothing. So the operator can correct the version, and the next look counts.
/// Break: each missing name counts as one of the parent.
#[test]
fn a_name_of_the_version_alone_loses_nothing() {
    let version = version();
    let good = [refers(100, &["ns0.test"], &[])];
    for why in [Unasked::OverBound, Unasked::Spent, Unasked::Elsewhere] {
        let missing = |server: &str| ZoneAddresses {
            missing: vec![Missing {
                server: name(server),
                address: None,
                why,
            }],
            ..found(&[&[1], &[]])
        };
        for (server, lost) in [("ns0.test", true), ("ns1.test", false)] {
            let list = sources(&version, &good).listed(&names(2, 1), &missing(server));
            assert!(!(list.is_listed && list.is_ended), "{server} {why:?}");
            assert_eq!(list.lost, lost, "{server} {why:?}");
        }
    }
}

/// The bound leaves out the history first, which loses nothing that the store does not have. A server
/// of the parent above it is lost.
/// Breaks: the history takes a place of the others. A server that the parent names is not lost.
#[test]
fn the_bound_leaves_out_the_history_first() {
    let version = version();
    let good = [refers(200, &["ns.test"], &[])];
    let all: Vec<u8> = (1..=64).collect();
    let mut servers: Vec<&[u8]> = all.chunks(8).collect();
    let sources = ServerSources {
        history: &[at(150)],
        ..sources(&version, &good)
    };
    let full = sources.listed(&names(8, 8), &found(&servers));
    assert_eq!(
        (full.servers.len(), full.is_ended, full.lost),
        (64, false, false)
    );
    assert!(!full.servers.contains_key(&at(150)));

    let serves = [says(200, Delegated::ServesZone)];
    servers.truncate(8);
    let over = super::tests::sources(&version, &serves).listed(&names(8, 0), &found(&servers));
    assert_eq!(
        (over.servers.len(), over.is_ended, over.lost),
        (64, false, true)
    );
}

/// An address of the parent that the family setting leaves out goes to the history: a resolver can ask
/// it. An address that no resolver asks does not.
/// Breaks: only what is asked goes there. Each missing address goes there.
#[test]
fn an_address_of_another_family_goes_to_the_history() {
    let version = version();
    let good = [refers(100, &["ns.test"], &[])];
    let lacks = |server: &str, address: SocketAddr, why| Missing {
        server: name(server),
        address: Some(address.ip()),
        why,
    };
    let found = ZoneAddresses {
        missing: vec![
            lacks("ns0.test", six(1), Unasked::Family),
            lacks("ns0.test", six(2), Unasked::Unsendable),
            lacks("ns1.test", six(3), Unasked::Family),
        ],
        ..found(&[&[1], &[2]])
    };
    let list = sources(&version, &good).listed(&names(2, 1), &found);
    assert_eq!(list.delegated, [at(1), six(1)].into());
    assert_eq!(list.not_to_ask, [six(1), six(2), six(3)].into());
}

fn file(mode: KeyMode, keys: &[(KeyRole, RolloverState)]) -> KeyFile {
    let algorithm = NewKeyAlgorithm::Ed25519;
    let key = |(role, state): &(KeyRole, RolloverState)| {
        StoredKey::generate(algorithm, *role, *state).unwrap()
    };
    let keys = keys.iter().map(key).collect();
    let apex = name("example.test");
    KeyFile::new(1, &apex, SigningAlgorithm::Ed25519, mode, keys).unwrap()
}

fn csk() -> KeyFile {
    file(KeyMode::Csk, &[(Csk, Active)])
}

fn keys(file: &KeyFile) -> Vec<Dnskey<'static>> {
    let keys = file.keys().iter().map(|key| key.key().dnskey().clone());
    keys.collect()
}

fn by<T>(what: T, keys: &[Dnskey<'static>], ended: bool) -> SignedBy<T> {
    SignedBy {
        what,
        keys: keys.to_vec(),
        ended,
    }
}

/// The last reply of a server at `serial` with the DNSKEY set `set`, where `signers` signed each set.
fn reply(set: &[Dnskey<'static>], serial: u32, signers: &[Dnskey<'static>]) -> ServerReply {
    let soa = Some(by(Serial::new(serial), signers, true));
    ServerReply {
        server: at(1),
        heard: Heard::Authority,
        all_asked: true,
        clock: true,
        last: true,
        soa: [soa.clone(), soa],
        keys: KeysReply::Set(by(set.to_vec(), signers, true)),
        denial: Some(by((), signers, true)),
    }
}

fn list(only_history: bool) -> ServerList {
    ServerList {
        servers: [(at(1), only_history)].into(),
        is_listed: true,
        is_ended: true,
        ..ServerList::default()
    }
}

/// The words for the DNSKEY set and for the rest at the serial 20.
fn words(seen: &ZoneSeen, file: &KeyFile) -> (Word, Word) {
    let since = Serial::new(20);
    let keys = seen.servers.shows_keys(file, since, &[]);
    let rest = seen.servers.shows_signatures(file, since, &[]);
    (keys.word, rest.word)
}

const CONFIRMS: (Word, Word) = (Word::Confirms, Word::Confirms);
const SILENT: (Word, Word) = (Word::Silent, Word::Silent);

/// Breaks: a clock that is not confirmed, a server that was not asked, a look that was cut or a server
/// with no reply confirms. A list that is not whole does.
#[test]
fn only_a_whole_look_confirms() {
    let file = csk();
    let own = keys(&file);
    let good = || reply(&own, 20, &own);
    let seen = list(false).seen(vec![good()], &file);
    assert_eq!(words(&seen, &file), CONFIRMS);
    assert!(seen.without_key.is_empty());

    let edits: [fn(&mut ServerReply); 3] = [
        |reply| reply.clock = false,
        |reply| reply.all_asked = false,
        |reply| reply.last = false,
    ];
    for edit in edits {
        let mut reply = good();
        edit(&mut reply);
        let seen = list(false).seen(vec![reply.clone()], &file);
        assert_eq!(words(&seen, &file), SILENT, "{reply:?}");
    }
    let seen = list(false).seen(vec![], &file);
    assert_eq!(seen.servers.servers, [(at(1), ZoneAnswers::default())]);
    assert_eq!(seen.not_ended, [at(1)]);
    assert_eq!(words(&seen, &file), SILENT);
    let parts: [fn(&mut ServerList); 2] =
        [|list| list.is_listed = false, |list| list.is_ended = false];
    for part in parts {
        let mut list = list(false);
        part(&mut list);
        assert_eq!(words(&list.seen(vec![good()], &file), &file), SILENT);
    }
}

/// The time ended before each question to a server had its tries. A person stated that the server is
/// current, and that counts only where nothing more can come.
/// Break: a question that did not go out counts as one with no answer.
#[test]
fn a_question_that_did_not_go_out_confirms_nothing_of_a_current_server() {
    let file = csk();
    let word = |all_asked| {
        let silent = ServerReply {
            all_asked,
            heard: Heard::NoReply,
            soa: [None, None],
            keys: KeysReply::Missing,
            denial: None,
            ..reply(&[], 20, &[])
        };
        let seen = list(false).seen(vec![silent], &file);
        let since = Serial::new(20);
        let current = [at(1)];
        [
            seen.servers.shows_keys(&file, since, &current).word,
            seen.servers.shows_signatures(&file, since, &current).word,
        ]
    };
    assert_eq!(word(false), [Word::Silent; 2]);
    assert_eq!(word(true), [Word::Confirms; 2]);
}

/// The clock was not confirmed for a server that the history alone names, and then it was. The
/// server goes, and the look still confirms nothing.
/// Break: only the clock of a server that stays counts.
#[test]
fn the_clock_of_a_server_that_goes_counts() {
    let file = csk();
    let own = keys(&file);
    let list = ServerList {
        servers: [(at(1), false), (at(2), true)].into(),
        ..list(false)
    };
    for (clock, expected) in [(true, CONFIRMS), (false, SILENT)] {
        let gone = ServerReply {
            server: at(2),
            heard: Heard::NoReply,
            clock,
            soa: [None, None],
            keys: KeysReply::Missing,
            denial: None,
            ..reply(&[], 20, &[])
        };
        let seen = list.seen(vec![reply(&own, 20, &own), gone], &file);
        assert_eq!(seen.servers.servers.len(), 1);
        assert_eq!(words(&seen, &file), expected, "{clock}");
    }
}

/// A server that the history alone names is gone where it says nothing or refuses. Each other server
/// stays, and so does one that gives another reply, that was not asked, or whose port is closed.
/// Breaks: SERVFAIL counts as gone. A server that another source names goes too.
#[test]
fn a_server_of_the_history_goes_where_it_is_silent() {
    let file = csk();
    for (heard, is_gone) in [
        (Heard::NoReply, true),
        (Heard::Refused, true),
        (Heard::Other, false),
        (Heard::NotAsked, false),
        (Heard::NoRoute, false),
        (Heard::Closed, false),
    ] {
        let silent = ServerReply {
            heard,
            soa: [None, None],
            keys: KeysReply::Missing,
            denial: None,
            ..reply(&[], 20, &[])
        };
        let seen = |only_history| list(only_history).seen(vec![silent.clone()], &file);
        assert_eq!(seen(true).servers.servers.is_empty(), is_gone, "{heard:?}");
        assert_eq!(seen(false).servers.servers.len(), 1, "{heard:?}");
        if !is_gone {
            assert_eq!(words(&seen(true), &file), SILENT, "{heard:?}");
        }
    }
}

/// The parent names a server at an address that no question goes to, and the history has it from the
/// time when the zone named it. It says nothing, and it is not gone.
/// Break: a server of the history goes, whoever names it now.
#[test]
fn a_server_that_the_parent_names_does_not_go_with_the_history() {
    let file = csk();
    let own = keys(&file);
    let version = version();
    let good = [refers(100, &["ns0.test"], &[])];
    let local = [SocketAddr::from(([169, 254, 0, 1], 53))];
    let found = ZoneAddresses {
        missing: vec![Missing {
            server: name("ns0.test"),
            address: Some(local[0].ip()),
            why: Unasked::Unsendable,
        }],
        ..found(&[&[1]])
    };
    let sources = ServerSources {
        history: &local,
        ..sources(&version, &good)
    };
    let list = sources.listed(&names(1, 1), &found);
    let silent = ServerReply {
        server: local[0],
        heard: Heard::NoReply,
        soa: [None, None],
        keys: KeysReply::Missing,
        denial: None,
        ..reply(&[], 20, &[])
    };
    let seen = list.seen(vec![reply(&own, 20, &own), silent], &file);
    assert_eq!(words(&seen, &file), SILENT);
}

/// The last reply of a look that failed in between has nothing, and the earlier ones count. Only the
/// last one knows whether each question went out.
/// Breaks: only the last reply counts. The first one says that a question did not go out.
#[test]
fn each_reply_of_a_server_counts() {
    let (file, other) = (csk(), csk());
    let empty = |last, keys| ServerReply {
        heard: Heard::NotAsked,
        all_asked: false,
        last,
        soa: [None, None],
        keys,
        denial: None,
        ..reply(&[], 20, &[])
    };
    let last = || empty(true, KeysReply::Missing);
    let seen = list(false).seen(vec![empty(false, KeysReply::NoSet), last()], &file);
    assert_eq!(seen.without_key, [at(1)]);

    let (own, old) = (keys(&file), keys(&other));
    let both = [own[0].clone(), old[0].clone()];
    let mut early = reply(&own, 19, &both);
    early.last = false;
    let seen = list(false).seen(vec![early.clone(), last()], &file);
    let answers = &seen.servers.servers[0].1;
    assert!(answers.denial_signed_by.is_some() && answers.soa[1].is_some());
    assert_eq!(words(&seen, &file), (Word::OldAgain, Word::OldAgain));

    let usual = reply(&own, 20, &own);
    let early = ServerReply {
        heard: Heard::NotAsked,
        all_asked: false,
        last: false,
        ..usual.clone()
    };
    let seen = list(false).seen(vec![early, usual], &file);
    assert_eq!(words(&seen, &file), CONFIRMS);
}

/// A scan that did not end confirms nothing. Its signers count where one of them must not sign, and
/// a short list of good signers reads as silence and never as an old signer.
/// Breaks: the end is not read. A short list goes on. An old signer is dropped with it.
#[test]
fn a_scan_that_did_not_end_gives_only_what_is_old() {
    let roles = [(Ksk, Active), (Ksk, Incoming), (Zsk, Active)];
    let file = file(KeyMode::KskZsk, &roles);
    let all = keys(&file);
    let [ksk, new, zsk] = [0, 1, 2].map(|at| all[at].clone());
    let other = keys(&csk());
    let ksks = [ksk.clone(), new];
    let usual = || ServerReply {
        keys: KeysReply::Set(by(all.clone(), &ksks, true)),
        ..reply(&all, 20, std::slice::from_ref(&zsk))
    };
    let word = |reply: ServerReply| words(&list(false).seen(vec![reply], &file), &file);
    assert_eq!(word(usual()), CONFIRMS);

    let with_keys = |set: &[Dnskey<'static>], by_keys: &[Dnskey<'static>]| ServerReply {
        keys: KeysReply::Set(by(set.to_vec(), by_keys, false)),
        ..usual()
    };
    let stranger = [ksk.clone(), other[0].clone()];
    let rows = [
        ("one of two", with_keys(&all, &ksks[..1]), Word::Silent),
        ("nobody", with_keys(&all, &[]), Word::Silent),
        ("a stranger too", with_keys(&all, &stranger), Word::OldAgain),
        ("a stranger alone", with_keys(&all, &other), Word::Silent),
        ("another set", with_keys(&ksks, &ksks[..1]), Word::OldAgain),
        (
            "another set by a stranger",
            with_keys(&other, &other),
            Word::Silent,
        ),
    ];
    for (what, reply, expected) in rows {
        assert_eq!(word(reply).0, expected, "{what}");
    }

    let with_rest = |by_keys: &[Dnskey<'static>], serial| {
        let soa = Some(by(Serial::new(serial), by_keys, false));
        ServerReply {
            soa: [soa.clone(), soa],
            denial: Some(by((), by_keys, false)),
            ..usual()
        }
    };
    let good = std::slice::from_ref(&zsk);
    let rows = [
        ("the good one", with_rest(good, 20), Word::Silent),
        (
            "an old one too",
            with_rest(&[zsk.clone(), ksk], 20),
            Word::OldAgain,
        ),
        ("a stranger alone", with_rest(&other, 19), Word::Silent),
        ("an old serial", with_rest(good, 19), Word::OldAgain),
    ];
    for (what, reply, expected) in rows {
        assert_eq!(word(reply).1, expected, "{what}");
    }
}

/// One scan that did not end is enough, where each other set of the same server confirms.
/// Break: the end of one of the sets is not read.
#[test]
fn each_scan_alone_has_to_end() {
    let file = csk();
    let own = keys(&file);
    let edits: [fn(&mut ServerReply); 4] = [
        |reply| reply.soa[0].as_mut().unwrap().ended = false,
        |reply| reply.soa[1].as_mut().unwrap().ended = false,
        |reply| reply.denial.as_mut().unwrap().ended = false,
        |reply| {
            if let KeysReply::Set(set) = &mut reply.keys {
                set.ended = false;
            }
        },
    ];
    for edit in edits {
        let mut cut = reply(&own, 20, &own);
        edit(&mut cut);
        let seen = list(false).seen(vec![cut.clone()], &file);
        assert_eq!(words(&seen, &file), SILENT, "{cut:?}");
    }
}

/// The judgment of the first DS where the one server of the zone gives `keys`.
fn first_ds(file: &KeyFile, keys: KeysReply, is_ready: bool) -> FirstDs {
    let own = self::keys(file);
    let reply = ServerReply {
        keys,
        ..reply(&own, 20, &own)
    };
    let parent = SeenServers {
        is_listed: true,
        is_ended: true,
        servers: vec![(at(100), ParentServerSeen::Absent)],
    };
    let facts = FirstDsFacts {
        file,
        ready: is_ready.then(|| first_ds_key(file).unwrap()),
        goal: None,
        running: None,
        serving: Serial::new(20),
    };
    judge_first_ds(&facts, &list(false).seen(vec![reply], file), &parent).unwrap()
}

/// The wait for the first DS is over, and a server comes back with an unsigned copy or with one that an
/// older key signed. The state goes back, and in a wait the whole time begins again.
/// Break: the set of other keys reads as silence.
#[test]
fn a_server_with_an_older_copy_takes_the_first_ds_back() {
    let file = csk();
    let judged = |keys, is_ready| first_ds(&file, keys, is_ready);
    for old in [KeysReply::NoSet, KeysReply::Foreign] {
        let FirstDs::GoesBack(wait) = judged(old.clone(), true) else {
            panic!("{old:?}")
        };
        assert_eq!(wait.word(), Word::OldAgain);
        let FirstDs::Waits(wait) = judged(old.clone(), false) else {
            panic!("{old:?}")
        };
        assert_eq!(wait.word(), Word::OldAgain, "{old:?}");
    }
    assert_eq!(judged(KeysReply::Missing, true), FirstDs::Stands);
}

/// A server has the KSK in another DNSKEY set, and the scan ended before it tried the signature of the
/// KSK. That does not say that the signature is missing, so the state stays ready. A set without the
/// KSK takes it back.
/// Break: the list of a scan that did not end goes on as it is.
#[test]
fn a_signature_that_was_not_tried_does_not_take_the_first_ds_back() {
    let file = file(KeyMode::KskZsk, &[(Ksk, Active), (Zsk, Active)]);
    let [ksk, zsk] = [0, 1].map(|at| keys(&file)[at].clone());
    let other = keys(&csk())[0].clone();
    let cut = |set: [&Dnskey<'static>; 3]| {
        let set = set.map(Clone::clone);
        KeysReply::Set(by(set.to_vec(), std::slice::from_ref(&zsk), false))
    };
    let with_key = cut([&ksk, &zsk, &other]);
    assert_eq!(first_ds(&file, with_key.clone(), true), FirstDs::Stands);
    let FirstDs::Waits(wait) = first_ds(&file, with_key, false) else {
        panic!("a wait")
    };
    assert_eq!(wait.word(), Word::OldAgain);
    let without_key = first_ds(&file, cut([&zsk, &other, &other]), true);
    assert!(matches!(without_key, FirstDs::GoesBack(_)));
}

/// A server gave a DNSKEY set that nobody judged, and nothing else. A server that gave nothing at all
/// leaves the look whole.
/// Break: such a set reads as no reply.
#[test]
fn a_key_set_that_nobody_judged_leaves_the_look_open() {
    let file = csk();
    for (keys, is_ended) in [(KeysReply::Unjudged, false), (KeysReply::Missing, true)] {
        let one = ServerReply {
            soa: [None, None],
            keys: keys.clone(),
            denial: None,
            ..reply(&[], 20, &[])
        };
        let seen = list(false).seen(vec![one], &file);
        assert_eq!(seen.servers.is_ended, is_ended, "{keys:?}");
        assert_eq!(words(&seen, &file), SILENT, "{keys:?}");
    }
}

/// With no DNSKEY set of the server, nobody tried the keys that only it has. So its other sets confirm
/// nothing, and an old serial or an old signer in them still counts.
/// Break: the other sets count as tried in full.
#[test]
fn with_no_key_set_the_other_sets_confirm_nothing() {
    let file = csk();
    let own = keys(&file);
    for missing in [KeysReply::Missing, KeysReply::NoSet, KeysReply::Foreign] {
        let with = |serial| ServerReply {
            keys: missing.clone(),
            ..reply(&own, serial, &own)
        };
        let seen = list(false).seen(vec![with(20)], &file);
        assert!(!seen.servers.is_ended);
        assert_eq!(words(&seen, &file), SILENT);
        let seen = list(false).seen(vec![with(19)], &file);
        assert_eq!(words(&seen, &file), (Word::OldAgain, Word::OldAgain));
    }
}

/// A name of local use has no parent to ask, so its own servers are the whole list, and the first wait
/// ends where each of them shows the key. A name that the public tree does not delegate has a parent
/// that names no server for it, so its list is never whole and its wait never ends.
/// Breaks: a parent that nobody asks keeps the first DS of a private zone back for ever. A parent with
/// no referral counts as none.
#[test]
fn the_first_wait_of_a_private_zone_ends_with_no_parent() {
    let file = csk();
    let own = keys(&file);
    let version = version();
    let undelegated = [says(100, Delegated::Unknown)];
    let nobody = ServerSources {
        parent: ParentSource::NoneByRule,
        ..sources(&version, &[])
    };
    let ends = |sources: &ServerSources<'_>| {
        let list = sources.listed(&names(1, 0), &found(&[&[1]]));
        let seen = list.seen(vec![reply(&own, 20, &own)], &file);
        let facts = FirstDsFacts {
            file: &file,
            ready: None,
            running: None,
            serving: Serial::new(20),
            goal: None,
        };
        let parent = SeenServers {
            is_listed: false,
            is_ended: false,
            servers: Vec::new(),
        };
        let FirstDs::Waits(wait) = judge_first_ds(&facts, &seen, &parent).unwrap() else {
            panic!("a wait")
        };
        wait.ends(&Waited {
            kind: WaitKind::Dnskey,
            about: wait.about(),
            length: FIRST_DS_WAIT,
            proved: FIRST_DS_WAIT,
            clock: ClockSays::MayEnd,
        })
    };
    assert_eq!(ends(&nobody), Some(first_ds_key(&file).unwrap()));
    assert_eq!(ends(&sources(&version, &undelegated)), None);
}
