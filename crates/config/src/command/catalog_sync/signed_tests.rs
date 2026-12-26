//! A signed copy and a secondary catalog zone, through a started server: a zone that turned into a
//! catalog with such a copy plans nothing, and no load and no check keeps it alive. Then the role
//! that a try had, against the role in force. Each test names its planted break.

use dns_proto::Serial;
use tadoru_core::UnixSeconds;
use zone::ZoneId;
use zone::catalog::{Broken, CATALOG_RECORDS, Reason};
use zone::copy::{Copy, CopyOver};
use zone::fixtures::{CopyChain, signed_copy};

use super::channel_tests::{ask_now, load_over_at, pin, with_parent};
use super::fixture::{
    CATALOG_META, Server, WEEK, at, catalog_copy, catalog_id, copy_of, member_copy, name,
};
use super::tests::{
    BEFORE_RESET, ONE, TWO, adds, ended, id_of, list, meta_path, other_copy, other_id,
    other_synced, ready, refusal, rows, stop, unloaded,
};
use super::{PlanRead, SyncEnded, Unplanned};
use crate::command::Payload;
use crate::command::copies::{
    CheckAsk, CheckRefused, CopyLoaded, CopyTransfer, LoadRefused, served_zone,
};

/// The copy of the zone of `plain` that its primary signs, with one chain of NSEC.
fn signed(plain: &Copy) -> Copy {
    let zone = plain.zone();
    let records = signed_copy(zone, &[CopyChain::Nsec], 1);
    Copy::whole_signed(zone.id().clone(), zone.apex().clone(), records).unwrap()
}

/// The revision that makes zone `id`, `catalog.test` or `x.test`, of the kind `kind` with the
/// primary `primary` and `lines`.
fn turned(server: &Server, id: &ZoneId, kind: &str, primary: &str, lines: &str) {
    let content = CATALOG_META
        .replace("secondary_catalog", kind)
        .replace("192.0.2.53", primary)
        .replace(
            "catalog.test",
            if *id == other_id() {
                "x.test"
            } else {
                "catalog.test"
            },
        );
    // An ordinary secondary has no names of members.
    let content: String = content
        .lines()
        .filter(|line| kind == "secondary_catalog" || !line.starts_with("member_names"))
        .map(|line| format!("{line}\n"))
        .collect();
    server
        .revise(Payload::ReplaceFile {
            path: meta_path(id),
            content: format!("{content}{lines}"),
        })
        .unwrap();
}

/// The catalog made of a secondary with the signed copy of `plain`, over `over`.
fn turned_with(server: &Server, plain: &Copy, over: CopyOver) {
    let (primary, lines) = match over {
        CopyOver::Tcp => ("192.0.2.53", String::new()),
        _ => (
            "tls://192.0.2.53",
            format!("primary_pins = [\"{}\"]\n", pin(1)),
        ),
    };
    turned(server, &catalog_id(), "secondary", primary, &lines);
    let loaded = load_over_at(
        server,
        &catalog_id(),
        signed(plain),
        over,
        CopyTransfer::Whole,
    );
    assert!(
        matches!(loaded, Ok(CopyLoaded::Served { .. })),
        "{loaded:?}"
    );
    turned(server, &catalog_id(), "secondary_catalog", primary, &lines);
}

/// What a refusal has to leave: the file of the copy and of its check, the row of the witness, the
/// deadline, and the serial, the content and the stop of the zone.
#[derive(Debug, PartialEq)]
struct Facts {
    files: [Option<Vec<u8>>; 2],
    row: Option<state::WitnessRow>,
    deadline: std::time::SystemTime,
    zone: (u32, zone::ContentDigest, Option<String>),
}

fn facts(server: &Server) -> Facts {
    let (id, root) = (catalog_id(), &server.manager().roots.state.path);
    let snapshot = server.live.snapshot();
    let zone = served_zone(&snapshot, &id).unwrap();
    let key = zone.apex().wire().to_ascii_lowercase();
    let held = server.manager().zones().held_copy(&id).unwrap();
    let rows = state::testing::witness(root)
        .unwrap()
        .read_all()
        .unwrap()
        .rows;
    Facts {
        files: [
            zone_store::secondary_copies::path(root, &id),
            zone_store::secondary_copies::checked_path(root, &id),
        ]
        .map(|path| std::fs::read(path).ok()),
        row: rows.into_iter().find(|row| row.apex == key),
        deadline: held.deadline().at(),
        zone: (
            zone.soa().serial.value(),
            zone.digest(),
            zone.stopped().map(String::from),
        ),
    }
}

/// A check of the copy of the catalog at `serial`, by a try whose zone is a catalog where `catalog`
/// says so.
fn check(server: &Server, serial: u32, catalog: bool) -> Result<(), LoadRefused> {
    let now = server.now();
    let ask = CheckAsk {
        serial: Serial::new(serial),
        from: super::fixture::primary(),
        at: at(now),
        ask: crate::command::copies::CopyAsk {
            catalog,
            ..ask_now(server, &catalog_id())
        },
        zonemd: settings::zones::ZonemdPolicy::Verify,
    };
    let checked = server
        .manager()
        .zones()
        .checked_asked(&catalog_id(), &ask, || UnixSeconds::new(now));
    match checked {
        Ok(_) => Ok(()),
        Err(CheckRefused::Refused(refused)) => Err(refused),
        Err(other) => panic!("{other:?}"),
    }
}

/// A load of `copy` by `transfer`, by a try whose zone is a catalog where `catalog` says so.
fn load(
    server: &Server,
    copy: Copy,
    transfer: CopyTransfer,
    catalog: bool,
) -> Result<CopyLoaded, LoadRefused> {
    let now = server.now();
    let mut load = server.copy_load(&catalog_id(), copy, now);
    load.transfer = transfer;
    let ask = crate::command::copies::CopyAsk {
        catalog,
        ..with_parent(ask_now(server, &catalog_id()))
    };
    server
        .manager()
        .zones()
        .load_copy_asked(load, &ask, UnixSeconds::new(now))
        .map(|committed| committed.done().clone())
}

fn differences() -> CopyTransfer {
    CopyTransfer::Incremental {
        owners: vec![name("catalog.test")],
    }
}

/// The plan says that the copy is signed, and a sync writes no row.
fn broken(server: &Server) {
    let said = Unplanned::Broken(Broken::Signed {
        apex: name("catalog.test"),
    });
    assert_eq!(server.plan(), PlanRead::Unplanned(said.clone()));
    let count = rows(server);
    assert_eq!(ended(server.sync_try(None, 1)), SyncEnded::Unplanned(said));
    assert_eq!(rows(server), count);
}

/// A secondary with a signed copy turns into a catalog zone: the state is `broken` with that reason
/// and no other, also over TLS where the copy has no proof of its channel, and with more records
/// than a catalog can have. No serial check and no load of a signed copy or of differences moves
/// anything, and each says why. A whole transfer with no signature at a later serial ends the
/// state. Breaks: `read_catalog` with no question, or behind the key, the channel or the bound, and
/// a commit that does not ask for the signed form.
#[test]
fn a_zone_that_turns_into_a_catalog_with_a_signed_copy_is_broken() {
    let mut large =
        String::from("$TTL 0\n@ IN SOA invalid. invalid. 1 3600 600 604800 0\n@ IN NS invalid.\n");
    for at in 0..=CATALOG_RECORDS {
        large.push_str(&format!(
            "e{} IN A 10.0.{}.{}\n",
            at / 1_000,
            at / 256,
            at % 256
        ));
    }
    let large = copy_of(catalog_id(), name("catalog.test"), &large);
    let cases = [
        (catalog_copy(1, &[ONE]), CopyOver::Tcp),
        (catalog_copy(1, &[ONE]), CopyOver::Tls),
        (large, CopyOver::Tcp),
    ];
    for (plain, over) in cases {
        let server = Server::new("");
        turned_with(&server, &plain, over);
        if over == CopyOver::Tls {
            // Another pin, so the copy has no proof of the channel in force.
            let lines = format!("primary_pins = [\"{}\"]\n", pin(2));
            let tls = "tls://192.0.2.53";
            turned(&server, &catalog_id(), "secondary_catalog", tls, &lines);
        }
        broken(&server);
        if over == CopyOver::Tls {
            continue;
        }
        let before = facts(&server);
        let refused = |refused: Result<(), LoadRefused>, what: &str| {
            assert!(
                matches!(refused, Err(LoadRefused::SignedCatalog)),
                "{what}: {refused:?}"
            );
            assert_eq!(facts(&server), before, "{what}");
        };
        let (next, plain) = (signed(&catalog_copy(2, &[ONE])), catalog_copy(2, &[ONE]));
        let load = |copy: &Copy, transfer| load(&server, copy.clone(), transfer, true).map(|_| ());
        refused(load(&next, CopyTransfer::Whole), "a signed copy");
        refused(
            load(&next, differences()),
            "the differences of a signed copy",
        );
        refused(
            load(&plain, differences()),
            "the differences to no signature",
        );
        refused(check(&server, 1, true), "a check");
        broken(&server);
        load(&plain, CopyTransfer::Whole).unwrap();
        assert_eq!(adds(&ready(server.plan())), [id_of(ONE)]);
        assert!(check(&server, 2, true).is_ok());
    }
}

/// One start reads a signed copy of a catalog zone and one of its member: the member serves with its
/// signatures, and the catalog has no copy, its file is aside, and the member stays. Breaks: a start
/// that reads the catalog as a secondary, or the member as a catalog.
#[test]
fn a_start_serves_the_signed_copy_of_a_member_and_not_of_its_catalog() {
    let mut server = Server::new("");
    list(&server, 1, &[ONE]);
    server.synced();
    let member = id_of(ONE);
    let copy = signed(&member_copy(&member, ONE.1, 3));
    let loaded = load_over_at(&server, &member, copy, CopyOver::Tcp, CopyTransfer::Whole);
    assert!(
        matches!(loaded, Ok(CopyLoaded::Served { .. })),
        "{loaded:?}"
    );
    server.leave_copy(&catalog_id(), &signed(&catalog_copy(2, &[ONE])));
    server.restart();

    let served = server.served(&member).unwrap();
    assert_eq!(served.stopped(), None);
    assert_eq!(served.soa().serial.value(), 3);
    assert!(served.signed().is_some());
    assert_eq!(stop(&server, &catalog_id()), unloaded());
    assert!(!server.copy_file(&catalog_id()) && server.copy_file(&member));
    let root = &server.manager().roots.state.path;
    assert!(zone_store::secondary_copies::damaged_path(root, &catalog_id()).exists());
    assert!(server.meta(&member).is_some());
}

/// The signed copy of a catalog that ran out is expired, and not broken, as each copy that ran out.
/// The control reads before the deadline.
#[test]
fn a_signed_copy_that_ran_out_is_expired() {
    let server = Server::new("");
    turned_with(&server, &catalog_copy(1, &[ONE]), CopyOver::Tcp);
    broken(&server);
    let late = server.now() + 2 * WEEK;
    let plan = server
        .manager()
        .zones()
        .catalog_plan(&catalog_id(), 0, UnixSeconds::new(late))
        .unwrap();
    assert_eq!(plan, PlanRead::Unplanned(Unplanned::Expired));
}

/// A try that started before the kind of its zone changed loads nothing and moves no deadline, in
/// both directions. The refusal names the kind also where the copy is a signed one. The control is
/// the same call by a try of the role in force. Breaks: a commit of a load, or of a check, that
/// does not compare the role.
#[test]
fn a_try_of_the_other_kind_changes_nothing() {
    for catalog in [false, true] {
        let server = Server::new("");
        if !catalog {
            turned(&server, &catalog_id(), "secondary", "192.0.2.53", "");
        }
        load(
            &server,
            catalog_copy(1, &[ONE]),
            CopyTransfer::Whole,
            catalog,
        )
        .unwrap();
        let before = facts(&server);
        for copy in [catalog_copy(2, &[ONE]), signed(&catalog_copy(2, &[ONE]))] {
            for transfer in [CopyTransfer::Whole, differences()] {
                let refused = load(&server, copy.clone(), transfer, !catalog);
                assert!(matches!(refused, Err(LoadRefused::Role)), "{refused:?}");
            }
        }
        let refused = check(&server, 1, !catalog);
        assert!(matches!(refused, Err(LoadRefused::Role)), "{refused:?}");
        assert_eq!(facts(&server), before, "{catalog}");
        assert!(check(&server, 1, catalog).is_ok());
        assert_ne!(facts(&server).deadline, before.deadline);
        let next = catalog_copy(2, &[ONE]);
        assert!(load(&server, next, CopyTransfer::Whole, catalog).is_ok());
    }
}

/// The records of the zone with no signature, at the serial of the signed copy, are other records at
/// one serial: a load is refused, as for each zone. The first copy under a new `primary_key` is the
/// one exception, and the serial that was served goes into the quarantine.
#[test]
fn an_unsigned_copy_at_the_serial_of_the_signed_one_needs_a_new_key() {
    let server = Server::new("");
    turned_with(&server, &catalog_copy(5, &[ONE]), CopyOver::Tcp);
    let same = catalog_copy(5, &[ONE]);
    let refused = load(&server, same.clone(), CopyTransfer::Whole, true);
    assert!(
        matches!(refused, Err(LoadRefused::SameSerial { serial }) if serial.value() == 5),
        "{refused:?}"
    );
    let key = "primary_key = \"k.test\"\n";
    turned(
        &server,
        &catalog_id(),
        "secondary_catalog",
        "192.0.2.53",
        key,
    );
    server.load_keyed(&catalog_id(), same, "k.test").unwrap();
    assert_eq!(adds(&ready(server.plan())), [id_of(ONE)]);
    let apex = name("catalog.test").wire().to_ascii_lowercase();
    let store = state::testing::witness(&server.manager().roots.state.path).unwrap();
    let rows = store.read_all().unwrap();
    let old = rows.quarantine.iter().find(|row| row.apex == apex).unwrap();
    assert!(format!("{:?}", old.old).contains('5'), "{:?}", old.old);
}

/// A `coo` from a catalog with a signed copy is unchecked, so the member stays where it is. The
/// control is the same `coo` in a copy with no signature. Break: `read_catalog` with no question.
#[test]
fn a_coo_of_a_signed_catalog_moves_nothing() {
    // The file of the member as a sync of `x.test` writes it.
    let member = {
        let server = Server::new("");
        other_synced(&server);
        server.meta(&id_of(ONE)).unwrap()
    };
    let server = Server::new("");
    let file = |id: &ZoneId, content: String| Payload::CreateFile {
        path: meta_path(id),
        content,
    };
    let x = CATALOG_META.replace("catalog.test", "x.test");
    server.revise(file(&other_id(), x)).unwrap();
    turned(&server, &other_id(), "secondary", "192.0.2.53", "");
    let over = CopyOver::Tcp;
    let copy = signed(&other_copy(6, true));
    load_over_at(&server, &other_id(), copy, over, CopyTransfer::Whole).unwrap();
    turned(&server, &other_id(), "secondary_catalog", "192.0.2.53", "");
    server.revise(file(&id_of(ONE), member)).unwrap();

    list(&server, 1, &[ONE, TWO]);
    let planned = ready(server.plan());
    assert!(
        matches!(refusal(&planned, ONE.1), Some(Reason::Clash { .. })),
        "{planned:?}"
    );
    assert!(planned.change().is_empty(), "{planned:?}");
    server.load(&other_id(), other_copy(7, true)).unwrap();
    assert_eq!(ready(server.plan()).change().len(), 1);
}

/// A sync that removes a member at a held name, and a member that a catalog zone of this server
/// lists, moves the row of that catalog zone beside the held name. No sync takes the decision that
/// this needs. The refusal names the held zone, its name and the catalog zone, and says the step.
/// After that step the next sync applies whole.
/// Break: the refusal names no zone, or it says of a held zone that it is signed.
#[test]
fn a_refused_sync_beside_a_held_name_says_the_way_out() {
    let mut server = Server::new("");
    let local = ZoneId::new("local").unwrap();
    server
        .revise(Payload::CreateFile {
            path: meta_path(&local),
            content: String::from("name = \"local.invalid\"\nkind = \"catalog\"\n"),
        })
        .unwrap();
    list(&server, 1, &[ONE, TWO]);
    server.synced();
    let member = |text: String| Payload::ReplaceFile {
        path: meta_path(&id_of(ONE)),
        content: text,
    };
    let plain = server.meta(&id_of(ONE)).unwrap();
    let listed = format!("catalog = \"local\"\n{plain}");
    server.revise(member(listed)).unwrap();
    crate::command::signing::guard::tests::hold(&server.dir, "two.partner.example");
    server.restart();
    list(&server, 2, &[BEFORE_RESET]);
    let refused = server.sync_try(None, 1).unwrap_err().to_string();
    for words in [
        format!("zone {} at two.partner.example", id_of(TWO)),
        String::from("the catalog zone local of this server"),
        String::from("Take the key catalog out"),
    ] {
        assert!(refused.contains(&words), "{refused}");
    }
    assert!(!refused.contains("is signed"), "{refused}");
    assert!(server.meta(&id_of(ONE)).is_some());
    server.revise(member(plain)).unwrap();
    server.synced();
    assert!(server.meta(&id_of(ONE)).is_none());
    assert!(server.meta(&id_of(TWO)).is_none());
    assert!(server.meta(&id_of(BEFORE_RESET)).is_some());
}

/// The member `low.one.partner.example` at the label `m3`, below the member `ONE`.
const LOW: super::fixture::Listed<'static> = ("m3", "low.one.partner.example", &[]);

/// A primary zone of the operator, `id` at `apex`.
fn primary(server: &Server, id: &str, apex: &str) {
    let records = "$TTL 300\n@ IN SOA ns.example. admin.example. ( 1 3600 600 604800 300 )\n\
                   @ IN NS ns.example.\n";
    let file = |name: &str, content: String| Payload::CreateFile {
        path: format!("zones/{id}/{name}").into(),
        content,
    };
    let meta = format!("name = \"{apex}\"\nkind = \"primary\"\n");
    let files = vec![
        file("zone.toml", meta),
        file("records.zone", String::from(records)),
    ];
    server.revise(Payload::Batch(files)).unwrap();
}

/// A sync that brings a zone below a held one which does not fit it applies whole, also where the zone
/// between the two goes, and where the held name is one of a member. A refusal would hold back each
/// other member.
/// Break: a sync is asked as a save is.
#[test]
fn a_misfit_below_a_held_name_refuses_no_sync() {
    for goes in [true, false] {
        let mut server = Server::new("");
        let held = if goes {
            list(&server, 1, &[ONE, TWO]);
            server.synced();
            // The zone below a member that goes, and the one above that member.
            for (id, apex) in [("above", "partner.example"), ("low", LOW.1)] {
                primary(&server, id, apex);
            }
            "partner.example"
        } else {
            list(&server, 1, &[ONE]);
            server.synced();
            super::tests::load_member(&server, ONE, 5);
            ONE.1
        };
        crate::command::signing::guard::tests::hold(&server.dir, held);
        server.restart();
        match goes {
            true => list(&server, 2, &[BEFORE_RESET]),
            false => list(&server, 2, &[ONE, LOW, BEFORE_RESET]),
        }
        server.synced();
        assert_eq!(server.meta(&id_of(ONE)).is_none(), goes);
        assert_eq!(server.meta(&id_of(LOW)).is_some(), !goes);
        assert!(server.meta(&id_of(BEFORE_RESET)).is_some());
    }
}

/// A member below a held zone that is no member is refused alone, and each other member applies.
/// Break: the plan takes a member below a zone of the operator.
#[test]
fn a_member_below_a_held_zone_is_refused_alone() {
    let mut server = Server::new("");
    primary(&server, "above", ONE.1);
    crate::command::signing::guard::tests::hold(&server.dir, ONE.1);
    server.restart();
    list(&server, 1, &[LOW, BEFORE_RESET]);
    let zone = ZoneId::new("above").unwrap();
    let planned = ready(server.plan());
    assert_eq!(refusal(&planned, LOW.1), Some(Reason::BelowZone { zone }));
    server.synced();
    assert!(server.meta(&id_of(LOW)).is_none());
    assert!(server.meta(&id_of(BEFORE_RESET)).is_some());
}
