//! The proof of the copy of a secondary catalog zone whose own primaries are TLS or QUIC, through a
//! started server: only a whole transfer over the channel in force, in this run, proves the copy,
//! and the catalog plans nothing until one loads. A load of differences keeps the proof of a proven
//! base. A start, and each change of the channel, needs a new whole transfer. Each test names its
//! planted break.

use std::net::SocketAddr;

use dns_proto::Serial;
use tadoru_core::UnixSeconds;
use zone::ZoneId;
use zone::copy::{Copy, CopyMark, CopyOver};
use zone_store::secondary_copies::Checked;

use super::fixture::{Server, WEEK, at, catalog_copy, catalog_id, name, primary};
use super::tests::{ONE, TWO, adds, ended, id_of, list, meta_path, ready, rows};
use super::{PlanRead, SyncEnded, Unplanned};
use crate::command::Payload;
use crate::command::copies::{
    AskHolds, CheckAsk, CheckRefused, CopyAsk, CopyLoaded, CopyTransfer, LoadRefused, ParentWord,
};

/// The primary of the catalog over TLS, on the port of DNS over TLS.
pub(super) fn tls_primary() -> SocketAddr {
    "192.0.2.53:853".parse().unwrap()
}

/// A pin of the tests, in padded standard base64 of 32 octets.
pub(super) fn pin(fill: u8) -> String {
    dns_proto::KeyPin::new([fill; 32]).to_string()
}

/// The revision that gives the catalog the own primary `primary` and the lines `lines`.
fn catalog_with(server: &Server, primary: &str, lines: &str) {
    server
        .revise(Payload::ReplaceFile {
            path: meta_path(&catalog_id()),
            content: format!(
                "name = \"catalog.test\"\nkind = \"secondary_catalog\"\nprimaries = \
                 [\"{primary}\"]\n{lines}member_names = [\"partner.example\", \"example.com\"]\n"
            ),
        })
        .unwrap();
}

/// The revision that gives the catalog the primary over TLS with the pin of `fill`.
fn pinned(server: &Server, fill: u8) {
    catalog_with(
        server,
        "tls://192.0.2.53",
        &format!("primary_pins = [\"{}\"]\n", pin(fill)),
    );
}

/// The ask of a try of the zone `id` that signs nothing, with the turns of the book now.
pub(super) fn ask_now(server: &Server, id: &ZoneId) -> CopyAsk {
    let snapshot = server.live.snapshot();
    let book = server
        .manager()
        .zones()
        .secondary_book(&snapshot, id, snapshot.encrypted_secondaries.get(id))
        .unwrap();
    CopyAsk {
        parent: None,
        expire: None,
        generation: book.generation,
        holds: Box::new(|| AskHolds::Holds),
        key: None,
        key_turn: book.key_turn,
        channel_turn: book.channel_turn,
        catalog: server.is_catalog(id),
    }
}

/// `ask` with a word of the parent that stands, which the load of a signed copy needs.
pub(super) fn with_parent(ask: CopyAsk) -> CopyAsk {
    let word = ParentWord {
        stands: Box::new(|| true),
        authenticated: false,
    };
    CopyAsk {
        parent: Some(word),
        ..ask
    }
}

/// Load `copy` of the catalog by `transfer` over `over`, as a try asks it, staged with `over` in
/// its header as the refresh task stages it. A copy over TCP comes from port 53, else from port
/// 853.
fn load_over(
    server: &Server,
    copy: Copy,
    over: CopyOver,
    transfer: CopyTransfer,
) -> Result<CopyLoaded, LoadRefused> {
    load_over_at(server, &catalog_id(), copy, over, transfer)
}

/// [`load_over`] for the zone `id`.
pub(super) fn load_over_at(
    server: &Server,
    id: &ZoneId,
    copy: Copy,
    over: CopyOver,
    transfer: CopyTransfer,
) -> Result<CopyLoaded, LoadRefused> {
    let id = id.clone();
    let now = server.now();
    let from = match over {
        CopyOver::Tcp => primary(),
        _ => tls_primary(),
    };
    let mut load = server.copy_load(&id, copy.clone(), now);
    load.staged = zone_store::secondary_copies::stage_keyed(
        &server.manager().roots.state.path,
        &id,
        &copy,
        from,
        at(now),
        at(now + WEEK),
        CopyMark::Off,
        None,
        over,
    )
    .unwrap();
    load.from = from;
    load.transfer = transfer;
    let ask = with_parent(ask_now(server, &id));
    server
        .manager()
        .zones()
        .load_copy_asked(load, &ask, UnixSeconds::new(now))
        .map(|committed| committed.done().clone())
}

/// A whole transfer over TLS of the catalog at `serial` that lists `members`.
fn whole_tls(
    server: &Server,
    serial: u32,
    members: &[super::fixture::Listed<'_>],
) -> Result<CopyLoaded, LoadRefused> {
    load_over(
        server,
        catalog_copy(serial, members),
        CopyOver::Tls,
        CopyTransfer::Whole,
    )
}

/// Differences over `over` that bring the catalog to `serial` with `members`.
fn ixfr(
    server: &Server,
    serial: u32,
    members: &[super::fixture::Listed<'_>],
    over: CopyOver,
) -> Result<CopyLoaded, LoadRefused> {
    let differences = CopyTransfer::Incremental {
        owners: vec![name("m2.zones.catalog.test")],
    };
    load_over(server, catalog_copy(serial, members), over, differences)
}

/// A check over TLS of the copy that the catalog holds at `serial`, as the refresh task asks it.
fn check_tls(server: &Server, serial: u32) -> Result<(), CheckRefused> {
    let now = server.now();
    let ask = CheckAsk {
        serial: Serial::new(serial),
        from: tls_primary(),
        at: at(now),
        ask: ask_now(server, &catalog_id()),
        zonemd: settings::zones::ZonemdPolicy::Verify,
    };
    server
        .manager()
        .zones()
        .checked_asked(&catalog_id(), &ask, || UnixSeconds::new(now))
        .map(|_| ())
}

/// The deadline of the copy that the catalog holds.
fn deadline(server: &Server) -> std::time::SystemTime {
    server
        .manager()
        .zones()
        .held_copy(&catalog_id())
        .unwrap()
        .deadline()
        .at()
}

/// The plan reads `Unencrypted`, and a sync writes no row and makes no member.
fn unencrypted(server: &Server) {
    assert_eq!(server.plan(), PlanRead::Unplanned(Unplanned::Unencrypted));
    let count = rows(server);
    assert_eq!(
        ended(server.sync_try(None, 1)),
        SyncEnded::Unplanned(Unplanned::Unencrypted)
    );
    assert_eq!(rows(server), count, "an unproven catalog wrote a row");
}

/// A catalog with a copy over TCP moves to pinned TLS: it plans nothing, differences over TLS are
/// refused, and a check moves no deadline, as the refresh task asks it and with no ask. A whole
/// transfer over TLS at the same serial with the same records ends `Current`, proves the copy, and
/// the next plan reads. Breaks: the proof from the transport of the stamp, `read_catalog` with no
/// check of the channel, and the check of the channel on the path of an ask alone.
#[test]
fn a_catalog_that_moves_to_tls_plans_after_a_whole_transfer() {
    let server = Server::new("");
    list(&server, 1, &[ONE]);
    assert_eq!(adds(&ready(server.plan())), [id_of(ONE)]);
    pinned(&server, 1);
    unencrypted(&server);
    let ixfr = ixfr(&server, 2, &[ONE, TWO], CopyOver::Tls);
    assert!(matches!(ixfr, Err(LoadRefused::Unencrypted)), "{ixfr:?}");
    let before = deadline(&server);
    let checked = check_tls(&server, 1);
    assert!(
        matches!(
            checked,
            Err(CheckRefused::Refused(LoadRefused::Unencrypted))
        ),
        "{checked:?}"
    );
    let now = server.now();
    let unasked = server.manager().zones().checked(
        &catalog_id(),
        &Checked::new(Serial::new(1), at(now), at(now + WEEK), tls_primary()),
        UnixSeconds::new(now),
    );
    assert!(
        matches!(
            unasked,
            Err(CheckRefused::Refused(LoadRefused::Unencrypted))
        ),
        "{unasked:?}"
    );
    assert_eq!(deadline(&server), before, "the check moved the deadline");
    let current = whole_tls(&server, 1, &[ONE]);
    assert!(
        matches!(current, Ok(CopyLoaded::Current { .. })),
        "{current:?}"
    );
    assert_eq!(adds(&ready(server.plan())), [id_of(ONE)]);
    assert!(check_tls(&server, 1).is_ok());
}

/// A load with no ask, as a start or a test loads, leaves the copy with no proof: the catalog over
/// TLS plans nothing. The control is the whole transfer of a try. Break: a proof from a load with
/// no ask.
#[test]
fn a_load_with_no_ask_proves_nothing() {
    let server = Server::new("");
    pinned(&server, 1);
    let mut load = server.copy_load(&catalog_id(), catalog_copy(1, &[ONE]), server.now());
    load.staged = zone_store::secondary_copies::stage_keyed(
        &server.manager().roots.state.path,
        &catalog_id(),
        &load.copy,
        tls_primary(),
        load.transferred,
        load.expires,
        CopyMark::Off,
        None,
        CopyOver::Tls,
    )
    .unwrap();
    load.from = tls_primary();
    server
        .manager()
        .zones()
        .load_copy(load, UnixSeconds::new(server.now()))
        .unwrap();
    unencrypted(&server);
    assert!(whole_tls(&server, 1, &[ONE]).is_ok());
    assert_eq!(adds(&ready(server.plan())), [id_of(ONE)]);
}

/// Inside one run, other pins, the chain in place of the pins, the flag, and a change and its undo
/// (pin A, B, then A) each leave the copy unproven until the next whole transfer. Break: a proof
/// that reads no channel turn.
#[test]
fn each_change_of_the_channel_needs_a_new_whole_transfer() {
    let server = Server::new("");
    pinned(&server, 1);
    let mut serial = 1;
    assert!(whole_tls(&server, serial, &[ONE]).is_ok());
    assert!(matches!(server.plan(), PlanRead::Planned { .. }));
    let changes: [&dyn Fn(&Server); 5] = [
        &|server: &Server| pinned(server, 2),
        &|server: &Server| catalog_with(server, "tls://192.0.2.53", ""),
        &|server: &Server| pinned(server, 2),
        &|server: &Server| {
            catalog_with(
                server,
                "tls://192.0.2.53",
                &format!(
                    "primary_pins = [\"{}\"]\nprimary_client_certificate = true\n",
                    pin(2)
                ),
            );
        },
        &|server: &Server| {
            pinned(server, 1);
            pinned(server, 3);
            pinned(server, 1);
        },
    ];
    for (at, change) in changes.iter().enumerate() {
        change(&server);
        assert_eq!(
            server.plan(),
            PlanRead::Unplanned(Unplanned::Unencrypted),
            "change {at}"
        );
        serial += 1;
        let loaded = whole_tls(&server, serial, &[ONE]);
        assert!(loaded.is_ok(), "change {at}: {loaded:?}");
        assert!(
            matches!(server.plan(), PlanRead::Planned { .. }),
            "change {at}"
        );
    }
}

/// A control: a catalog whose own list is plain, with a pinned TLS `[member]`, plans from its copy
/// over TCP. Break: the proof asked of a catalog whose own channel is plain.
#[test]
fn a_plain_catalog_with_a_tls_table_plans_from_its_plain_copy() {
    let server = Server::new(&format!(
        "[member]\nprimaries = [\"tls://192.0.2.60\"]\nprimary_pins = [\"{}\"]\n",
        pin(1)
    ));
    list(&server, 1, &[ONE]);
    assert_eq!(adds(&ready(server.plan())), [id_of(ONE)]);
    let tcp = load_over(
        &server,
        catalog_copy(2, &[ONE, TWO]),
        CopyOver::Tcp,
        CopyTransfer::Whole,
    );
    assert!(tcp.is_ok(), "{tcp:?}");
    assert_eq!(adds(&ready(server.plan())), [id_of(ONE), id_of(TWO)]);
}

/// Differences over TLS on a proven base keep the proof, and the catalog plans. Differences over
/// TLS on a base that a load with no ask put in place give no proof. Break: a proof from
/// differences on a base with no proof.
#[test]
fn differences_keep_the_proof_of_a_proven_base_alone() {
    let server = Server::new("");
    pinned(&server, 1);
    assert!(whole_tls(&server, 1, &[ONE]).is_ok());
    let kept = ixfr(&server, 2, &[ONE, TWO], CopyOver::Tls);
    assert!(matches!(kept, Ok(CopyLoaded::Served { .. })), "{kept:?}");
    assert_eq!(adds(&ready(server.plan())), [id_of(ONE), id_of(TWO)]);
    let proven = server.manager().zones().held_copy(&catalog_id()).unwrap();
    assert!(proven.proof().is_some());

    let server = Server::new("");
    pinned(&server, 1);
    // A load with no ask from a primary over TLS, with a header of TLS.
    let mut load = server.copy_load(&catalog_id(), catalog_copy(1, &[ONE]), server.now());
    load.staged = zone_store::secondary_copies::stage_keyed(
        &server.manager().roots.state.path,
        &catalog_id(),
        &load.copy,
        tls_primary(),
        load.transferred,
        load.expires,
        CopyMark::Off,
        None,
        CopyOver::Tls,
    )
    .unwrap();
    load.from = tls_primary();
    server
        .manager()
        .zones()
        .load_copy(load, UnixSeconds::new(server.now()))
        .unwrap();
    let refused = ixfr(&server, 2, &[ONE, TWO], CopyOver::Tls);
    assert!(
        matches!(refused, Err(LoadRefused::Unencrypted)),
        "{refused:?}"
    );
    assert!(
        server
            .manager()
            .zones()
            .held_copy(&catalog_id())
            .unwrap()
            .proof()
            .is_none()
    );
}

/// A whole transfer over TLS at the serial that serves, with other records, is `SameSerial`, and
/// at a lower serial `Behind` against the witness as it was: a change of the channel moves no
/// witness back. The catalog stays unproven until its producer moves the serial past the one it
/// holds. Breaks: the channel on the path of a rekey, and `rekey` that takes the channel.
#[test]
fn a_proof_takes_no_serial_at_or_behind_the_one_that_serves() {
    let server = Server::new("");
    list(&server, 5, &[ONE]);
    pinned(&server, 1);
    let same = whole_tls(&server, 5, &[ONE, TWO]);
    assert!(
        matches!(same, Err(LoadRefused::SameSerial { serial }) if serial.value() == 5),
        "{same:?}"
    );
    unencrypted(&server);
    let behind = whole_tls(&server, 4, &[ONE]);
    assert!(
        matches!(
            behind,
            Err(LoadRefused::Behind { serial, witness })
                if serial.value() == 4 && witness.value() == 5
        ),
        "{behind:?}"
    );
    unencrypted(&server);
    let (_, proof) = server.manager().zones().held_copy_proof(&catalog_id());
    assert!(proof.whole && !proof.rekey, "{proof:?}");
    let ahead = whole_tls(&server, 6, &[ONE, TWO]);
    assert!(matches!(ahead, Ok(CopyLoaded::Served { .. })), "{ahead:?}");
    assert_eq!(adds(&ready(server.plan())), [id_of(ONE), id_of(TWO)]);
    let (_, proof) = server.manager().zones().held_copy_proof(&catalog_id());
    assert_eq!((proof.whole, proof.rekey), (false, false));
}

/// A proven catalog over TLS, then a restart, as after a crash, and a second restart with new pins
/// after it: after each start the catalog plans nothing, and a sync writes nothing, until a whole
/// transfer over TLS loads. The copy on the disk serves as it was. Breaks: a proof read from the
/// header of the copy at the start, and `read_catalog` with no check of the channel.
#[test]
fn a_start_proves_no_copy() {
    let mut server = Server::new("");
    pinned(&server, 1);
    assert!(whole_tls(&server, 1, &[ONE]).is_ok());
    super::tests::applied(server.sync_as("first"));
    assert!(server.meta(&id_of(ONE)).is_some());
    server.restart();
    unencrypted(&server);
    assert!(server.served(&catalog_id()).is_some());
    assert!(server.meta(&id_of(ONE)).is_some());
    assert!(matches!(
        whole_tls(&server, 1, &[ONE]),
        Ok(CopyLoaded::Current { .. })
    ));
    assert!(matches!(server.plan(), PlanRead::Planned { .. }));

    server.restart();
    pinned(&server, 2);
    unencrypted(&server);
    let loaded = whole_tls(&server, 2, &[ONE, TWO]);
    assert!(loaded.is_ok(), "{loaded:?}");
    assert_eq!(adds(&ready(server.plan())), [id_of(TWO)]);
}

/// A secondary over pinned TLS turns into a catalog with the same channel by a hand edit. Where a
/// whole transfer over TLS in this run proved its copy, it plans at once. Where its copy came over
/// TCP, then by differences over TLS, it plans nothing until a whole transfer. After a restart
/// each case plans nothing. Break: a proof from differences on a base with no proof.
#[test]
fn a_secondary_that_turns_into_a_catalog_keeps_only_a_whole_proof() {
    let secondary = |primary: &str, lines: &str| Payload::ReplaceFile {
        path: meta_path(&catalog_id()),
        content: format!(
            "name = \"catalog.test\"\nkind = \"secondary\"\nprimaries = [\"{primary}\"]\n{lines}"
        ),
    };
    let pins = format!("primary_pins = [\"{}\"]\n", pin(1));
    let turned = |server: &Server| pinned(server, 1);

    let mut server = Server::new("");
    server.revise(secondary("tls://192.0.2.53", &pins)).unwrap();
    assert!(whole_tls(&server, 1, &[ONE]).is_ok());
    turned(&server);
    assert_eq!(adds(&ready(server.plan())), [id_of(ONE)]);
    server.restart();
    unencrypted(&server);

    let mut server = Server::new("");
    server.revise(secondary("192.0.2.53", "")).unwrap();
    let tcp = load_over(
        &server,
        catalog_copy(1, &[ONE]),
        CopyOver::Tcp,
        CopyTransfer::Whole,
    );
    assert!(tcp.is_ok(), "{tcp:?}");
    server.revise(secondary("tls://192.0.2.53", &pins)).unwrap();
    let differences = ixfr(&server, 2, &[ONE, TWO], CopyOver::Tls);
    assert!(differences.is_ok(), "{differences:?}");
    turned(&server);
    unencrypted(&server);
    server.restart();
    unencrypted(&server);
    assert!(whole_tls(&server, 2, &[ONE, TWO]).is_ok());
    assert_eq!(adds(&ready(server.plan())), [id_of(ONE), id_of(TWO)]);
}
