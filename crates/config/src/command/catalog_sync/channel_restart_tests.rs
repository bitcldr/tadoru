//! The start of a secondary catalog zone over TLS whose channel changed after its last proof: a
//! live change of its pins before the whole transfer, then a restart, and a change of its pins
//! while the server is stopped. With the primary down, the catalog plans nothing, the release of a
//! plan that it held applies nothing, and a peer catalog that reads its `coo` moves nothing: each
//! member stays with the catalog that made it.

use tadoru_core::UnixSeconds;
use zone::ZoneId;
use zone::catalog::{HoldReason, Reason};
use zone::copy::{Copy, CopyOver};

use super::channel_tests::{load_over_at, pin};
use super::fixture::{Server, WEEK, catalog_id, copy_of, member, name};
use super::tests::{ONE, applied, ended, meta_path, other_id, ready, refusal, rows};
use super::{PlanRead, SyncEnded, Unplanned};
use crate::command::Payload;
use crate::command::copies::{CopyLoaded, CopyTransfer, LoadRefused};

/// The four members that the catalog makes first.
const FOUR: [(&str, &str); 4] = [
    ("m1", "one.partner.example"),
    ("m2", "two.partner.example"),
    ("m3", "three.partner.example"),
    ("m4", "four.partner.example"),
];

/// The `zone.toml` of a secondary catalog zone `apex` over pinned TLS with the pin of `fill`.
fn tls_catalog(apex: &str, fill: u8, names: &str) -> String {
    format!(
        "name = \"{apex}\"\nkind = \"secondary_catalog\"\nprimaries = [\"tls://192.0.2.53\"]\n\
         primary_pins = [\"{}\"]\nmember_names = [{names}]\n",
        pin(fill)
    )
}

/// The `zone.toml` of the catalog of the fixture, Y, with the pin of `fill`.
fn y_meta(fill: u8) -> Payload {
    Payload::ReplaceFile {
        path: meta_path(&catalog_id()),
        content: tls_catalog("catalog.test", fill, "\"partner.example\", \"example.com\""),
    }
}

/// The copy of the catalog zone `id` at `apex` and `serial` that lists `members`, each a label, a
/// name and the apex that its `coo` names.
fn listing(id: ZoneId, apex: &str, serial: u32, members: &[(&str, &str, Option<&str>)]) -> Copy {
    let mut text = format!(
        "$TTL 0\n@ IN SOA invalid. invalid. {serial} 3600 600 {WEEK} 0\n@ IN NS invalid.\n\
         version IN TXT \"2\"\n"
    );
    for (label, zone, coo) in members {
        text.push_str(&format!("{label}.zones IN PTR {zone}.\n"));
        if let Some(to) = coo {
            text.push_str(&format!("coo.{label}.zones IN PTR {to}.\n"));
        }
    }
    copy_of(id, name(apex), &text)
}

/// A whole transfer over TLS of the catalog `id` of `copy`, as a try asks it.
fn whole(server: &Server, id: &ZoneId, copy: Copy) -> Result<CopyLoaded, LoadRefused> {
    load_over_at(server, id, copy, CopyOver::Tls, CopyTransfer::Whole)
}

/// The plan of X now.
fn plan_of_x(server: &Server) -> PlanRead {
    let now = server.now();
    server
        .manager()
        .zones()
        .catalog_plan(&other_id(), 0, UnixSeconds::new(now))
        .unwrap()
}

/// The `member_of` that the file of member `id` names in the revision in force.
fn owner(server: &Server, id: &ZoneId) -> String {
    let meta = server.meta(id).unwrap_or_else(|| panic!("no member {id}"));
    let line = meta
        .lines()
        .find(|line| line.starts_with("member_of"))
        .unwrap_or_else(|| panic!("{meta}"));
    line.trim_start_matches("member_of = ")
        .trim_matches('"')
        .to_owned()
}

/// Y over pinned TLS made [`FOUR`], then its copy at serial 2 lists [`ONE`] alone, with a `coo` to
/// X, so its sync waits for a release. X over pinned TLS lists [`ONE`] too, and with Y proven, X
/// plans to take it. The server, and the digest of the plan that Y holds.
fn held_beside_a_coo() -> (Server, zone::catalog::PlanDigest) {
    let server = Server::new("");
    server.revise(y_meta(1)).unwrap();
    server
        .revise(Payload::CreateFile {
            path: meta_path(&other_id()),
            content: tls_catalog("x.test", 1, "\"partner.example\""),
        })
        .unwrap();
    let all: Vec<_> = FOUR
        .iter()
        .map(|(label, zone)| (*label, *zone, None))
        .collect();
    assert!(
        whole(
            &server,
            &catalog_id(),
            listing(catalog_id(), "catalog.test", 1, &all)
        )
        .is_ok()
    );
    let (_, planned) = applied(server.sync_as("first"));
    assert_eq!(planned.add().len(), 4, "{planned:?}");
    let moved = [(ONE.0, ONE.1, Some("x.test"))];
    assert!(
        whole(
            &server,
            &catalog_id(),
            listing(catalog_id(), "catalog.test", 2, &moved)
        )
        .is_ok()
    );
    let digest = match ended(server.sync_as("held")) {
        SyncEnded::Held(_, held) => {
            assert_eq!(held.reason(), HoldReason::Removals);
            *held.digest()
        }
        other => panic!("not held: {other:?}"),
    };
    let x = listing(other_id(), "x.test", 1, &[(ONE.0, ONE.1, None)]);
    assert!(whole(&server, &other_id(), x).is_ok());
    assert_eq!(ready(plan_of_x(&server)).change().len(), 1, "the control");
    (server, digest)
}

/// After the start, with the primary down: Y plans nothing, the release of its held plan applies
/// nothing and writes no row, and X, proven again by its own whole transfer, finds the `coo` of Y
/// unchecked, a clash. Every member stays with Y.
fn nothing_moves(server: &Server, digest: zone::catalog::PlanDigest) {
    assert_eq!(server.plan(), PlanRead::Unplanned(Unplanned::Unencrypted));
    let count = rows(server);
    assert_eq!(
        ended(server.sync_try(Some(digest), 1)),
        SyncEnded::Unplanned(Unplanned::Unencrypted)
    );
    assert_eq!(rows(server), count, "the release wrote a row");
    let x = listing(other_id(), "x.test", 1, &[(ONE.0, ONE.1, None)]);
    assert!(matches!(
        whole(server, &other_id(), x),
        Ok(CopyLoaded::Current { .. })
    ));
    let planned = ready(plan_of_x(server));
    assert!(
        matches!(refusal(&planned, ONE.1), Some(Reason::Clash { .. })),
        "{planned:?}"
    );
    assert!(planned.change().is_empty(), "{planned:?}");
    for (label, zone) in FOUR {
        let id = member(zone, label);
        assert_eq!(owner(server, &id), catalog_id().as_str(), "{zone}");
    }
}

/// A proven Y takes new pins in a live revision, and the server stops before the whole transfer
/// over them, as after a crash. The start, with the primary down, moves nothing. Break:
/// `read_catalog` with no check of the channel.
#[test]
fn a_restart_after_a_live_change_of_the_pins_moves_nothing() {
    let (mut server, digest) = held_beside_a_coo();
    server.revise(y_meta(2)).unwrap();
    server.restart();
    nothing_moves(&server, digest);
}

/// A proven Y takes new pins by a hand edit while the server is stopped. The start, with the
/// primary down, moves nothing. Break: a proof read from the header of the copy at the start.
#[test]
fn a_change_of_the_pins_while_stopped_moves_nothing() {
    let (mut server, digest) = held_beside_a_coo();
    server.restart_revised(y_meta(2));
    nothing_moves(&server, digest);
}
