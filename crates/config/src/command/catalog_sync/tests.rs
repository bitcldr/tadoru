//! The sync of a secondary catalog zone through a started server: the files of a revision, the
//! keys of the operator, the endings that write nothing, a refused revision, the fresh members
//! with their copies, the budget of the witness, the crashes and the failures around the
//! deletion, and the names and the labels with escapes. Each test names its planted break.

use std::cell::{Cell, RefCell};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use tadoru_core::{ChangeOrigin, CommandState};
use zone::ZoneId;
use zone::catalog::{Catalog, CatalogPlan, HoldReason, NewMember, Planned, Reason};

use super::fixture::{
    CATALOG_META, Listed, Server, WEEK, catalog_copy, catalog_id, copy_of, member, member_copy,
    name,
};
use super::{BEFORE_SYNC_LOCK, PlanRead, SyncEnded, Synced, Unplanned};
use crate::changes::{Change, Changes};
use crate::command::copies::{CopyExpired, LoadRefused, STOP_WITNESS_BEHIND};
use crate::command::tests::id;
use crate::command::{CRASH_BEFORE, Command, CommandError, ConfigManager, CrashBefore, Payload};

thread_local! {
    /// The fresh member whose deletion of its copy fails in the next sync on this thread.
    static FAIL_REMOVAL: RefCell<Option<ZoneId>> = const { RefCell::new(None) };
    /// Whether the next sync on this thread fails right after its deletions, as a failure of the
    /// mark of its row fails it.
    static FAIL_AFTER_REMOVAL: Cell<bool> = const { Cell::new(false) };
}

/// Whether a test fails the deletion of the copy of the fresh member `id`.
pub(super) fn fails_removal_of(id: &ZoneId) -> bool {
    FAIL_REMOVAL.with(|fail| fail.borrow().as_ref() == Some(id))
}

/// The failure that a test asks for right after the deletions, before the mark of the row.
pub(super) fn fail_after_removal() -> Result<(), CommandError> {
    match FAIL_AFTER_REMOVAL.with(|fail| fail.replace(false)) {
        true => Err(CommandError::Storage(state::StoreError::Failed {
            operation: "marking a command staged",
            problem: String::from("a test fails the mark"),
        })),
        false => Ok(()),
    }
}

/// The profiles of the groups `g` and `h`: a plan keeps only the groups that name a profile.
const PROFILES: &str = "[[group]]\nname = \"g\"\n[[group]]\nname = \"h\"\n";

/// The member `one.partner.example` at the label `m1`.
const ONE: Listed<'static> = ("m1", "one.partner.example", &[]);

/// The member `two.partner.example` at the label `m2`.
const TWO: Listed<'static> = ("m2", "two.partner.example", &[]);

/// `example.com` at `x699065`, and at `x903718`: two labels whose ids meet.
const BEFORE_RESET: Listed<'static> = ("x699065", "example.com", &[]);
const AFTER_RESET: Listed<'static> = ("x903718", "example.com", &[]);

/// The id of the listed member `listed`.
fn id_of(listed: Listed<'_>) -> ZoneId {
    member(listed.1, listed.0)
}

/// The path of the `zone.toml` of zone `id`.
fn meta_path(id: &ZoneId) -> PathBuf {
    PathBuf::from(format!("zones/{id}/zone.toml"))
}

/// The revision and the plan of a sync that applied.
fn applied(synced: Result<Synced, CommandError>) -> (u64, Planned) {
    match synced {
        Ok(Synced::Applied { applied, planned }) => (applied.revision, planned),
        other => panic!("the sync did not apply: {other:?}"),
    }
}

/// The ending of a sync that wrote nothing.
fn ended(synced: Result<Synced, CommandError>) -> SyncEnded {
    match synced {
        Ok(Synced::Ended(ended)) => ended,
        other => panic!("the sync did not end: {other:?}"),
    }
}

/// The plan of a read that plans and does not wait.
fn ready(read: PlanRead) -> Planned {
    match read {
        PlanRead::Planned {
            plan: CatalogPlan::Ready(planned),
            ..
        } => planned,
        other => panic!("no plan that applies: {other:?}"),
    }
}

/// The ids that `planned` adds.
fn adds(planned: &Planned) -> Vec<ZoneId> {
    planned.add().iter().map(NewMember::id).cloned().collect()
}

/// The row of the command `name`.
fn row(server: &Server, name: &str) -> Option<state::Recorded> {
    server.manager().control.get(&id(name)).unwrap()
}

/// The count of the rows of the revisions.
fn rows(server: &Server) -> usize {
    server
        .manager()
        .control
        .revisions(None, 1_000)
        .unwrap()
        .len()
}

/// Load the copy of the catalog at `serial` that lists `members`.
fn list(server: &Server, serial: u32, members: &[Listed<'_>]) {
    server
        .load(&catalog_id(), catalog_copy(serial, members))
        .unwrap();
}

/// Load a copy at `serial` of the member `listed`.
fn load_member(server: &Server, listed: Listed<'_>, serial: u32) {
    let id = id_of(listed);
    server
        .load(&id, member_copy(&id, listed.1, serial))
        .unwrap();
}

/// The reason of the stop of the zone `id` that the live pointer serves.
fn stop(server: &Server, id: &ZoneId) -> Option<String> {
    server
        .served(id)
        .expect("the set holds the zone")
        .stopped()
        .map(str::to_owned)
}

fn unloaded() -> Option<String> {
    Some(String::from(zone::Zone::UNLOADED))
}

/// Test 1. One sync adds, removes and changes members in one revision with one row, whose changes
/// name the created, the replaced and the deleted `zone.toml`, and whose summary names the sync.
/// Break: the edits of a change left out of the batch. Second break: what the row changed read
/// from the command before its lowering.
#[test]
fn one_sync_adds_removes_and_changes_in_one_revision() {
    let server = Server::new(PROFILES);
    let (one, two) = (id_of(ONE), id_of(TWO));
    let three: Listed<'_> = ("m3", "three.partner.example", &[]);
    list(&server, 1, &[ONE, TWO]);
    let first = server.synced();
    let written = server.meta(&one).unwrap();
    assert!(written.contains("member_label = \"m1\""), "{written}");
    assert!(server.meta(&two).is_some());

    list(&server, 2, &[("m1", ONE.1, &["g"]), three]);
    let rows_before = rows(&server);
    let (revision, planned) = applied(server.sync_as("sync-two"));
    assert_eq!(revision, first + 1);
    assert_eq!(rows(&server), rows_before + 1);
    assert_eq!(adds(&planned), [id_of(three)]);
    assert_eq!(planned.remove(), std::slice::from_ref(&two));
    assert_eq!(planned.change().len(), 1, "{planned:?}");
    let changed = server.meta(&one).unwrap();
    assert!(changed.contains("member_groups = [\"g\"]"), "{changed}");
    assert!(server.meta(&two).is_none());
    let made = server.meta(&id_of(three)).unwrap();
    for line in [
        "# Written by the catalog zone catalog-test.\n",
        "name = \"three.partner.example\"\n",
        "kind = \"secondary\"\n",
        "member_of = \"catalog-test\"\n",
        "member_label = \"m3\"\n",
    ] {
        assert!(made.contains(line), "{line:?} in {made}");
    }
    let row = row(&server, "sync-two").unwrap();
    assert_eq!(row.state, CommandState::Activated);
    assert!(
        row.summary
            .contains("sync the members of the secondary catalog zone catalog-test"),
        "{}",
        row.summary
    );
    let changes = Changes::from_text(row.changes.as_deref().unwrap()).unwrap();
    let files: Vec<(PathBuf, Change)> = changes
        .files
        .iter()
        .map(|file| (file.file.clone(), file.change))
        .collect();
    let mut want = vec![
        (meta_path(&one), Change::Replaced),
        (meta_path(&two), Change::Removed),
        (meta_path(&id_of(three)), Change::Added),
    ];
    want.sort_by(|left, right| left.0.cmp(&right.0));
    assert_eq!(files, want);
}

/// Test 2. A change of the groups keeps the keys and the comments of the operator in the
/// `zone.toml` of the member, and a change to no group takes `member_groups` out alone. Break: a
/// change writes the file again from the five keys of the sync.
#[test]
fn a_sync_keeps_the_keys_and_the_comments_of_the_operator() {
    let server = Server::new(PROFILES);
    let one = id_of(ONE);
    list(&server, 1, &[("m1", ONE.1, &["g"])]);
    server.synced();
    let written = server.meta(&one).unwrap();
    let edited = written.replace(
        "kind = ",
        "# The operator keeps this line.\nmin_refresh = 900\nkind = ",
    );
    assert_ne!(edited, written);
    server
        .revise(Payload::ReplaceFile {
            path: meta_path(&one),
            content: edited.clone(),
        })
        .unwrap();

    list(&server, 2, &[("m1", ONE.1, &["h"])]);
    server.synced();
    let changed = server.meta(&one).unwrap();
    assert_eq!(
        changed,
        edited.replace("member_groups = [\"g\"]", "member_groups = [\"h\"]")
    );

    list(&server, 3, &[ONE]);
    server.synced();
    let emptied = server.meta(&one).unwrap();
    assert_eq!(emptied, edited.replace("member_groups = [\"g\"]\n", ""));
    assert!(
        emptied.starts_with("# Written by the catalog zone catalog-test.\n"),
        "{emptied}"
    );
}

/// Test 3. A plan that adds, removes and changes nothing writes no row and no revision, and the
/// config root stays. Break: the ending of an empty plan taken out, so an empty batch is sent.
#[test]
fn an_empty_plan_writes_no_revision() {
    let server = Server::new("");
    list(&server, 1, &[ONE]);
    server.synced();
    let (revision, count) = (server.revision(), rows(&server));
    let file = server
        .manager()
        .roots
        .config
        .path
        .join(meta_path(&id_of(ONE)));
    let text = std::fs::read(&file).unwrap();
    match ended(server.sync_as("again")) {
        SyncEnded::Empty(planned) => assert!(planned.is_empty()),
        other => panic!("not empty: {other:?}"),
    }
    assert_eq!(server.revision(), revision);
    assert_eq!(rows(&server), count);
    assert!(row(&server, "again").is_none());
    assert_eq!(std::fs::read(&file).unwrap(), text);
}

/// Test 4. A revision that lands right before the sync takes the lock ends the sync: one that
/// deletes the catalog and its member ends it `Gone`, and one that turns the catalog off ends it
/// `Off`. Each writes no row, and makes no member. Break: the plan read before the lock, and the
/// step under the lock built from it.
#[test]
fn a_revision_before_the_lock_ends_the_sync() {
    for off in [false, true] {
        let server = Server::new("");
        list(&server, 1, &[ONE]);
        server.synced();
        list(&server, 2, &[ONE, TWO]);
        let catalog = meta_path(&catalog_id());
        let payload = match off {
            true => Payload::ReplaceFile {
                path: catalog,
                content: format!("{CATALOG_META}enabled = false\n"),
            },
            false => Payload::Batch(vec![
                Payload::DeleteFile { path: catalog },
                Payload::DeleteFile {
                    path: meta_path(&id_of(ONE)),
                },
            ]),
        };
        let at = server.now();
        BEFORE_SYNC_LOCK.with(|step| {
            *step.borrow_mut() = Some(Box::new(move |manager: &ConfigManager| {
                let command = Command {
                    id: id("lands-first"),
                    origin: ChangeOrigin::Filesystem,
                    revision: None,
                    payload,
                };
                manager.submit(command, at).unwrap();
            }));
        });
        let revision = server.revision();
        let synced = server.sync_as("late");
        assert_eq!(server.revision(), revision + 1, "the revision landed first");
        let want = match off {
            true => Unplanned::Off,
            false => Unplanned::Gone,
        };
        assert_eq!(ended(synced), SyncEnded::Unplanned(want));
        assert!(row(&server, "late").is_none());
        assert!(server.meta(&id_of(TWO)).is_none());
    }
}

/// Test 5. A revision of a sync that the judge refuses, and one that the preflight refuses, each
/// leave a `failed` row and no revision. The copy file at the id of a fresh member, the member in
/// force and its held copy stay. The control: the sync that applies deletes that copy file.
/// Break: the copy files of a fresh member deleted before the judge.
#[test]
fn a_refused_sync_keeps_the_copies_of_its_fresh_members() {
    let server = Server::new("[[group]]\nname = \"a\"\nmax_refresh = 300\n");
    let (one, two) = (id_of(ONE), id_of(TWO));
    list(&server, 1, &[ONE]);
    server.synced();
    load_member(&server, ONE, 5);
    let written = server.meta(&one).unwrap();
    server
        .revise(Payload::ReplaceFile {
            path: meta_path(&one),
            content: format!("{written}min_refresh = 600\n"),
        })
        .unwrap();
    server.leave_copy(&two, &member_copy(&two, TWO.1, 3));
    let revision = server.revision();
    let kept = |name: &str| {
        assert_eq!(row(&server, name).unwrap().state, CommandState::Failed);
        assert_eq!(server.revision(), revision);
        assert!(
            server.copy_file(&two),
            "{name}: the copy file of the fresh id"
        );
        assert!(server.meta(&two).is_none());
        assert!(server.copy_file(&one));
        assert_eq!(server.book(&one).map(|(_, held)| held), Some(true));
    };

    // The group `a` puts a max_refresh of 300 under the min_refresh of 600 of the member.
    list(&server, 2, &[("m1", ONE.1, &["a"]), TWO]);
    let judged = server.sync_as("judged").unwrap_err();
    assert!(format!("{judged:?}").contains("max_refresh"), "{judged:?}");
    kept("judged");

    list(&server, 3, &[ONE, TWO]);
    server.refuse.store(true, Ordering::SeqCst);
    let refused = server.sync_as("preflighted").unwrap_err();
    server.refuse.store(false, Ordering::SeqCst);
    assert!(
        format!("{refused:?}").contains("the preflight of a test refuses"),
        "{refused:?}"
    );
    kept("preflighted");

    let (_, planned) = applied(server.sync_as("applies"));
    assert_eq!(adds(&planned), std::slice::from_ref(&two));
    assert!(!server.copy_file(&two));
}

/// Test 6. A catalog that holds no copy, a broken copy, an expired copy by its stop and by its
/// deadline alone, and a catalog turned off each give no plan, by `catalog_plan` and by the sync,
/// which writes nothing. Each beside a control that plans an add. Break: an expired copy planned.
#[test]
fn a_catalog_with_no_usable_copy_gives_no_plan() {
    let none = |server: &Server, now: i64, unplanned: Unplanned| {
        let (revision, count) = (server.revision(), rows(server));
        let read = server
            .manager()
            .zones()
            .catalog_plan(&catalog_id(), 0, now)
            .unwrap();
        assert_eq!(read, PlanRead::Unplanned(unplanned.clone()));
        let command = server.sync_command(&format!("no-plan-{now}"), None);
        let synced = server
            .manager()
            .zones()
            .submit_catalog_sync(command, 0, now);
        assert_eq!(ended(synced), SyncEnded::Unplanned(unplanned));
        assert_eq!((server.revision(), rows(server)), (revision, count));
        assert!(server.meta(&id_of(ONE)).is_none());
    };
    let control = |server: &Server| assert_eq!(adds(&ready(server.plan())), [id_of(ONE)]);

    // No copy, then a copy.
    let server = Server::new("");
    none(&server, server.now(), Unplanned::Unloaded);
    list(&server, 1, &[ONE]);
    control(&server);

    // A broken copy: a version that this server does not read.
    let broken = copy_of(
        catalog_id(),
        name("catalog.test"),
        &format!(
            "$TTL 0\n@ IN SOA invalid. invalid. 2 3600 600 {WEEK} 0\n@ IN NS invalid.\n\
             version IN TXT \"1\"\nm1.zones IN PTR one.partner.example.\n"
        ),
    );
    let why = Catalog::read(broken.zone()).unwrap_err();
    server.load(&catalog_id(), broken).unwrap();
    none(&server, server.now(), Unplanned::Broken(why));
    list(&server, 3, &[ONE]);
    control(&server);

    // Past its deadline alone, with no stop.
    let late = server.now() + WEEK + 100;
    assert!(stop(&server, &catalog_id()).is_none());
    none(&server, late, Unplanned::Expired);
    control(&server);

    // Stopped `expired`, before its deadline.
    let deadline = server
        .manager()
        .zones()
        .held_copy(&catalog_id())
        .unwrap()
        .deadline()
        .at();
    assert_eq!(
        server
            .manager()
            .zones()
            .expire_copy(&catalog_id(), deadline),
        CopyExpired::Stopped
    );
    none(&server, server.now(), Unplanned::Expired);

    // Turned off.
    let server = Server::new("");
    list(&server, 1, &[ONE]);
    control(&server);
    server
        .revise(Payload::ReplaceFile {
            path: meta_path(&catalog_id()),
            content: format!("{CATALOG_META}enabled = false\n"),
        })
        .unwrap();
    none(&server, server.now(), Unplanned::Off);
}

/// Test 7. A reset at one id: the member at `x699065` comes again at `x903718`, which gives the
/// same id. After the sync, the book holds no copy for it, the disk no copy file, the snapshot
/// holds it unloaded, and its generation is the new revision, so a load of a try of the old
/// generation is refused. The control: a try of the new generation loads. Break: the generation of
/// a fresh member not renewed. Second break: the set of the revision takes the copy of the book.
#[test]
fn a_reset_makes_the_member_new() {
    let server = Server::new("");
    let reset = id_of(BEFORE_RESET);
    assert_eq!(reset, id_of(AFTER_RESET));
    list(&server, 1, &[BEFORE_RESET]);
    server.synced();
    load_member(&server, BEFORE_RESET, 5);
    let (generation, held) = server.book(&reset).unwrap();
    assert!(held && server.copy_file(&reset));
    assert!(stop(&server, &reset).is_none());

    list(&server, 2, &[AFTER_RESET]);
    let (revision, planned) = applied(server.sync_as("reset"));
    assert_eq!(planned.reset(), std::slice::from_ref(&reset));
    assert_ne!(generation, revision);
    let meta = server.meta(&reset).unwrap();
    assert!(meta.contains("member_label = \"x903718\""), "{meta}");
    assert_eq!(server.book(&reset), Some((revision, false)));
    assert!(!server.copy_file(&reset));
    assert_eq!(stop(&server, &reset), unloaded());
    let late = server.load_asked(&reset, member_copy(&reset, "example.com", 6), generation);
    assert!(matches!(late, Err(LoadRefused::Left)), "{late:?}");
    server
        .load_asked(&reset, member_copy(&reset, "example.com", 6), revision)
        .unwrap();
    assert!(stop(&server, &reset).is_none());
}

/// Test 8. A sync removes a member whose copy file stays, as where the refresh task has not run
/// yet, and a later sync adds it again at the same label and id. That sync deletes the copy file,
/// and after a restart the member is unloaded. Break: the deletion takes the ids of a reset alone.
#[test]
fn a_member_added_again_takes_no_old_copy() {
    let mut server = Server::new("");
    let one = id_of(ONE);
    list(&server, 1, &[ONE]);
    server.synced();
    load_member(&server, ONE, 5);
    list(&server, 2, &[]);
    server.synced();
    assert!(server.meta(&one).is_none());
    server.leave_copy(&one, &member_copy(&one, ONE.1, 5));

    list(&server, 3, &[ONE]);
    let (_, planned) = applied(server.sync_as("again"));
    assert_eq!(adds(&planned), std::slice::from_ref(&one));
    assert!(planned.reset().is_empty());
    assert!(!server.copy_file(&one));
    server.restart();
    assert_eq!(stop(&server, &one), unloaded());
}

/// The rows of the witness of `server` as a witness of `good` good rows, the rows of the server
/// among them, and one row past the bound at each name of `past`.
fn seed_rows(server: &Server, good: usize, past: &[&str]) {
    let manager = server.manager();
    let held = manager
        .witness_serials
        .load_full()
        .expect("the witness runs");
    let mut serials: crate::command::witness::Serials = (*held).clone();
    // The rows of an earlier seed go first.
    let filler = name("filler.test").wire().to_ascii_lowercase();
    let seeded: Vec<Vec<u8>> = [OTHER, PAST.1]
        .into_iter()
        .map(|apex| name(apex).wire().to_ascii_lowercase())
        .collect();
    serials.retain(|key, _| !key.ends_with(&filler) && !seeded.contains(key));
    let (pair, witnessed) = serials
        .values()
        .find_map(|(pair, row)| row.map(|row| (*pair, row)))
        .expect("the row of the catalog");
    let have = serials.values().filter(|(_, row)| row.is_some()).count();
    for at in 0..good - have {
        let filler = name(&format!("f{at}.filler.test"));
        serials.insert(filler.wire().to_ascii_lowercase(), (pair, Some(witnessed)));
    }
    for apex in past {
        serials.insert(name(apex).wire().to_ascii_lowercase(), (pair, None));
    }
    manager.witness_serials.store(Some(Arc::new(serials)));
}

/// A new name, a name whose apex holds a row past the bound alone, and another such apex.
const NEW: Listed<'static> = ("a", "new.partner.example", &[]);
const PAST: Listed<'static> = ("b", "past.partner.example", &[]);
const OTHER: &str = "other.partner.example";

/// The reason why `planned` refuses the name `apex`, or `None`.
fn refusal(planned: &Planned, apex: &str) -> Option<Reason> {
    planned
        .refused()
        .iter()
        .find(|refused| refused.name() == &name(apex))
        .map(|refused| refused.reason().clone())
}

/// Test 9. The budget of the witness counts the rows past the bound: with 89,999 good rows and one
/// past the bound, a new name is refused `witness-budget`, and with 89,998 and one it is added. A
/// member whose apex holds a row past the bound alone is no new name, so it costs nothing. Break:
/// the rows past the bound left out of both counts.
#[test]
fn the_budget_of_the_witness_counts_the_rows_past_the_bound() {
    let server = Server::new("");
    let (new, past) = (NEW, PAST);
    list(&server, 1, &[new]);

    seed_rows(&server, 89_999, &[OTHER]);
    let planned = ready(server.plan());
    assert_eq!(refusal(&planned, new.1), Some(Reason::WitnessBudget));
    assert!(planned.add().is_empty());

    seed_rows(&server, 89_998, &[OTHER]);
    let planned = ready(server.plan());
    assert_eq!(adds(&planned), [id_of(new)]);

    list(&server, 2, &[new, past]);
    seed_rows(&server, 89_999, &[past.1]);
    let planned = ready(server.plan());
    assert_eq!(adds(&planned), [id_of(past)]);
    assert_eq!(refusal(&planned, new.1), Some(Reason::WitnessBudget));
}

/// Test 10. A start that finds the copy of the catalog behind its row of the witness stops it
/// `witness-behind`, and that stop gives no plan: `catalog_plan` gives `Stopped` with the reason,
/// and the sync ends with it and writes nothing. The control: a copy past the row plans. Break:
/// only the stop `expired` read.
#[test]
fn a_catalog_stopped_by_the_witness_gives_no_plan() {
    let mut server = Server::new("");
    list(&server, 5, &[ONE]);
    server.leave_copy(&catalog_id(), &catalog_copy(3, &[ONE]));
    server.restart();
    let behind = |reason: &str| assert!(reason.starts_with(STOP_WITNESS_BEHIND), "{reason}");
    match server.plan() {
        PlanRead::Unplanned(Unplanned::Stopped(reason)) => behind(&reason),
        other => panic!("not stopped: {other:?}"),
    }
    let count = rows(&server);
    match ended(server.sync_as("behind")) {
        SyncEnded::Unplanned(Unplanned::Stopped(reason)) => behind(&reason),
        other => panic!("not stopped: {other:?}"),
    }
    assert_eq!(rows(&server), count);
    assert!(server.meta(&id_of(ONE)).is_none());

    list(&server, 6, &[ONE]);
    assert_eq!(adds(&ready(server.plan())), [id_of(ONE)]);
}

/// The id of the other secondary catalog zone `x.test`.
fn other_id() -> ZoneId {
    ZoneId::new("catalog-x").unwrap()
}

/// The copy of `x.test` at `serial` that lists [`ONE`], with a `coo` of it to `catalog.test` where
/// `coo` says so.
fn other_copy(serial: u32, coo: bool) -> zone::copy::Copy {
    let mut text = format!(
        "$TTL 0\n@ IN SOA invalid. invalid. {serial} 3600 600 {WEEK} 0\n@ IN NS invalid.\n\
         version IN TXT \"2\"\nm1.zones IN PTR one.partner.example.\n"
    );
    if coo {
        text.push_str("coo.m1.zones IN PTR catalog.test.\n");
    }
    copy_of(other_id(), name("x.test"), &text)
}

/// Make the other secondary catalog zone `x.test`, load its copy that lists [`ONE`], and sync it,
/// so [`ONE`] is a member of `x.test`.
fn other_synced(server: &Server) {
    server
        .revise(Payload::CreateFile {
            path: meta_path(&other_id()),
            content: CATALOG_META
                .replace("catalog.test", "x.test")
                .replace(", \"example.com\"", ""),
        })
        .unwrap();
    server.load(&other_id(), other_copy(5, false)).unwrap();
    let command = Command {
        payload: Payload::CatalogSync {
            catalog: other_id(),
            release: None,
        },
        ..server.sync_command("sync-x", None)
    };
    let now = server.now();
    let (_, planned) = applied(
        server
            .manager()
            .zones()
            .submit_catalog_sync(command, 0, now),
    );
    assert_eq!(adds(&planned), [id_of(ONE)]);
}

/// A `coo` of `x.test` moves [`ONE`] to this catalog: the sync writes `member_of`, and the first
/// line that the sync of `x.test` wrote now names this catalog. Break: the first line left as it
/// was.
#[test]
fn a_coo_move_names_the_new_catalog_in_the_first_line() {
    let server = Server::new("");
    other_synced(&server);
    let before = server.meta(&id_of(ONE)).unwrap();
    assert!(
        before.starts_with("# Written by the catalog zone catalog-x.\n"),
        "{before}"
    );
    list(&server, 1, &[ONE]);
    server.load(&other_id(), other_copy(6, true)).unwrap();
    let (_, planned) = applied(server.sync_as("moved"));
    assert_eq!(planned.change().len(), 1, "{planned:?}");
    let after = server.meta(&id_of(ONE)).unwrap();
    assert!(
        after.starts_with("# Written by the catalog zone catalog-test.\n"),
        "{after}"
    );
    assert!(after.contains("member_of = \"catalog-test\""), "{after}");
    assert_eq!(after.matches("# Written by").count(), 1, "{after}");
}

/// The first line of a member moves with its `coo` only where it is the line that the sync wrote
/// for the catalog that `member_of` names. A line of the operator, a line that names another
/// catalog, and the first line of a text that does not read, stay. Break: any first line that
/// starts as the line of the sync replaced.
#[test]
fn a_first_line_of_the_operator_stays_at_a_coo_move() {
    let moved = super::moved_line(
        "# Written by the catalog zone catalog-x.\nmember_of = \"catalog-x\"\n",
        &catalog_id(),
    );
    assert_eq!(
        moved,
        "# Written by the catalog zone catalog-test.\nmember_of = \"catalog-x\"\n"
    );
    for kept in [
        "# Mine.\nmember_of = \"catalog-x\"\n",
        "# Written by the catalog zone catalog-y.\nmember_of = \"catalog-x\"\n",
        "# Written by the catalog zone catalog-x. And kept.\nmember_of = \"catalog-x\"\n",
        "# Written by the catalog zone catalog-x.\nname = \"one.partner.example\"\n",
        "# Written by the catalog zone catalog-x.\nmember_of = \"catalog-x\"\nmember_of = \"x\"\n",
    ] {
        assert_eq!(super::moved_line(kept, &catalog_id()), kept);
    }
}

/// The same stop on another catalog X: its `coo` is unchecked, so the member of X that it hands to
/// this catalog is a clash. The control: X serves, and the `coo` moves the member. Break: only the
/// stop `expired` read.
#[test]
fn a_stopped_other_catalog_leaves_its_coo_unchecked() {
    let mut server = Server::new("");
    other_synced(&server);
    list(&server, 1, &[ONE]);
    let clash = |planned: &Planned| {
        assert!(
            matches!(refusal(planned, ONE.1), Some(Reason::Clash { .. })),
            "{planned:?}"
        );
        assert!(planned.change().is_empty(), "{planned:?}");
    };
    clash(&ready(server.plan()));

    server.load(&other_id(), other_copy(6, true)).unwrap();
    let moves = ready(server.plan());
    assert_eq!(moves.change().len(), 1, "{moves:?}");
    assert_eq!(moves.change()[0].catalog(), Some(&catalog_id()));

    server.leave_copy(&other_id(), &other_copy(3, true));
    server.restart();
    let stopped = stop(&server, &other_id()).expect("the catalog x is stopped");
    assert!(stopped.starts_with(STOP_WITNESS_BEHIND), "{stopped}");
    clash(&ready(server.plan()));
}

/// A server whose member at `x699065` holds a loaded copy, and whose catalog now lists it at
/// `x903718`, the reset of the next sync, with the revision before it.
fn before_a_reset() -> (Server, ZoneId, u64) {
    let server = Server::new("");
    list(&server, 1, &[BEFORE_RESET]);
    server.synced();
    load_member(&server, BEFORE_RESET, 5);
    list(&server, 2, &[AFTER_RESET]);
    let revision = server.revision();
    (server, id_of(BEFORE_RESET), revision)
}

/// The reset sync `crashed` with a crash at `at`, and a start after it.
fn crashed_reset(at: CrashBefore) -> (Server, ZoneId, u64) {
    let (mut server, reset, before) = before_a_reset();
    CRASH_BEFORE.with(|crash| crash.set(Some(at)));
    let crashed =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| server.sync_as("crashed")));
    CRASH_BEFORE.with(|crash| crash.set(None));
    assert!(crashed.is_err(), "{at:?}: the crash came");
    server.restart();
    (server, reset, before)
}

/// Test 11, before the deletion. A crash before the mark leaves the row `received`, so the start
/// writes it off, and the old member serves its copy from the disk.
#[test]
fn a_crash_before_the_mark_keeps_the_old_member() {
    let (server, reset, before) = crashed_reset(CrashBefore::Mark);
    assert_eq!(server.revision(), before);
    assert_eq!(row(&server, "crashed").unwrap().state, CommandState::Failed);
    let meta = server.meta(&reset).unwrap();
    assert!(meta.contains("member_label = \"x699065\""), "{meta}");
    assert!(server.copy_file(&reset));
    assert!(stop(&server, &reset).is_none());
}

/// Test 11, after the deletion. A crash after the mark, before the flip, or after it leaves the row
/// `staged`, so the start activates the reset, and the member starts unloaded with no copy file.
/// Break: the deletion just before the flip. Second break: the deletion after it.
#[test]
fn a_crash_after_the_mark_activates_the_reset() {
    for at in [
        CrashBefore::Rows,
        CrashBefore::Flip,
        CrashBefore::UnmovedWarning,
    ] {
        let (server, reset, before) = crashed_reset(at);
        assert_eq!(server.revision(), before + 1, "{at:?}");
        assert_eq!(
            row(&server, "crashed").unwrap().state,
            CommandState::Activated,
            "{at:?}"
        );
        let meta = server.meta(&reset).unwrap();
        assert!(
            meta.contains("member_label = \"x903718\""),
            "{at:?}: {meta}"
        );
        assert!(!server.copy_file(&reset), "{at:?}");
        assert_eq!(stop(&server, &reset), unloaded(), "{at:?}");
    }
}

/// A failure after the deletion, as a failure of the mark: the row is `failed`, the old revision
/// stays in force and serves the copy that the book holds, and after a restart the member of the
/// old revision has no copy file and starts unloaded, for a whole transfer. Break: the book drops
/// its copy on the way of the failure too.
#[test]
fn a_failure_after_the_deletion_keeps_the_old_revision() {
    let (mut server, reset, before) = before_a_reset();
    FAIL_AFTER_REMOVAL.with(|fail| fail.set(true));
    let failed = server.sync_as("failed");
    FAIL_AFTER_REMOVAL.with(|fail| fail.set(false));
    assert!(
        matches!(failed, Err(CommandError::Storage(_))),
        "{failed:?}"
    );
    assert_eq!(row(&server, "failed").unwrap().state, CommandState::Failed);
    assert_eq!(server.revision(), before);
    assert!(stop(&server, &reset).is_none());
    assert_eq!(server.book(&reset).map(|(_, held)| held), Some(true));
    assert!(!server.copy_file(&reset));

    server.restart();
    assert_eq!(server.revision(), before);
    let meta = server.meta(&reset).unwrap();
    assert!(meta.contains("member_label = \"x699065\""), "{meta}");
    assert_eq!(stop(&server, &reset), unloaded());
}

/// A deletion that fails refuses the sync with a `failed` row, names the directory of the member,
/// and the copy stays. The control: the next sync deletes it, and applies.
#[test]
fn a_deletion_that_fails_refuses_the_sync() {
    let (server, reset, before) = before_a_reset();
    FAIL_REMOVAL.with(|fail| *fail.borrow_mut() = Some(reset.clone()));
    let failed = server.sync_as("failed");
    FAIL_REMOVAL.with(|fail| *fail.borrow_mut() = None);
    match failed {
        Err(CommandError::ZoneState(error)) => {
            assert!(
                error.file.ends_with(format!("zones/{reset}")),
                "{}",
                error.file.display()
            );
        }
        other => panic!("not a refusal of the zone: {other:?}"),
    }
    assert_eq!(row(&server, "failed").unwrap().state, CommandState::Failed);
    assert_eq!(server.revision(), before);
    assert!(server.copy_file(&reset));
    let (revision, _) = applied(server.sync_as("again"));
    assert_eq!(server.revision(), revision);
    assert!(revision > before);
    assert!(!server.copy_file(&reset));
}

// The ledger holds its hook of a test in a build with debug assertions alone, so these tests
// build there alone.
#[cfg(debug_assertions)]
/// Run `apply` on `server` while its flip fails, the ledger refuses the write of `failed` and the
/// generation cannot be deleted. So the row of `apply` stays `staged`, and the revision before
/// stays in force, with the pointer back on it. Gives what `apply` gave.
fn left_staged<T>(
    server: &Server,
    apply: impl FnOnce(&Server) -> Result<T, CommandError>,
) -> Result<T, CommandError> {
    let before = server.revision();
    let pointer = server.dir.path().join("state/generations/current");
    let in_the_way = pointer.clone();
    crate::generation::BEFORE_POINTER.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move |_| {
            std::fs::remove_file(&in_the_way).unwrap();
            std::fs::create_dir_all(in_the_way.join("in-the-way")).unwrap();
        }));
    });
    let control = |sql: &str| {
        server
            .manager()
            .control
            .lock_for_tests()
            .execute(sql, [])
            .unwrap();
    };
    control(
        "CREATE TRIGGER refuse_failed BEFORE UPDATE OF state ON commands \
         WHEN NEW.state = 'failed' \
         BEGIN SELECT RAISE(ABORT, 'the write of failed fails, for a test'); END",
    );
    crate::generation::FAIL_DISCARD.with(|fail| fail.set(true));
    let applied = apply(server);
    crate::generation::FAIL_DISCARD.with(|fail| fail.set(false));
    crate::generation::BEFORE_POINTER.with(|hook| hook.borrow_mut().take());
    control("DROP TRIGGER refuse_failed");
    std::fs::remove_dir_all(&pointer).unwrap();
    std::fs::write(&pointer, format!("{before}\n")).unwrap();
    assert_eq!(server.revision(), before);
    let staged = server
        .manager()
        .control
        .by_revision(tadoru_core::Revision::new(before + 1))
        .unwrap()
        .expect("the row of the revision after");
    assert_eq!(
        staged.state,
        CommandState::Staged,
        "the write of failed failed"
    );
    applied
}

#[cfg(debug_assertions)]
/// A reset left `staged` by [`left_staged`], after which a transfer of the old member, for the
/// generation of the revision before, installs its copy again. Gives the server, the id of the
/// member and the revision before.
fn staged_reset_with_a_copy() -> (Server, ZoneId, u64) {
    let (server, reset, before) = before_a_reset();
    let (generation, _) = server.book(&reset).unwrap();
    let failed = left_staged(&server, |server| server.sync_as("staged"));
    assert!(failed.is_err(), "the pointer cannot be written: {failed:?}");
    assert_eq!(row(&server, "staged").unwrap().state, CommandState::Staged);
    assert!(!server.copy_file(&reset), "the sync deleted the copy");
    server
        .load_asked(&reset, member_copy(&reset, BEFORE_RESET.1, 6), generation)
        .unwrap();
    assert!(server.copy_file(&reset), "the old member took a copy again");
    (server, reset, before)
}

#[cfg(debug_assertions)]
/// The reset of [`staged_reset_with_a_copy`] runs, and its member has no copy file and is
/// unloaded.
fn reset_with_no_copy(server: &Server, reset: &ZoneId, before: u64) {
    assert_eq!(server.revision(), before + 1);
    assert_eq!(
        row(server, "staged").unwrap().state,
        CommandState::Activated
    );
    let meta = server.meta(reset).unwrap();
    assert!(meta.contains("member_label = \"x903718\""), "{meta}");
    assert!(!server.copy_file(reset));
    assert_eq!(stop(server, reset), unloaded());
}

#[cfg(debug_assertions)]
/// A reset whose flip fails while the ledger refuses `failed` and the generation stays: the row
/// stays `staged`, and the revision before serves on with its generation, so a transfer of the old
/// member installs its copy again. The start activates the reset and deletes that copy first, so
/// the member starts unloaded with no copy file. Break: no deletion in the recovery.
#[test]
fn a_start_deletes_a_copy_that_a_staged_reset_finds() {
    let (mut server, reset, before) = staged_reset_with_a_copy();
    server.restart();
    reset_with_no_copy(&server, &reset, before);
}

#[cfg(debug_assertions)]
/// The same staged reset, and a crash of the start right after its flip, before its row says
/// `activated`. The next start finds the pointer on the reset and deletes nothing, but the start
/// before deleted the copy ahead of the flip, so the member is unloaded. Break: the deletion of the
/// start after the flip.
#[test]
fn a_crash_after_the_flip_of_a_start_leaves_no_old_copy() {
    let (mut server, reset, before) = staged_reset_with_a_copy();
    CRASH_BEFORE.with(|crash| crash.set(Some(CrashBefore::Finished)));
    let crashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| server.restart()));
    CRASH_BEFORE.with(|crash| crash.set(None));
    assert!(crashed.is_err(), "the start crashed after its flip");
    server.restart();
    reset_with_no_copy(&server, &reset, before);
}

#[cfg(debug_assertions)]
/// A staged hand edit of the `member_label` of a member with a copy: the start activates it and
/// keeps the copy, as the write path keeps it. Only the row of a sync deletes copies at a start.
/// Break: no check that the row is a sync.
#[test]
fn a_staged_hand_edit_of_a_member_keeps_its_copy() {
    let mut server = Server::new("");
    list(&server, 1, &[ONE]);
    server.synced();
    load_member(&server, ONE, 5);
    let one = id_of(ONE);
    let meta = server.meta(&one).unwrap();
    let edited = meta.replace("member_label = \"m1\"", "member_label = \"m9\"");
    assert_ne!(edited, meta);
    let before = server.revision();
    let failed = left_staged(&server, |server| {
        server.revise(Payload::ReplaceFile {
            path: meta_path(&one),
            content: edited,
        })
    });
    assert!(failed.is_err(), "the pointer cannot be written: {failed:?}");
    assert!(server.copy_file(&one));

    server.restart();
    assert_eq!(server.revision(), before + 1);
    let meta = server.meta(&one).unwrap();
    assert!(meta.contains("member_label = \"m9\""), "{meta}");
    assert!(server.copy_file(&one));
    assert!(stop(&server, &one).is_none());
}

/// A reset sync whose commit hook panics after the flip, then a second revision: the book took the
/// copy of the reset member and gave it the generation of the new revision before the publish, so
/// a load for the old generation is refused, and the second revision holds it unloaded. No catalog
/// zone plans while the revision before serves. Break: the copy dropped after the publish. Second
/// break: the generation renewed after the publish, with the drop before it.
#[test]
fn a_commit_hook_that_panics_leaves_no_old_copy() {
    let (server, reset, before) = before_a_reset();
    let (generation, _) = server.book(&reset).unwrap();
    server.panic_commit.store(true, Ordering::SeqCst);
    let panicked =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| server.sync_as("panics")));
    server.panic_commit.store(false, Ordering::SeqCst);
    assert!(panicked.is_err(), "the commit hook panicked");
    assert_eq!(server.revision(), before + 1);
    assert_eq!(server.book(&reset), Some((before + 1, false)));
    let left = server.load_asked(&reset, member_copy(&reset, BEFORE_RESET.1, 6), generation);
    assert!(matches!(left, Err(LoadRefused::Left)), "{left:?}");

    // The snapshot before still serves, so no catalog zone plans until a revision publishes.
    let now = server.now();
    match server.manager().zones().catalog_plan(&catalog_id(), 0, now) {
        Err(CommandError::ZoneState(error)) => assert!(
            error.to_string().contains(&format!(
                "revision {} runs and revision {before} serves",
                before + 1
            )),
            "{error}"
        ),
        other => panic!("not a wait for the publish: {other:?}"),
    }
    let next = server
        .revise(Payload::ReplaceFile {
            path: meta_path(&catalog_id()),
            content: format!("{CATALOG_META}# A second revision.\n"),
        })
        .unwrap();
    assert_eq!(server.live.snapshot().revision, next);
    assert_eq!(stop(&server, &reset), unloaded());
    assert!(!server.copy_file(&reset));
    list(&server, 3, &[AFTER_RESET, ONE]);
    let (_, planned) = applied(server.sync_as("next"));
    assert_eq!(adds(&planned), [id_of(ONE)]);
    assert_eq!(stop(&server, &reset), unloaded());
}

/// Test 13. Names and labels with escapes: a member at `a\.b.partner.example`, one at
/// `x\032y.partner.example`, and one at the label `l\.x`. The written files read back to the same
/// names and labels, so the next plan is empty. Break: the name written from its labels with no
/// escape.
#[test]
fn names_and_labels_with_escapes_read_back() {
    let server = Server::new("");
    let members: [Listed<'_>; 3] = [
        ("m1", "a\\.b.partner.example", &[]),
        ("m2", "x\\032y.partner.example", &[]),
        ("l\\.x", "c.partner.example", &[]),
    ];
    list(&server, 1, &members);
    let (_, planned) = applied(server.sync_as("escapes"));
    assert_eq!(planned.add().len(), 3, "{planned:?}");
    for listed in members {
        let meta = server.meta(&id_of(listed)).unwrap();
        let table: toml::Table = toml::from_str(&meta).unwrap();
        let written = table["name"].as_str().unwrap();
        assert_eq!(name(written), name(listed.1), "{meta}");
        let label = table["member_label"].as_str().unwrap();
        assert_eq!(label, listed.0, "{meta}");
    }
    assert!(ready(server.plan()).is_empty());
}

/// A plan that removes 3 of 4 members waits for a release of its digest: a sync with no release
/// ends `Held`, one with another digest ends `CatalogMoved`, and the release of its digest applies
/// it. A release of a plan that applies at once with another digest ends `CatalogMoved` too.
#[test]
fn a_held_plan_applies_at_its_release() {
    let server = Server::new("");
    let four: [Listed<'_>; 4] = [
        ONE,
        TWO,
        ("m3", "three.partner.example", &[]),
        ("m4", "four.partner.example", &[]),
    ];
    list(&server, 1, &four);
    let (_, first) = applied(server.sync_as("first"));
    let other = *first.digest();
    list(&server, 2, &[ONE]);
    let held = match ended(server.sync_as("held")) {
        SyncEnded::Held(_, held) => {
            assert_eq!(held.reason(), HoldReason::Removals);
            *held.digest()
        }
        other => panic!("not held: {other:?}"),
    };
    let moved = server.sync_command("moved", Some(other));
    let now = server.now();
    let synced = server.manager().zones().submit_catalog_sync(moved, 0, now);
    assert_eq!(
        ended(synced),
        SyncEnded::CatalogMoved {
            named: other,
            plan: held,
        }
    );
    assert!(row(&server, "held").is_none() && row(&server, "moved").is_none());

    let release = server.sync_command("release", Some(held));
    let now = server.now();
    let (_, planned) = applied(
        server
            .manager()
            .zones()
            .submit_catalog_sync(release, 0, now),
    );
    assert_eq!(planned.remove().len(), 3);
    assert!(server.meta(&id_of(TWO)).is_none());

    list(&server, 3, &[ONE, TWO]);
    let ready_digest = *ready(server.plan()).digest();
    let stale = server.sync_command("stale", Some(other));
    let now = server.now();
    let synced = server.manager().zones().submit_catalog_sync(stale, 0, now);
    assert_eq!(
        ended(synced),
        SyncEnded::CatalogMoved {
            named: other,
            plan: ready_digest,
        }
    );
}

/// A sync sent to `submit`, and any entry but its own, is refused before a row, and so is any other
/// payload sent to the entry of the sync. So is a sync inside a batch, and a sync that the refusal
/// of a route names, with no row and no revision spent. Break: only the outer payload checked.
/// Second break: no check of a sync in the refusal of a route.
#[test]
fn a_sync_goes_through_its_own_entry_alone() {
    let server = Server::new("");
    list(&server, 1, &[ONE]);
    let count = rows(&server);
    let command = server.sync_command("sent", None);
    let now = server.now();
    let refused = server.manager().submit(command, now);
    match refused {
        Err(CommandError::Invalid(error)) => assert!(
            error
                .to_string()
                .contains("goes through submit_catalog_sync"),
            "{error}"
        ),
        other => panic!("not refused: {other:?}"),
    }
    assert!(row(&server, "sent").is_none());
    assert_eq!(rows(&server), count);
    let other = Command {
        id: id("other"),
        origin: ChangeOrigin::Filesystem,
        revision: None,
        payload: Payload::DeleteFile {
            path: meta_path(&catalog_id()),
        },
    };
    let now = server.now();
    let refused = server.manager().zones().submit_catalog_sync(other, 0, now);
    assert!(
        matches!(refused, Err(CommandError::Invalid(_))),
        "{refused:?}"
    );
    assert!(server.meta(&catalog_id()).is_some());

    // A sync inside a batch or a thaw at any depth, and a sync that the refusal of a route
    // records, are refused before a row and before a revision.
    let base = server.revision();
    let sync = || Payload::CatalogSync {
        catalog: catalog_id(),
        release: None,
    };
    let thaw = crate::generation::ThawRecord {
        zone: catalog_id().to_string(),
        sequence: 2,
        serial_before: dns_proto::Serial::new(1),
        serial_after: dns_proto::Serial::new(1),
        time: 1,
        command: [1; 16],
        bumped_from: None,
    };
    let nested = [
        Payload::Batch(vec![sync()]),
        Payload::Batch(vec![Payload::Batch(vec![sync()])]),
        Payload::Thaw {
            zone: catalog_id(),
            files: vec![sync()],
            thaw,
        },
    ];
    for payload in nested {
        let command = Command {
            id: id("nested"),
            origin: ChangeOrigin::Filesystem,
            revision: None,
            payload,
        };
        let now = server.now();
        match server.manager().submit(command, now) {
            Err(CommandError::Invalid(error)) => assert!(
                error
                    .to_string()
                    .contains("goes through submit_catalog_sync"),
                "{error}"
            ),
            other => panic!("not refused: {other:?}"),
        }
        assert!(row(&server, "nested").is_none());
    }
    let keyed = server.sync_command("keyed", None);
    let now = server.now();
    let refused =
        server
            .manager()
            .refuse_on(Some(&keyed), None, None, "a refusal of a test", base, now);
    assert!(
        matches!(refused, Err(CommandError::Invalid(_))),
        "{refused:?}"
    );
    assert!(row(&server, "keyed").is_none());
    assert_eq!(rows(&server), count);
    let next = server
        .revise(Payload::CreateFile {
            path: PathBuf::from("notes/next.md"),
            content: String::from("next\n"),
        })
        .unwrap();
    assert_eq!(next, base + 1, "no revision was spent");
    server.synced();
}
