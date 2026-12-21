//! A try over encrypted primaries held at a point of its life: a panic of the loop while a send
//! waits in its gate, a zone made again while its old try runs, two zones of one primary at their
//! transfers, and a try whose gate failed while every place of its primary is taken. With no
//! clients, an encrypted zone prepares no try at all.

use std::sync::atomic::Ordering;

use resolver::xot::{PrimaryPolicy, XotClients, ZoneTls};
use tadoru_core::{EncryptedPrimary, UnixSeconds};
use tokio::time::Instant;

use super::super::attempt::{Channel, Linked, Prepared, Sessions, Tried, Way, Why};
use super::super::{Definition, Followed, Job, Task};
use super::xot::*;
use super::*;

/// What a direct try of `copy.test` of the revision in force takes: its id, its definition and
/// its turns, read now.
fn inputs(running: &Running) -> (ZoneId, Definition, (u64, u64, u64, Channel)) {
    let (zone, snapshot) = (zone_id("copy.test"), running.live.snapshot());
    let secondary = running
        .manager
        .zones()
        .secondaries(&snapshot)
        .unwrap()
        .into_iter()
        .find(|secondary| secondary.id() == &zone)
        .unwrap();
    let book = running
        .manager
        .zones()
        .secondary_book(&snapshot, &zone, secondary.channel().encrypted())
        .unwrap();
    let channel = Channel {
        turn: book.channel_turn,
        cell: book.channel_cell.clone(),
    };
    let turns = (1, book.generation, book.key_turn, channel);
    (zone, Definition::of(&secondary), turns)
}

/// A panic of the loop of the task while a send of a try over TLS waits in its gate. The gates
/// fail from the panic on, with no stop yet, and a stop does not return while the send waits.
/// Once the gate goes on, it fails, the stop returns, and the primary saw the SOA query alone. On
/// the real clock and on threads of their own, as a gate that waits holds its thread. Breaks: no
/// close at the panic (the flag of the stop never set); no join of the jobs at the panic (the
/// stop returns while the send waits).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::await_holding_lock)]
async fn a_panic_of_the_loop_leaves_no_send_after_the_stop() {
    let (authority, clients) = trusted();
    let source = source(10).await;
    let tls = TlsPrimary::start(ip(2), &source, dot(&authority)).await;
    let zones = [("copy.test", encrypted(&[tls.entry()], ""))];
    let (_dir, manager, _live, watching) = super::stop::watching_over(&zones, Some(clients));
    let shared = Arc::clone(&watching.shared);
    let transfer = shared.hooks.before_transfer.lock().await;
    soon("the transfer at its hook", || {
        shared.hooks.transfer_calls.load(Ordering::SeqCst) == 1
    })
    .await;
    let pause = Arc::clone(&shared.hooks.gate_pause);
    let held = pause.hold();
    let asked = pause.asked();
    drop(transfer);
    soon("the send of the AXFR in its gate", || pause.asked() > asked).await;
    let next = shared.hooks.turns.load(Ordering::SeqCst) + 1;
    shared.hooks.panic_turn.store(next, Ordering::SeqCst);
    let other = meta("other.test", &[tls.relay.address], "");
    let wake = Payload::CreateFile {
        path: meta_path("other.test"),
        content: other,
    };
    manager
        .submit(command("wake", wake), UnixSeconds::new(NOW + 20))
        .unwrap();
    soon("the gates failed by the panic", || {
        shared.stop.revoked.load(Ordering::SeqCst)
    })
    .await;
    let stopping = tokio::spawn(watching.stop());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !stopping.is_finished(),
        "the stop returned while a send waited"
    );
    drop(held);
    tokio::time::timeout(Duration::from_secs(10), stopping)
        .await
        .expect("the stop did not return")
        .unwrap();
    soon("the end of the connection", || {
        tls.fake.seen_now().len() == 1
    })
    .await;
    assert_eq!(
        tls.fake.seen_now()[0].queries.len(),
        1,
        "a send after the panic"
    );
}

/// The handshakes of the connections of `primary` so far, as words.
fn handshakes(primary: &TlsPrimary) -> Vec<String> {
    let seen = primary.fake.seen_now();
    seen.iter().map(|seen| format!("{:?}", seen.kind)).collect()
}

/// The TLS of a zone goes back only to the life of the zone that its try started for. (a) The
/// control: within one life, a change of the pins away and back between two tries keeps it, and
/// the next try resumes. (b) A try runs on, held at its end, while the zone is deleted and made
/// again. Its TLS goes with it, and the first try of the zone made again makes a full handshake.
/// Break: the end of a try gives its TLS to the zone whatever its incarnation (a resumption).
#[tokio::test(start_paused = true)]
async fn a_zone_made_again_takes_no_session_of_its_old_try() {
    let (authority, clients) = trusted();
    let source = source(10).await;
    let primary = TlsPrimary::start(ip(2), &source, dot(&authority)).await;
    let text = encrypted(&[primary.entry()], "");
    let _still = Still::hold();
    let running = started_xot(&[("copy.test", text.clone())], clients);
    ended_held(&running, 1).await;
    let pin = dns_proto::KeyPin::new([7; 32]);
    let pinned = encrypted(&[primary.entry()], &format!("primary_pins = [\"{pin}\"]\n"));
    for (name, content) in [("away", pinned), ("back", text.clone())] {
        let path = meta_path("copy.test");
        running.revise(name, Payload::ReplaceFile { path, content });
    }
    ended_held(&running, 2).await;
    soon("the second connection", || {
        primary.fake.seen_now().len() == 2
    })
    .await;
    assert_eq!(handshakes(&primary), ["Some(Full)", "Some(Resumed)"]);

    let ending = running.shared.hooks.hold_try_end.lock().await;
    past_the_next_check(&running).await;
    soon("the third connection", || {
        primary.fake.seen_now().len() == 3
    })
    .await;
    let path = meta_path("copy.test");
    running.revise("gone", Payload::DeleteFile { path });
    soon("the task lets the zone go", || {
        running.state("copy.test") == CopyState::Pending
    })
    .await;
    let path = meta_path("copy.test");
    running.revise(
        "again",
        Payload::CreateFile {
            path,
            content: text,
        },
    );
    soon("the task follows the zone again", || {
        running.report("copy.test").is_some()
    })
    .await;
    drop(ending);
    soon("the first connection of the zone made again", || {
        primary.fake.seen_now().len() == 4
    })
    .await;
    assert_eq!(handshakes(&primary)[2..], ["Some(Resumed)", "Some(Full)"]);
}

/// The TLS of a zone for the in-memory tests: of fresh clients, for one entry.
fn zone_tls() -> ZoneTls {
    let (_, clients) = trusted();
    let entry = EncryptedPrimary::parse("tls://primary.test:853 (127.0.0.2)").unwrap();
    ZoneTls::new(&clients, PrimaryPolicy::new(vec![entry], Vec::new(), false)).unwrap()
}

/// The end of a try with the TLS of its zone, as the set of jobs gives it: the TLS goes to the
/// zone where its incarnation is the one of the try, and nowhere else. Break: no check of the
/// incarnation (the zone of incarnation 2 takes the TLS of a try of 1).
#[tokio::test(start_paused = true)]
async fn the_end_of_a_try_gives_its_tls_to_its_own_life_alone() {
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let mut task = Task::default();
    let id = zone_id("copy.test");
    let definition = super::notified::definition_of("copy.test", &[ip_port(2)]);
    task.followed.insert(
        id.clone(),
        Followed::first(2, definition, None, None, (now, false)),
    );
    for (incarnation, kept) in [(1, "Sessions(false)"), (2, "Sessions(true)")] {
        let job = tokio::spawn(async {});
        let ended = Job::Tried(
            id.clone(),
            incarnation,
            Box::new(Tried::stopped("a try")),
            Sessions::of(zone_tls()),
        );
        task.joined(Ok((job.id(), ended)), now);
        let sessions = std::mem::take(&mut task.followed.get_mut(&id).unwrap().sessions);
        assert_eq!(format!("{sessions:?}"), kept, "a try of {incarnation}");
    }
}

/// The address `127.0.0.last` at port 853.
fn ip_port(last: u8) -> SocketAddr {
    SocketAddr::new(ip(last).into(), 853)
}

/// Two zones of one primary over TLS each hold one place of it, with their link: both
/// tries reach their transfers while both places are taken, and both load once they go on.
/// Break: a transfer over a link that takes a place of its own (one try never reaches its
/// transfer).
#[tokio::test(start_paused = true)]
async fn two_zones_of_one_primary_hold_one_place_each() {
    let (authority, clients) = trusted();
    let served = Served {
        timers: TIMERS,
        ..Served::at(10)
    };
    let source = Primary::new(&[("copy.test", served.clone()), ("other.test", served)]).await;
    let primary = TlsPrimary::start(ip(2), &source, dot(&authority)).await;
    let text = encrypted(&[primary.entry()], "");
    let other = text.replace("copy.test", "other.test");
    let _still = Still::hold();
    let running = started_xot(&[("copy.test", text), ("other.test", other)], clients);
    let shared = Arc::clone(&running.shared);
    let transfer = shared.hooks.before_transfer.lock().await;
    soon("both transfers at their hook", || {
        shared.hooks.transfer_calls.load(Ordering::SeqCst) == 2
    })
    .await;
    assert_eq!(free(&shared.places, primary.relay.address), 0);
    drop(transfer);
    soon("both loads", || {
        running.served("copy.test").0 == Some(10) && running.served("other.test").0 == Some(10)
    })
    .await;
}

/// A try whose gate failed waits for no place of its primary: with both places of A taken, and
/// other pins published after the read of its book, the try ends at once with the words of a
/// revision, and its clock did not move. Break: the gate asked after the place (the try waits
/// its whole time for a place, and A fails for want of one).
#[tokio::test(start_paused = true)]
async fn a_withdrawn_try_waits_for_no_place() {
    let (authority, clients) = trusted();
    let source = source(10).await;
    let a = TlsPrimary::start(ip(2), &source, dot(&authority)).await;
    let running = started(&[("copy.test", encrypted(&[a.entry()], ""))]);
    running.tries_end(1, Duration::from_secs(60)).await;
    let (zone, definition, turns) = inputs(&running);
    let pin = dns_proto::KeyPin::new([7; 32]);
    let content = encrypted(&[a.entry()], &format!("primary_pins = [\"{pin}\"]\n"));
    let path = meta_path("copy.test");
    running.revise("pins", Payload::ReplaceFile { path, content });
    let until = Instant::now() + TRY_LIMIT;
    let places = &running.shared.places;
    let _taken = [
        places.take(a.relay.address, until).await.unwrap(),
        places.take(a.relay.address, until).await.unwrap(),
    ];
    let mut linked = Linked {
        clients: Some(clients),
        ..Linked::default()
    };
    let start = Instant::now();
    let tried = crate::secondary::attempt::attempt_linked(
        Arc::clone(&running.shared),
        resolver::UpstreamClient::new(),
        zone,
        turns,
        definition,
        Way::Whole,
        Ok(None),
        &mut linked,
    )
    .await;
    assert_eq!(
        tried.detail(),
        format!(
            "{}: a revision changed how the zone asks its primaries, so nothing more went out",
            a.relay.address
        )
    );
    assert_eq!(Instant::now(), start, "the try waited");
    assert_eq!(a.relay.accepts(), 0);
}

/// With no clients of TLS and QUIC, an encrypted zone prepares no try: it ends with the reason of
/// a zone that no client serves, so no step asks its primaries over plain DNS. Break: no try
/// prepared, as for a plain zone (`Ok(None)`).
#[tokio::test(start_paused = true)]
async fn with_no_clients_an_encrypted_zone_prepares_no_try() {
    let entry = String::from("tls://primary.test:853 (127.0.0.2)");
    let running = started(&[("copy.test", encrypted(&[entry], ""))]);
    let (_, definition, _) = inputs(&running);
    let prepared = Prepared::of(&definition, &mut Linked::default());
    assert!(matches!(prepared, Err(Why::Encrypted)));
    let clients = Some(XotClients::new(
        resolver::testing::xot::Authority::new().roots(),
    ));
    let mut linked = Linked {
        clients,
        ..Linked::default()
    };
    assert!(matches!(
        Prepared::of(&definition, &mut linked),
        Ok(Some(_))
    ));
}
