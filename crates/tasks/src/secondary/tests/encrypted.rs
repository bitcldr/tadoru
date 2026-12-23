//! A secondary whose primaries are encrypted, where the refresh task has no client of TLS or QUIC:
//! each try ends at once with nothing sent, and a revision that makes a zone encrypted while a
//! plain try runs stops that try at its next send and refuses its late result. Each case uses the
//! same address and port before and after the switch, so only the channel tells them apart.

use super::*;
use crate::secondary::attempt::{Channel, Way};

/// The timers of the copy: a refresh of 300 seconds, a retry of 60, and an expire of 7,200.
const TIMERS: (u32, u32, u32) = (300, 60, 7200);

/// One try that a test drives itself, with no client of TLS or QUIC.
async fn attempt(
    shared: Arc<Shared>,
    client: resolver::UpstreamClient,
    id: ZoneId,
    turns: (u64, u64, u64, Channel),
    definition: crate::secondary::Definition,
    way: Way,
    signing: crate::signing::Signing,
) -> crate::secondary::attempt::Tried {
    let linked = &mut crate::secondary::attempt::Linked::default();
    crate::secondary::attempt::attempt_linked(
        shared, client, id, turns, definition, way, signing, linked,
    )
    .await
}

/// The `zone.toml` of `copy.test` with its one primary at `primary` over TLS, the same address and
/// port as the plain primary.
fn encrypted_meta(primary: SocketAddr) -> String {
    format!(
        "name = \"copy.test\"\nkind = \"secondary\"\nprimaries = [\"tls://{}:{}\"]\n",
        primary.ip(),
        primary.port()
    )
}

/// The revision that makes `copy.test` take its copy over TLS from `primary`, or plain again.
fn switch(running: &Running, primary: SocketAddr, encrypted: bool) {
    let content = match encrypted {
        true => encrypted_meta(primary),
        false => meta("copy.test", &[primary], ""),
    };
    running.revise(
        if encrypted { "to-tls" } else { "to-plain" },
        Payload::ReplaceFile {
            path: meta_path("copy.test"),
            content,
        },
    );
}

/// The words of the copy of `copy.test` that the applier kept on the disk.
fn checked_text(running: &Running) -> Option<String> {
    let path = zone_store::secondary_copies::checked_path(
        &running.shared.state_root,
        &zone_id("copy.test"),
    );
    std::fs::read_to_string(path).ok()
}

/// A plain secondary of `copy.test` at serial 10 that took its first copy.
async fn loaded() -> (Primary, Running) {
    let primary = Primary::new(&[(
        "copy.test",
        Served {
            timers: TIMERS,
            ..Served::at(10)
        },
    )])
    .await;
    let running = started(&[("copy.test", meta("copy.test", &[primary.address], ""))]);
    running.tries_end(1, Duration::from_secs(60)).await;
    assert_eq!(running.last("copy.test").0, CopyOutcome::Loaded);
    (primary, running)
}

/// Advance the clock past the next check of `copy.test`.
async fn to_the_next_check(running: &Running) {
    let due = running.tried("copy.test").next_check_at.unwrap();
    let before = running.shared.wall.now();
    tokio::time::advance(due.duration_since(before).unwrap() + Duration::from_secs(1)).await;
}

/// A try of a zone with encrypted primaries ends at once with `tls-unserved`, and the primary
/// hears nothing. The control: the same zone with the plain primary asks it. Break: the gate of a
/// new try never ends a try.
#[tokio::test(start_paused = true)]
async fn a_try_of_an_encrypted_zone_sends_nothing() {
    let primary = Primary::new(&[(
        "copy.test",
        Served {
            timers: TIMERS,
            ..Served::at(10)
        },
    )])
    .await;
    let running = started(&[("copy.test", encrypted_meta(primary.address))]);
    running.tries_end(1, Duration::from_secs(60)).await;
    let (outcome, _, detail, _) = running.last("copy.test");
    assert_eq!(outcome, CopyOutcome::Failed);
    assert!(
        detail.contains("tls-unserved: the primaries of the zone are encrypted"),
        "{detail}"
    );
    assert_eq!(primary.queries(), 0, "a query went to the primary");
    let (control, running) = loaded().await;
    assert!(control.queries() > 0);
    drop(running);
}

/// A zone that turns encrypted keeps its copy until its deadline, and then expires: the gate of a
/// try stops no expiry. The clock goes past the next check, so a try runs over the switch. Break:
/// the gate stops the expiry too.
#[tokio::test(start_paused = true)]
async fn an_encrypted_zone_expires_at_its_deadline() {
    let (primary, running) = loaded().await;
    let deadline = running.deadline("copy.test");
    switch(&running, primary.address, true);
    to_the_next_check(&running).await;
    running
        .until(
            "a try over the switch",
            Duration::from_secs(120),
            |running| running.last("copy.test").2.contains("tls-unserved"),
        )
        .await;
    assert_eq!(running.served("copy.test").0, Some(10));
    assert_eq!(running.deadline("copy.test"), deadline);
    let now = running.shared.wall.now();
    tokio::time::advance(deadline.duration_since(now).unwrap() + Duration::from_secs(5)).await;
    running
        .until("the expiry", Duration::from_secs(120), |running| {
            running.state("copy.test") == CopyState::Expired
        })
        .await;
}

/// (a) The same serial. A plain check is held before its call of the applier, a revision makes the
/// zone encrypted at the same address and port, and the check goes on: the applier refuses it, so
/// the deadline and the file of the last check stay. The try after it ends with `tls-unserved`.
/// Break: the lock skips the channel turn.
#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)]
async fn a_check_that_a_switch_crossed_moves_no_deadline() {
    let (primary, running) = loaded().await;
    let (deadline, checked) = (running.deadline("copy.test"), checked_text(&running));
    let held = running.shared.hooks.before_check.lock().unwrap();
    to_the_next_check(&running).await;
    until_stopped("the check at its call of the applier", || {
        running.shared.hooks.checks.load(Ordering::SeqCst) == 1
    })
    .await;
    switch(&running, primary.address, true);
    drop(held);
    // The refused check ends try 2, and the revision starts try 3 at once.
    until_stopped("the try after the switch", || running.ended() >= 3).await;
    assert!(running.last("copy.test").2.contains("tls-unserved"));
    assert_eq!(running.deadline("copy.test"), deadline);
    assert_eq!(checked_text(&running), checked);
}

/// (b) A newer serial. A plain try is held after its check and before its transfer, a revision
/// makes the zone encrypted at the same address and port, and the try goes on: the client asks the
/// gate right before it connects, so the primary takes no TCP connect and hears no query over TCP,
/// and nothing loads. Breaks: the transfer with the open gate; the gate of a send always holds; no
/// gate check before the connect of the transfer, where the primary takes one TCP connect.
#[tokio::test(start_paused = true)]
async fn a_transfer_that_a_switch_crossed_sends_no_octet() {
    let (primary, running) = loaded().await;
    primary.set("copy.test", |served| served.serial = 11);
    let held = running.shared.hooks.before_transfer.lock().await;
    let calls = running.shared.hooks.transfer_calls.load(Ordering::SeqCst);
    to_the_next_check(&running).await;
    until_stopped("the transfer before its call of the client", || {
        running.shared.hooks.transfer_calls.load(Ordering::SeqCst) == calls + 1
    })
    .await;
    let before = primary.transfers_of("copy.test");
    let accepts = primary.accepts_before_a_control().await;
    switch(&running, primary.address, true);
    drop(held);
    until_stopped("the try after the switch", || running.ended() >= 3).await;
    assert!(running.last("copy.test").2.contains("tls-unserved"));
    assert_eq!(
        primary.transfers_of("copy.test"),
        before,
        "a query over TCP went out"
    );
    // The control of the count before is one more connection.
    assert_eq!(
        primary.accepts_before_a_control().await,
        accepts + 1,
        "a TCP connect went out"
    );
    assert_eq!(running.served("copy.test").0, Some(10));
}

/// A plain try whose gate fails while it waits before its transfer, with no socket left in the
/// budget of its client, stops as revoked: the try asks the gate before the client, so it ends
/// with the words of a withdrawn primary and asks no next primary. Without that check, the client
/// fails first with no socket left, and the try goes on to the next primary. Break: no gate check
/// of the try before the transfer.
#[tokio::test(start_paused = true)]
async fn a_revoked_transfer_with_a_full_budget_stops_as_revoked() {
    let (primary, running) = loaded().await;
    let (zone, snapshot) = (zone_id("copy.test"), running.live.snapshot());
    let plain = secondary_of(&running, &snapshot);
    let mut definition = crate::secondary::Definition::of(&plain);
    // A second primary, which a try that goes on would name.
    let next = Primary::new(&[("copy.test", Served::at(11))]).await;
    definition.primaries = vec![primary.address, next.address];
    let book = running
        .manager
        .zones()
        .secondary_book(&snapshot, &zone, plain.channel().encrypted())
        .unwrap();
    let channel = Channel {
        turn: book.channel_turn,
        cell: book.channel_cell.clone(),
    };
    assert_eq!(channel.turn, channel.cell.now());
    let client = resolver::UpstreamClient::new().with_budget(resolver::SocketBudget::new(0));
    let held = running.shared.hooks.before_transfer.lock().await;
    let calls = running.shared.hooks.transfer_calls.load(Ordering::SeqCst);
    let try_once = attempt(
        Arc::clone(&running.shared),
        client,
        zone.clone(),
        (1, book.generation, book.key_turn, channel),
        definition,
        Way::Whole,
        Ok(None),
    );
    let revoke = async {
        until_stopped("the transfer before its call of the client", || {
            running.shared.hooks.transfer_calls.load(Ordering::SeqCst) == calls + 1
        })
        .await;
        switch(&running, primary.address, true);
        drop(held);
    };
    let (tried, ()) = tokio::join!(try_once, revoke);
    assert_eq!(
        tried.detail(),
        format!(
            "{at}: {at}: {}",
            resolver::gate::Withdrawn,
            at = primary.address
        )
    );
    assert_eq!(next.queries(), 0, "the try asked the next primary");
}

/// A plain try that a revision stops while it waits for a place of its primary ends at the next
/// poll of its gate, with the words of a withdrawn primary, and asks no next primary. Both places
/// of the primary are taken, and the clock is held, so only the test moves it: the revision comes
/// once the try waits in the queue of the places, and one poll later the try is over. Break: no
/// ask of the gate while the try waits for a place (it is still waiting after the poll).
#[tokio::test(start_paused = true)]
async fn a_revoked_try_waits_for_no_place() {
    let (primary, running) = loaded().await;
    let (zone, snapshot) = (zone_id("copy.test"), running.live.snapshot());
    let plain = secondary_of(&running, &snapshot);
    let mut definition = crate::secondary::Definition::of(&plain);
    let next = Primary::new(&[("copy.test", Served::at(11))]).await;
    definition.primaries = vec![primary.address, next.address];
    let book = running
        .manager
        .zones()
        .secondary_book(&snapshot, &zone, plain.channel().encrypted())
        .unwrap();
    let channel = Channel {
        turn: book.channel_turn,
        cell: book.channel_cell.clone(),
    };
    let until = tokio::time::Instant::now() + crate::secondary::TRY_LIMIT;
    let places = &running.shared.places;
    let _taken = [
        places.take(primary.address, until).await.unwrap(),
        places.take(primary.address, until).await.unwrap(),
    ];
    let still = xot::Still::hold();
    let start = tokio::time::Instant::now();
    let try_once = tokio::spawn(attempt(
        Arc::clone(&running.shared),
        resolver::UpstreamClient::new(),
        zone.clone(),
        (1, book.generation, book.key_turn, channel),
        definition,
        Way::Whole,
        Ok(None),
    ));
    xot::soon("the try in the queue of the places", || {
        xot::waiting(places, primary.address) == 1
    })
    .await;
    switch(&running, primary.address, true);
    tokio::time::advance(crate::secondary::attempt::GATE_POLL).await;
    xot::soon("the end of the try one poll after the revision", || {
        try_once.is_finished()
    })
    .await;
    drop(still);
    let tried = try_once.await.unwrap();
    assert_eq!(
        tried.detail(),
        format!(
            "{at}: {at}: {}",
            resolver::gate::Withdrawn,
            at = primary.address
        )
    );
    assert_eq!(
        tokio::time::Instant::now() - start,
        crate::secondary::attempt::GATE_POLL,
        "the clock moved past the hand of the test"
    );
    assert_eq!(xot::waiting(places, primary.address), 0, "the wait stayed");
    assert_eq!(next.queries(), 0, "the try asked the next primary");
}

/// A place that comes free after the gate of a waiting try failed, and before its next poll, goes
/// back at once: the try takes no place and the primary keeps both free. Break: the end of the
/// wait gives its place with no ask of the gate.
#[tokio::test(start_paused = true)]
async fn a_place_freed_after_a_withdrawal_goes_back() {
    let places = Places::default();
    let primary = SocketAddr::from(([192, 0, 2, 1], 53));
    let until = tokio::time::Instant::now() + crate::secondary::TRY_LIMIT;
    let taken = [
        places.take(primary, until).await.unwrap(),
        places.take(primary, until).await.unwrap(),
    ];
    let open = std::sync::atomic::AtomicBool::new(true);
    let gate = || open.load(Ordering::SeqCst);
    let still = xot::Still::hold();
    let free = async {
        xot::soon("the wait in the queue of the places", || {
            xot::waiting(&places, primary) == 1
        })
        .await;
        open.store(false, Ordering::SeqCst);
        drop(taken);
    };
    let (taking, ()) = tokio::join!(places.take_while(primary, until, &gate), free);
    drop(still);
    assert!(taking.is_err(), "the try took a place");
    assert_eq!(
        xot::free(&places, primary),
        crate::secondary::PER_PRIMARY,
        "a place stayed taken"
    );
}

/// (c) A late load. A plain transfer of serial 11 ends and is held before its load, a revision
/// makes the zone encrypted, and the load goes on: the applier refuses it, so the copy and its
/// deadline stay. Break: the lock skips the channel turn.
#[tokio::test(start_paused = true)]
#[allow(clippy::await_holding_lock)]
async fn a_load_that_a_switch_crossed_changes_nothing() {
    let (primary, running) = loaded().await;
    let deadline = running.deadline("copy.test");
    primary.set("copy.test", |served| served.serial = 11);
    let held = running.shared.hooks.before_load.lock().unwrap();
    let loads = running.shared.hooks.loads.load(Ordering::SeqCst);
    to_the_next_check(&running).await;
    until_stopped("the load before its call of the applier", || {
        running.shared.hooks.loads.load(Ordering::SeqCst) == loads + 1
    })
    .await;
    switch(&running, primary.address, true);
    drop(held);
    until_stopped("the try after the switch", || running.ended() >= 3).await;
    assert!(running.last("copy.test").2.contains("tls-unserved"));
    assert_eq!(running.served("copy.test").0, Some(10));
    assert_eq!(running.deadline("copy.test"), deadline);
}

/// (d) A switch and back. A plain try is held before its transfer while two revisions make the
/// zone encrypted and then plain again: the zone is plain when the try goes on, and its gate stops
/// the request all the same, because the turn moved. The primary goes silent first, so the try
/// that the revision starts sends no transfer either. Break: the gate reads the channel in force
/// alone, not the turn.
#[tokio::test(start_paused = true)]
async fn a_switch_and_back_still_stops_the_old_try() {
    let (primary, running) = loaded().await;
    primary.set("copy.test", |served| served.serial = 11);
    let held = running.shared.hooks.before_transfer.lock().await;
    let calls = running.shared.hooks.transfer_calls.load(Ordering::SeqCst);
    to_the_next_check(&running).await;
    until_stopped("the transfer before its call of the client", || {
        running.shared.hooks.transfer_calls.load(Ordering::SeqCst) == calls + 1
    })
    .await;
    let (before, ended) = (primary.transfers_of("copy.test"), running.ended());
    switch(&running, primary.address, true);
    switch(&running, primary.address, false);
    primary.set("copy.test", |served| served.silent = true);
    drop(held);
    until_stopped("the end of the held try", || running.ended() > ended).await;
    assert_eq!(
        primary.transfers_of("copy.test"),
        before,
        "a query over TCP went out"
    );
    assert_eq!(running.served("copy.test").0, Some(10));
}

/// (e) A try of a plain revision that a switch passed, as a task that is slow to follow starts it:
/// its definition comes from the plain revision, and its book is read once the revision in force
/// makes the zone encrypted. The book gives it a turn that no cell holds, so its gate stops its
/// first send, and the primary hears no query. The read of the task keeps that turn for the try.
/// The control: the same try with the book read before the switch asks the primary. Breaks: the
/// book gives an encrypted zone the turn of its cell; the read of the task takes the turn of the
/// cell in place of the turn of the book.
#[tokio::test(start_paused = true)]
async fn a_try_of_a_plain_revision_that_a_switch_passed_sends_nothing() {
    let (primary, running) = loaded().await;
    let (zone, followed) = (zone_id("copy.test"), running.live.snapshot());
    let plain = running
        .manager
        .zones()
        .secondaries(&followed)
        .unwrap()
        .into_iter()
        .find(|secondary| secondary.id() == &zone)
        .unwrap();
    let definition = crate::secondary::Definition::of(&plain);
    let tried = |control: bool| {
        let book = running
            .manager
            .zones()
            .secondary_book(&followed, &zone, plain.channel().encrypted())
            .unwrap();
        let channel = crate::secondary::attempt::Channel {
            turn: book.channel_turn,
            cell: book.channel_cell.clone(),
        };
        assert_eq!(control, book.channel_turn == channel.cell.now());
        attempt(
            Arc::clone(&running.shared),
            resolver::UpstreamClient::new(),
            zone.clone(),
            (1, book.generation, book.key_turn, channel),
            definition.clone(),
            crate::secondary::attempt::Way::Checked,
            Ok(None),
        )
    };
    let before = primary.queries();
    let _ = tried(true).await;
    assert!(primary.queries() > before, "the control asked nothing");
    switch(&running, primary.address, true);
    let read = crate::secondary::read(&running.shared, Arc::clone(&followed))
        .await
        .unwrap();
    let channel = read.channels.get(&zone).unwrap();
    assert_ne!(
        channel.turn,
        channel.cell.now(),
        "the read of a plain revision that the switch passed gives a turn that its cell holds"
    );
    let before = primary.queries();
    let _ = tried(false).await;
    assert_eq!(primary.queries(), before, "a plain query went out");
}

/// The secondary `copy.test` of `snapshot`, as the read of the task gives it.
fn secondary_of(
    running: &Running,
    snapshot: &settings::Snapshot,
) -> settings::zones::SecondaryZone {
    let zone = zone_id("copy.test");
    running
        .manager
        .zones()
        .secondaries(snapshot)
        .unwrap()
        .into_iter()
        .find(|secondary| secondary.id() == &zone)
        .unwrap()
}

/// The channel of `copy.test` that the real read of the task gives for `snapshot`.
async fn read_channel(running: &Running, snapshot: &Arc<settings::Snapshot>) -> Channel {
    let read = crate::secondary::read(&running.shared, Arc::clone(snapshot))
        .await
        .unwrap();
    read.channels.get(&zone_id("copy.test")).unwrap().clone()
}

/// One try of `copy.test` driven directly, with `channel` and `definition`, in `way`.
async fn tried_with(
    running: &Running,
    channel: Channel,
    definition: crate::secondary::Definition,
    way: Way,
) -> crate::secondary::attempt::Tried {
    let book = running
        .manager
        .zones()
        .secondary_book(&running.live.snapshot(), &zone_id("copy.test"), None)
        .unwrap();
    attempt(
        Arc::clone(&running.shared),
        resolver::UpstreamClient::new(),
        zone_id("copy.test"),
        (1, book.generation, book.key_turn, channel),
        definition,
        way,
        Ok(None),
    )
    .await
}

/// The three forms of a revision that keeps `copy.test` encrypted at `primary` and changes its
/// channel: other pins, other entries, and the flag of the client certificate turned.
fn forms(primary: SocketAddr) -> [(&'static str, String); 3] {
    let tls = encrypted_meta(primary);
    let pin = dns_proto::KeyPin::new([7; 32]);
    [
        ("other-pins", format!("{tls}primary_pins = [\"{pin}\"]\n")),
        (
            "other-entries",
            String::from(
                "name = \"copy.test\"\nkind = \"secondary\"\nprimaries = [\"tls://192.0.2.54:853\"]\n",
            ),
        ),
        (
            "client-flag",
            format!("{tls}primary_client_certificate = true\n"),
        ),
    ]
}

/// Through the real read of the task: in each form, the read of the encrypted revision S1
/// after the publish of S2 gives a turn that its cell does not hold, and the read of S2 gives the
/// turn of the cell. Break: a grant with no compare, where the read of S1 holds the turn of the
/// cell.
#[tokio::test(start_paused = true)]
async fn a_read_of_a_channel_that_a_publish_changed_holds_no_turn() {
    let primary = Primary::new(&[("copy.test", Served::at(10))]).await;
    // The forms whose read of S1 after the publish held the turn of the cell.
    let mut sent = Vec::new();
    for (name, content) in forms(primary.address) {
        let running = started(&[("copy.test", encrypted_meta(primary.address))]);
        let before = running.live.snapshot();
        let held = read_channel(&running, &before).await;
        assert_eq!(held.turn, held.cell.now(), "{name}: the read of S1 before");
        running.revise(
            name,
            Payload::ReplaceFile {
                path: meta_path("copy.test"),
                content,
            },
        );
        let after = running.live.snapshot();
        let stale = read_channel(&running, &before).await;
        if stale.turn == stale.cell.now() {
            sent.push(name);
        }
        let fresh = read_channel(&running, &after).await;
        assert_eq!(fresh.turn, fresh.cell.now(), "{name}: the read of S2");
    }
    assert!(
        sent.is_empty(),
        "the read of S1 after the publish held its turn: {sent:?}"
    );
    assert_eq!(primary.queries(), 0, "a query went to the primary");
}

/// The plain form of a publish between a snapshot and its try: the encrypted revision S1, then S2
/// makes `copy.test` plain at the same address. A try with the read and the definition of S1 ends
/// with `tls-unserved`, and one with the read and the definition of S2 commits a copy from the
/// plain primary. The forms that stay encrypted need the TLS clients of the task, which come
/// later. Breaks: a grant with no compare, where the read of S1 holds the turn of the cell; the
/// read of S2 denied.
#[tokio::test(start_paused = true)]
async fn a_try_with_the_read_of_its_own_revision_loads_after_a_switch() {
    let primary = Primary::new(&[("copy.test", Served::at(10))]).await;
    let running = started(&[("copy.test", encrypted_meta(primary.address))]);
    running.tries_end(1, Duration::from_secs(60)).await;
    let before = running.live.snapshot();
    switch(&running, primary.address, false);
    let after = running.live.snapshot();
    let stale = read_channel(&running, &before).await;
    assert_ne!(stale.turn, stale.cell.now());
    let definition = crate::secondary::Definition::of(&secondary_of(&running, &before));
    let tried = tried_with(&running, stale, definition, Way::Checked).await;
    assert!(
        tried.detail().contains("tls-unserved"),
        "{}",
        tried.detail()
    );
    let fresh = read_channel(&running, &after).await;
    assert_eq!(fresh.turn, fresh.cell.now());
    let definition = crate::secondary::Definition::of(&secondary_of(&running, &after));
    // The task starts a try of its own at the switch, which can load first: then this one finds
    // the copy current. Either way it asked the plain primary and committed.
    let tried = tried_with(&running, fresh, definition, Way::Checked).await;
    assert!(
        matches!(tried.outcome, CopyOutcome::Loaded | CopyOutcome::Current),
        "{}",
        tried.detail()
    );
    assert_eq!(tried.primary, Some(primary.address));
}

/// The liveness of the grant of the channel turn: for each secondary of a set (plain, encrypted by
/// name, by pins, with the flag of the client certificate, a secondary catalog zone and a member of
/// it), the channel of its definition is the one that the revision notes, and the real read of the
/// task gives each the turn of its cell. Break: one of the two reads of the channel differs, as the
/// encrypted secondaries of a revision that drop the flag of the client certificate.
#[tokio::test(start_paused = true)]
async fn every_secondary_of_a_set_reads_the_turn_of_its_cell() {
    let plain: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let tls = encrypted_meta(plain).replace("copy.test", "tls.test");
    let pin = dns_proto::KeyPin::new([7; 32]);
    let zones = [
        ("plain.test", meta("plain.test", &[plain], "")),
        ("tls.test", tls.clone()),
        (
            "pins.test",
            format!("{tls}primary_pins = [\"{pin}\"]\n").replace("tls.test", "pins.test"),
        ),
        (
            "flag.test",
            format!("{tls}primary_client_certificate = true\n").replace("tls.test", "flag.test"),
        ),
        (
            "catalog.partner.example",
            meta(
                "catalog.partner.example",
                &[plain],
                "member_names = [\"partner.example\"]\n",
            )
            .replace("\"secondary\"", "\"secondary_catalog\""),
        ),
        (
            "shop.partner.example",
            meta(
                "shop.partner.example",
                &[plain],
                "member_of = \"catalog-partner-example\"\nmember_label = \"xcagvnti\"\n",
            ),
        ),
    ];
    let running = started(&zones);
    let snapshot = running.live.snapshot();
    let read = crate::secondary::read(&running.shared, Arc::clone(&snapshot))
        .await
        .unwrap();
    let mut ids: Vec<String> = read
        .secondaries
        .iter()
        .map(|secondary| secondary.id().to_string())
        .collect();
    ids.sort();
    assert_eq!(
        ids,
        [
            "catalog-partner-example",
            "flag-test",
            "pins-test",
            "plain-test",
            "shop-partner-example",
            "tls-test"
        ]
    );
    for secondary in &read.secondaries {
        let id = secondary.id();
        assert_eq!(
            secondary.channel().encrypted(),
            snapshot.encrypted_secondaries.get(id),
            "{id}"
        );
        let channel = read.channels.get(id).unwrap();
        assert_eq!(channel.turn, channel.cell.now(), "{id}");
    }
    assert_eq!(snapshot.encrypted_secondaries.iter().count(), 3);
}

/// A zone for which the read gave no channel, [`Channel::unread`], sends nothing. Its gate
/// fails. A plain try with it, for a check and for a whole transfer, makes no TCP connect, sends
/// no query, and ends with the words of a withdrawn primary, which name the primary once. An
/// encrypted zone with no clients and an unread channel still says `tls-unserved`. A read of a
/// revision whose zone the revision in force holds at another apex holds no channel for it.
/// Breaks: an unread channel whose turn its cell holds, as the derived default gave; no gate check
/// in the loop, where the check or the transfer finds the gate shut and the words name the primary
/// twice; the gate check before the check of the clients, where the encrypted zone gives the words
/// of a withdrawn primary.
#[tokio::test(start_paused = true)]
async fn a_try_with_an_unread_channel_sends_nothing() {
    let (_first, running) = loaded().await;
    let unread = Channel::unread();
    assert_ne!(
        unread.turn,
        unread.cell.now(),
        "the gate of an unread channel passes"
    );
    let asked = Primary::new(&[("copy.test", Served::at(11))]).await;
    let mut definition =
        crate::secondary::Definition::of(&secondary_of(&running, &running.live.snapshot()));
    definition.primaries = vec![asked.address];
    for way in [Way::Checked, Way::Whole] {
        let tried = tried_with(&running, Channel::unread(), definition.clone(), way).await;
        assert_eq!(tried.outcome, CopyOutcome::Failed);
        assert_eq!(
            tried.detail(),
            format!("{}: {}", asked.address, resolver::gate::Withdrawn),
            "{way:?}"
        );
        assert_eq!(asked.queries(), 0, "{way:?}: a query went out");
    }
    // The connects of both ways come before the control.
    assert_eq!(asked.accepts_before_a_control().await, 0, "a TCP connect");
    switch(&running, asked.address, true);
    let encrypted =
        crate::secondary::Definition::of(&secondary_of(&running, &running.live.snapshot()));
    let tried = tried_with(&running, Channel::unread(), encrypted, Way::Checked).await;
    assert!(
        tried.detail().contains("tls-unserved"),
        "{}",
        tried.detail()
    );
    // The zone at another apex: the read of the revision before holds no channel for it.
    let before = running.live.snapshot();
    running.revise(
        "apex",
        Payload::ReplaceFile {
            path: meta_path("copy.test"),
            content: meta("other.test", &[asked.address], ""),
        },
    );
    let read = crate::secondary::read(&running.shared, before)
        .await
        .unwrap();
    assert!(!read.channels.contains_key(&zone_id("copy.test")));
}
