//! A secondary whose primaries are encrypted, in a build that takes no copy over TLS or QUIC yet:
//! each try ends at once with nothing sent, and a revision that makes a zone encrypted while a
//! plain try runs stops that try at its next send and refuses its late result. Each case uses the
//! same address and port before and after the switch, so only the channel tells them apart.

use super::*;

/// The timers of the copy: a refresh of 300 seconds, a retry of 60, and an expire of 7,200.
const TIMERS: (u32, u32, u32) = (300, 60, 7200);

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
/// makes the zone encrypted at the same address and port, and the try goes on: the gate stops the
/// request before its first octet, the primary hears no query over TCP, and nothing loads. Breaks:
/// the transfer with the open gate; the gate of a send always holds.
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
    switch(&running, primary.address, true);
    drop(held);
    until_stopped("the try after the switch", || running.ended() >= 3).await;
    assert!(running.last("copy.test").2.contains("tls-unserved"));
    assert_eq!(
        primary.transfers_of("copy.test"),
        before,
        "a query over TCP went out"
    );
    assert_eq!(running.served("copy.test").0, Some(10));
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
            .secondary_book(&followed, &zone)
            .unwrap();
        let channel = crate::secondary::attempt::Channel {
            turn: book.channel_turn,
            cell: book.channel_cell.clone(),
        };
        assert_eq!(control, book.channel_turn == channel.cell.now());
        crate::secondary::attempt::attempt(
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
