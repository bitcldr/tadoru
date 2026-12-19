use super::*;
use std::sync::atomic::{AtomicBool, Ordering};

use rustls::{ClientConnection, HandshakeKind, ServerConnection};

use crate::quic::Protocol;
use crate::testing::{Tally, another_certified, client_of_versions, server_name};

/// `now`, with the wall clock moved by `wall` seconds and the monotonic clock by `monotonic`,
/// both of which can be negative for the wall clock alone.
fn moved(now: Now, wall: i64, monotonic: u64) -> Now {
    let wall = if wall >= 0 {
        now.wall + Duration::from_secs(wall.unsigned_abs())
    } else {
        now.wall - Duration::from_secs(wall.unsigned_abs())
    };
    Now {
        wall,
        monotonic: now.monotonic + Duration::from_secs(monotonic),
    }
}

const HOUR: u64 = 3600;

/// A ticket opens until 12 hours after its key was made and not at them, whichever clock moves:
/// both, the wall clock alone, as across a sleep that the monotonic clock does not count, or the
/// monotonic one alone. Each case asks once, after a quiet stretch, as a client that comes back.
#[test]
fn a_ticket_opens_until_12_hours_after_its_key_was_made_by_either_clock() {
    let end = 12 * HOUR;
    // How a case moves the wall clock and the monotonic one for a number of seconds.
    type Moves = fn(u64) -> (i64, u64);
    let cases: [(&str, Moves); 3] = [
        ("both", |s| (i64::try_from(s).unwrap(), s)),
        ("wall", |s| (i64::try_from(s).unwrap(), 0)),
        ("monotonic", |s| (0, s)),
    ];
    for (case, by) in cases {
        for (at, opens) in [(end - 1, true), (end, false)] {
            let tickets = Tickets::new();
            let start = Now::read();
            let ticket = tickets.seal_at(start, b"session").unwrap();
            let (wall, monotonic) = by(at);
            let opened = tickets.open_at(moved(start, wall, monotonic), &ticket);
            assert_eq!(opened.is_some(), opens, "{case} at {at}");
        }
    }
}

/// A wall clock set back a day does not make an old key young: the monotonic clock still ends
/// it at 12 hours. The control is a second before.
#[test]
fn a_wall_clock_that_goes_back_extends_no_key() {
    for (at, opens) in [(12 * HOUR - 1, true), (12 * HOUR, false)] {
        let tickets = Tickets::new();
        let start = Now::read();
        let ticket = tickets.seal_at(start, b"session").unwrap();
        let back = moved(start, -24 * 3600, at);
        assert_eq!(tickets.open_at(back, &ticket).is_some(), opens, "{at}");
    }
}

/// After three quiet days the first call finds no key, so an old ticket opens nothing, and the next
/// seal makes a new key. The control comes back after 11 hours. The ring ticketer, which these
/// tickets replace, kept its old key across a quiet stretch and opened the ticket.
#[test]
fn a_quiet_stretch_leaves_no_key_to_open_an_old_ticket() {
    for (at, opens) in [(11 * HOUR, true), (72 * HOUR, false)] {
        let tickets = Tickets::new();
        let start = Now::read();
        let ticket = tickets.seal_at(start, b"session").unwrap();
        let later = moved(start, i64::try_from(at).unwrap(), at);
        assert_eq!(tickets.open_at(later, &ticket).is_some(), opens, "{at}");
        assert_eq!(tickets.generations().len(), usize::from(opens), "{at}");
        let fresh = tickets.seal_at(later, b"fresh").unwrap();
        assert_eq!(
            tickets.open_at(later, &fresh).as_deref(),
            Some(&b"fresh"[..])
        );
    }
}

/// A key seals for 6 hours: a ticket sealed a second before uses it, and one sealed at the 6
/// hours makes the next key. Each ticket opens until 12 hours after its own key was made. The
/// first key is gone 12 hours after it was made, so two keys live at most.
#[test]
fn a_key_seals_for_6_hours_then_a_new_one_does() {
    let tickets = Tickets::new();
    let start = Now::read();
    let at = |hours: u64, less: u64| {
        let s = hours * HOUR - less;
        moved(start, i64::try_from(s).unwrap(), s)
    };
    assert!(tickets.seal_at(start, b"first").is_some());
    let early = tickets.seal_at(at(6, 1), b"early").unwrap();
    assert_eq!(tickets.generations().len(), 1);
    let late = tickets.seal_at(at(6, 0), b"late").unwrap();
    assert_eq!(tickets.generations().len(), 2);
    assert!(tickets.open_at(at(12, 1), &early).is_some());
    assert!(tickets.open_at(at(12, 0), &early).is_none());
    assert!(tickets.open_at(at(18, 1), &late).is_some());
    assert!(tickets.open_at(at(18, 0), &late).is_none());
    assert!(tickets.seal_at(at(12, 0), b"next").is_some());
    assert!(tickets.generations().len() <= LIVE);
}

/// A wall clock that went back between two keys can leave the first key young when a third is
/// made. The first then goes, so two keys live at most, and its ticket opens nothing.
#[test]
fn never_more_than_two_keys_live() {
    let tickets = Tickets::new();
    let start = Now::read();
    let first = tickets.seal_at(start, b"first").unwrap();
    // Six hours on the monotonic clock while the wall clock went back ten: a second key.
    let second_at = moved(start, -10 * 3600, 6 * HOUR);
    assert!(tickets.seal_at(second_at, b"second").is_some());
    assert_eq!(tickets.generations().len(), 2);
    // Six hours later on the wall clock alone: the second key is 6 hours old, the first 6.
    let third_at = moved(start, -4 * 3600, 6 * HOUR);
    assert!(tickets.seal_at(third_at, b"third").is_some());
    assert_eq!(tickets.generations().len(), LIVE);
    assert!(tickets.open_at(third_at, &first).is_none());
}

/// A ticket of one ticketer opens nothing in another, so a new certificate, which makes new
/// configurations, ends every ticket.
#[test]
fn a_ticket_of_another_ticketer_never_opens() {
    let one = Tickets::new();
    let other = Tickets::new();
    let start = Now::read();
    let ticket = one.seal_at(start, b"session").unwrap();
    assert!(one.open_at(start, &ticket).is_some());
    assert!(other.open_at(start, &ticket).is_none());
}

/// Over a seeded run of seals, opens and steps of both clocks, where the wall clock drifts from
/// the monotonic one: two keys live at most, a ticket younger than 6 hours on both clocks always
/// opens, and a ticket 12 hours old on either clock never does. Each ticket begins a chain at its
/// seal, so the chain ends with its key.
#[test]
fn a_drawn_run_keeps_two_keys_and_the_bound() {
    let mut draw = 0x2545_f491_4f6c_dd1d_u64;
    let mut below = |bound: u64| {
        draw ^= draw << 13;
        draw ^= draw >> 7;
        draw ^= draw << 17;
        (draw >> 11) % bound
    };
    let tickets = Tickets::new();
    let mut now = Now::read();
    let mut sealed: Vec<(Vec<u8>, Now)> = Vec::new();
    for step in 0..20_000_u32 {
        match below(3) {
            0 => {
                let ticket = tickets.seal_start(now, now, &step.to_be_bytes()).unwrap();
                sealed.push((ticket, now));
                if sealed.len() > 64 {
                    sealed.remove(0);
                }
            }
            1 => {
                let Some(pick) = (!sealed.is_empty()).then(|| below(sealed.len() as u64)) else {
                    continue;
                };
                let (ticket, at) = &sealed[usize::try_from(pick).unwrap()];
                let wall = now.wall.duration_since(at.wall).unwrap();
                let monotonic = now.monotonic - at.monotonic;
                let opened = tickets.open_start(now, ticket);
                if wall < SEALS && monotonic < SEALS {
                    assert!(opened.is_some(), "step {step}: a young ticket");
                }
                if wall >= OPENS || monotonic >= OPENS {
                    assert!(opened.is_none(), "step {step}: an old ticket");
                }
            }
            _ => {
                let monotonic = below(3 * HOUR);
                let wall = monotonic * below(3) / 2 + below(60);
                now = moved(now, i64::try_from(wall).unwrap(), monotonic);
            }
        }
        assert!(tickets.generations().len() <= LIVE, "step {step}");
    }
}

/// Eight threads that seal at the moment the first key stops sealing make one new key between
/// them, and every ticket opens.
#[test]
fn threads_at_the_boundary_make_one_new_key() {
    let tickets = Tickets::new();
    let start = Now::read();
    assert!(tickets.seal_at(start, b"first").is_some());
    let at = moved(start, i64::try_from(6 * HOUR).unwrap(), 6 * HOUR);
    let threads: Vec<_> = (0..8_u8)
        .map(|thread| {
            let tickets = Arc::clone(&tickets);
            std::thread::spawn(move || {
                (0..50)
                    .map(|_| tickets.seal_start(at, at, &[thread]).unwrap())
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let sealed: Vec<Vec<u8>> = threads
        .into_iter()
        .flat_map(|thread| thread.join().unwrap())
        .collect();
    assert_eq!(tickets.generations().len(), 2);
    assert!(
        sealed
            .iter()
            .all(|ticket| tickets.open_start(at, ticket).is_some())
    );
}

/// Whether the source of the failing tests makes keys.
static MAKES: AtomicBool = AtomicBool::new(true);

/// Held by each test that moves [`MAKES`], so two of them never run at once.
static FAILING: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn sometimes() -> Result<Arc<dyn ProducesTickets>, rustls::Error> {
    if MAKES.load(Ordering::SeqCst) {
        ring()
    } else {
        Err(rustls::Error::FailedToGetRandomBytes)
    }
}

/// A ticketer whose source cannot make a key still builds, so the configuration of the
/// certificate serves: it seals no ticket, and once the source works again the next seal makes
/// the first key.
#[test]
fn a_first_key_that_cannot_be_made_costs_the_tickets_alone() {
    let _alone = FAILING.lock().unwrap_or_else(PoisonError::into_inner);
    MAKES.store(false, Ordering::SeqCst);
    let tickets = Tickets::with_source(sometimes);
    let now = Now::read();
    assert_eq!(tickets.seal_at(now, b"session"), None);
    assert!(tickets.generations().is_empty());
    MAKES.store(true, Ordering::SeqCst);
    let ticket = tickets.seal_at(now, b"session").unwrap();
    assert_eq!(
        tickets.open_at(now, &ticket).as_deref(),
        Some(&b"session"[..])
    );
}

/// DoQ and DoH3 of one certificate share one ticketer, so they hold two generations in all: a
/// ticket sealed by the one opens in the other, and carries the start of its chain there. After 6
/// hours a seal by either makes the one next key. The control gives each its own keys, and a ticket
/// of one opens nothing in the other.
#[test]
fn doq_and_doh3_of_one_certificate_share_their_keys() {
    for shared in [true, false] {
        let keys = crate::quic::TicketKeys::new();
        let cryptos = [Protocol::Doq, Protocol::Http3].map(|protocol| {
            let own = crate::quic::TicketKeys::new();
            let (certified, _) = another_certified();
            crate::quic::crypto_with(
                certified,
                protocol,
                if shared { &keys } else { &own },
                crate::tls::ClientOffer::Off,
            )
            .unwrap()
        });
        let [doq, h3] = &cryptos;
        let tickets = keys.tickets();
        let ticket = doq.connection().ticketer.encrypt(b"session").unwrap();
        let resuming = h3.connection();
        assert_eq!(
            resuming.ticketer.decrypt(&ticket).is_some(),
            shared,
            "{shared}"
        );
        if shared {
            let began = last_sealed(tickets);
            assert!(resuming.ticketer.encrypt(b"resumed").is_some());
            assert_eq!(
                last_sealed(tickets),
                began,
                "the DoH3 ticket lost the chain of the DoQ one"
            );
            tickets.advance(Duration::from_secs(6 * HOUR));
            assert!(h3.connection().ticketer.encrypt(b"later").is_some());
            assert!(doq.connection().ticketer.encrypt(b"later").is_some());
            assert_eq!(tickets.generations().len(), 2);
        }
    }
}

/// A key that cannot be made seals no ticket and is counted, and the log says so once for two
/// failures inside the hour. The old key still opens its tickets, and once keys can be made again
/// a seal makes one.
#[test]
fn a_key_that_cannot_be_made_counts_and_seals_nothing() {
    let _alone = FAILING.lock().unwrap_or_else(PoisonError::into_inner);
    let tally = Arc::new(Tally::default());
    MAKES.store(true, Ordering::SeqCst);
    let tickets = Tickets::with_source(sometimes);
    let start = Now::read();
    let old = tickets.seal_at(start, b"old").unwrap();
    let at = moved(start, i64::try_from(6 * HOUR).unwrap(), 6 * HOUR);
    MAKES.store(false, Ordering::SeqCst);
    metrics::with_local_recorder(&*tally, || {
        assert_eq!(tickets.seal_at(at, b"new"), None);
        let warned = *tickets.warned.lock().unwrap();
        assert!(warned.is_some());
        assert_eq!(tickets.seal_at(at, b"new"), None);
        assert_eq!(*tickets.warned.lock().unwrap(), warned, "a second warning");
    });
    assert_eq!(
        tally.unlabelled(crate::telemetry::QUIC_TICKET_KEY_FAILURES),
        2
    );
    assert!(tickets.open_at(at, &old).is_some());
    MAKES.store(true, Ordering::SeqCst);
    assert!(tickets.seal_at(at, b"new").is_some());
}

/// A ticketer built outside a runtime, as the binary builds the configuration of a certificate,
/// still gets the task that drops its keys: its first key starts it from the runtime that seals.
/// The task then drops the key 12 hours after it was made with no call to seal or open, so a quiet
/// endpoint keeps no old key. The control waits 11 hours, and the key stays.
#[tokio::test(start_paused = true)]
async fn the_task_drops_an_ended_key_with_no_handshake() {
    for (hours, kept) in [(11, 1), (12, 0)] {
        let tickets = std::thread::spawn(Tickets::new).join().unwrap();
        assert!(tickets.seal_at(Now::read(), b"first").is_some());
        tickets.advance(Duration::from_secs(hours * HOUR));
        // The task reads the clock of the ticketer, which the test moved; a tick of the task
        // follows the paused clock of the runtime.
        tokio::time::sleep(PURGE + Duration::from_secs(1)).await;
        for _ in 0..10 {
            tokio::task::yield_now().await;
        }
        assert_eq!(tickets.generations().len(), kept, "{hours}");
    }
}

/// Move what `from` has to send into `to`. Whether anything moved.
fn carry<A, B>(
    from: &mut rustls::ConnectionCommon<A>,
    to: &mut rustls::ConnectionCommon<B>,
) -> bool {
    let mut wire = Vec::new();
    while from.wants_write() {
        from.write_tls(&mut wire).unwrap();
    }
    let mut rest = &wire[..];
    while !rest.is_empty() {
        to.read_tls(&mut rest).unwrap();
        to.process_new_packets().unwrap();
    }
    !wire.is_empty()
}

/// A ticketer that issues none, so rustls resumes from its store of sessions.
#[derive(Debug)]
struct NoTickets;

impl ProducesTickets for NoTickets {
    fn enabled(&self) -> bool {
        false
    }

    fn lifetime(&self) -> u32 {
        0
    }

    fn encrypt(&self, _: &[u8]) -> Option<Vec<u8>> {
        None
    }

    fn decrypt(&self, _: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

/// With early data allowed in the configuration, a resumption of DoQ and of DoH3 still takes none,
/// because the session comes back in a ticket of the view of each connection: the second guard
/// against early data.
/// The control is the same configuration with tickets off, where rustls resumes from its store and
/// takes the early data. In memory, over TLS alone, which is where rustls decides.
#[test]
fn a_ticket_keeps_early_data_off_on_doq_and_doh3() {
    for protocol in [Protocol::Doq, Protocol::Http3] {
        for ticketed in [true, false] {
            let (certified, root) = another_certified();
            let mut config =
                crate::quic::tls_config(certified, protocol, crate::tls::ClientOffer::Off).unwrap();
            config.max_early_data_size = u32::MAX;
            let served: Box<dyn Fn() -> Arc<rustls::ServerConfig>> = if ticketed {
                let keys = crate::quic::TicketKeys::new();
                let crypto = crate::quic::Crypto::new(config, &keys).unwrap();
                Box::new(move || crypto.connection())
            } else {
                config.ticketer = Arc::new(NoTickets);
                let config = Arc::new(config);
                Box::new(move || Arc::clone(&config))
            };
            let mut client =
                (*client_of_versions(root, &[protocol.alpn()], &[&rustls::version::TLS13])).clone();
            client.enable_early_data = true;
            let client = Arc::new(client);
            let mut wrote = None;
            let mut accepted = false;
            for round in 0..2 {
                let mut server = ServerConnection::new(served()).unwrap();
                let mut resuming =
                    ClientConnection::new(Arc::clone(&client), server_name()).unwrap();
                if round == 1 {
                    wrote = resuming
                        .early_data()
                        .map(|mut early| std::io::Write::write(&mut early, b"early").unwrap());
                }
                while carry(&mut resuming, &mut server) | carry(&mut server, &mut resuming) {}
                if round == 1 {
                    assert_eq!(server.handshake_kind(), Some(HandshakeKind::Resumed));
                    accepted = resuming.is_early_data_accepted();
                }
            }
            let case = format!("{protocol:?}, ticketed {ticketed}");
            assert_eq!(
                (wrote.is_some(), accepted),
                (!ticketed, !ticketed),
                "{case}"
            );
        }
    }
}

/// A view of `tickets` for one connection.
fn view(tickets: &Arc<Tickets>) -> Handshake {
    Handshake::new(Arc::clone(tickets))
}

/// The start of the last ticket that `tickets` sealed.
fn last_sealed(tickets: &Tickets) -> Now {
    *tickets.seen().sealed.last().expect("a ticket was sealed")
}

/// The 16 octets of a start of `wall` and `monotonic` nanoseconds, as a seal writes them.
fn raw(wall: u64, monotonic: u64) -> Vec<u8> {
    [wall.to_be_bytes(), monotonic.to_be_bytes()].concat()
}

/// The wall clock of `at` in nanoseconds since 1970.
fn wall_nanos(at: Now) -> u64 {
    let since = at.wall.duration_since(SystemTime::UNIX_EPOCH).unwrap();
    u64::try_from(since.as_nanos()).unwrap()
}

/// A chain of resumptions ends 12 hours after its full handshake, though each resumption seals a
/// new ticket, and the key that sealed the last one still opens at 12 hours. The control is a full
/// handshake at 10 hours, whose ticket opens at 12.
///
/// Break: `open_start` skips the age of the chain. The ticket of 10 hours then opens at 12.
#[test]
fn a_chain_of_resumptions_ends_12_hours_after_its_full_handshake() {
    let tickets = Tickets::new();
    let start = Now::read();
    let at = |hours: u64| moved(start, i64::try_from(hours * HOUR).unwrap(), hours * HOUR);
    tickets.fix(start);
    let mut ticket = view(&tickets).encrypt(b"session").unwrap();
    for hours in [5, 10] {
        tickets.fix(at(hours));
        let resuming = view(&tickets);
        assert!(
            resuming.decrypt(&ticket).is_some(),
            "{hours}: no resumption"
        );
        ticket = resuming.encrypt(b"session").unwrap();
    }
    assert_eq!(last_sealed(&tickets), start, "the chain lost its start");
    assert_eq!(tickets.generations().len(), 2, "a key of 10 hours sealed");
    tickets.fix(at(12));
    assert!(
        tickets.open_at(at(12), &ticket).is_some(),
        "the key is gone, so the test proves nothing"
    );
    let ended = tickets.seen().ended;
    assert!(
        view(&tickets).decrypt(&ticket).is_none(),
        "the chain resumed at 12 hours"
    );
    assert_eq!(tickets.seen().ended, ended + 1);

    tickets.fix(at(10));
    let fresh = view(&tickets).encrypt(b"session").unwrap();
    tickets.fix(at(12));
    assert!(view(&tickets).decrypt(&fresh).is_some(), "the control");
}

/// A chain ends at 12 hours by either clock: the wall clock alone, the monotonic clock alone, and
/// the monotonic clock while the wall clock went back. A resumption at 10 hours makes a new key,
/// so the key of the last ticket is live in every case, and only the chain refuses it. The control
/// is at 11 hours 59 minutes on both clocks.
///
/// Break 1: the age of the chain reads the monotonic clock alone. The case "wall" opens.
/// Break 2: the age of the chain reads the wall clock alone. The case "monotonic" opens.
#[test]
fn a_chain_ends_by_either_clock() {
    let hours = |n: u64| i64::try_from(n * HOUR).unwrap();
    let cases = [
        ("wall", hours(12), 10 * HOUR + 60, false),
        ("monotonic", hours(10) + 60, 12 * HOUR, false),
        ("wall back", -hours(1), 12 * HOUR, false),
        ("inside", hours(12) - 60, 12 * HOUR - 60, true),
    ];
    for (case, wall, monotonic, opens) in cases {
        let tickets = Tickets::new();
        let start = Now::read();
        tickets.fix(start);
        let first = view(&tickets).encrypt(b"session").unwrap();
        tickets.fix(moved(start, hours(10), 10 * HOUR));
        let resuming = view(&tickets);
        assert!(resuming.decrypt(&first).is_some(), "{case}: no resumption");
        let ticket = resuming.encrypt(b"session").unwrap();
        tickets.fix(moved(start, wall, monotonic));
        let opened = tickets.seen().opened;
        assert_eq!(view(&tickets).decrypt(&ticket).is_some(), opens, "{case}");
        assert_eq!(
            tickets.seen().opened,
            opened + 1,
            "{case}: the key is gone, so the test proves nothing"
        );
    }
}

/// Two tickets whose starts stand in opposite orders on the two clocks, after a step of the wall
/// clock: A of (wall 100 hours, monotonic 0) and B of (wall 0, monotonic 1 hour), both sealed and
/// fresh at (wall 1 hour, monotonic 2 hours). One view opens both, in each order, and seals.
fn crossed(first: usize) -> (Arc<Tickets>, Now, Vec<u8>) {
    let tickets = Tickets::new();
    let start = Now::read();
    let a = Now {
        wall: start.wall + Duration::from_secs(100 * HOUR),
        monotonic: start.monotonic,
    };
    let b = Now {
        wall: start.wall,
        monotonic: start.monotonic + Duration::from_secs(HOUR),
    };
    let sealed = moved(start, i64::try_from(HOUR).unwrap(), 2 * HOUR);
    let both = [a, b].map(|chain| tickets.seal_start(sealed, chain, b"session").unwrap());
    tickets.fix(sealed);
    let resuming = view(&tickets);
    for at in [first, 1 - first] {
        assert!(
            resuming.decrypt(&both[at]).is_some(),
            "{first}: {at} is fresh"
        );
    }
    let ticket = resuming.encrypt(b"session").unwrap();
    (tickets, start, ticket)
}

/// The view seals in the earliest start on each clock apart. The new ticket ends at wall 12 hours
/// by the wall start of B, and at monotonic 12 hours by the monotonic start of A, in both orders.
/// The key of the new ticket is made at its seal, so it is live at each check. The control is at
/// 11 hours 59 minutes on both clocks.
///
/// Break 1: the view keeps the whole start with the earlier wall time, B. The check at monotonic
/// 12 hours opens.
/// Break 2: the view keeps the whole start with the earlier monotonic time, A. The check at wall
/// 12 hours opens.
/// Break 3: the view keeps the whole start that is older at the open, A. The check at wall 12 hours
/// opens.
#[test]
fn a_view_takes_the_earliest_start_on_each_clock_apart() {
    let hours = |n: u64| i64::try_from(n * HOUR).unwrap();
    for first in [0, 1] {
        let (tickets, start, ticket) = crossed(first);
        let opens = |wall: i64, monotonic: u64| {
            tickets
                .open_start(moved(start, wall, monotonic), &ticket)
                .is_some()
        };
        assert!(!opens(hours(12), 3 * HOUR), "{first}: wall 12 hours opened");
        assert!(
            !opens(hours(2), 12 * HOUR),
            "{first}: monotonic 12 hours opened"
        );
        assert!(
            opens(hours(12) - 60, 12 * HOUR - 60),
            "{first}: the control"
        );
    }
}

/// The start that the view seals in is (wall 0, monotonic 0), in both orders of the opens.
///
/// Break 4: the view keeps the last start it opened. The start fails in both orders.
#[test]
fn a_view_seals_in_the_earliest_start_in_either_order() {
    for first in [0, 1] {
        let (tickets, start, _) = crossed(first);
        assert_eq!(last_sealed(&tickets), start, "{first}");
    }
}

/// A view that opened no ticket begins a chain at its seal, and not at any earlier moment.
///
/// Break: the start of a full handshake is the moment the ticketer was made.
#[test]
fn a_view_that_opened_none_begins_a_chain_at_its_seal() {
    let tickets = Tickets::new();
    let at = moved(tickets.born(), i64::try_from(HOUR).unwrap(), HOUR);
    tickets.fix(at);
    assert!(view(&tickets).encrypt(b"session").is_some());
    assert_eq!(last_sealed(&tickets), at);
}

/// The read of a start refuses what no seal wrote. A plaintext shorter than a start does not open,
/// and a start alone opens to an empty plaintext. A monotonic start after now does not open: an
/// offset of `u64::MAX` nanoseconds, some 584 years, which the clock of this platform holds, and
/// one 1 nanosecond after now. A start at now opens. A wall start after now opens where the
/// monotonic start is fresh, and the monotonic clock still ends it. A changed octet does not open.
///
/// Break 1: a plaintext shorter than a start reads as the start now. The empty one opens.
/// Break 3: the read takes a monotonic start after now. The two later starts open.
#[test]
fn the_read_of_a_start_refuses_what_cannot_be() {
    let tickets = Tickets::new();
    let born = tickets.born();
    let now = moved(born, i64::try_from(13 * HOUR).unwrap(), 13 * HOUR);
    let sealed = |bytes: &[u8]| tickets.seal_raw(now, bytes).unwrap();
    let opens = |bytes: &[u8]| tickets.open_start(now, &sealed(bytes)).is_some();
    let good = tickets.write_start(now).unwrap();
    assert!(!opens(&[]), "an empty plaintext opened");
    assert!(!opens(&good[..15]), "15 octets opened");
    assert_eq!(
        tickets.open_start(now, &sealed(&good)),
        Some((now, Vec::new()))
    );

    let wall = wall_nanos(now);
    let monotonic = u64::try_from((now.monotonic - born.monotonic).as_nanos()).unwrap();
    assert!(
        born.monotonic
            .checked_add(Duration::from_nanos(u64::MAX))
            .is_some(),
        "the clock does not hold the offset, so this case is the one of the sum"
    );
    assert!(!opens(&raw(wall, u64::MAX)), "584 years after now opened");
    assert!(!opens(&raw(wall, monotonic + 1)), "1 ns after now opened");
    assert!(opens(&raw(wall, monotonic)), "now");

    assert!(
        opens(&raw(u64::MAX, monotonic)),
        "a wall start after now, fresh by the monotonic clock"
    );
    let twelve = monotonic - 12 * HOUR * 1_000_000_000;
    assert!(
        !opens(&raw(u64::MAX, twelve)),
        "a wall start after now outlived the monotonic clock"
    );

    let mut changed = sealed(&good);
    let last = changed.len() - 1;
    changed[last] ^= 1;
    assert_eq!(tickets.open_start(now, &changed), None, "a changed octet");
}

/// The read refuses a monotonic start whose sum passes what the clock holds. The ticketer is made
/// near the last moment that this platform holds, so an offset of `u64::MAX` nanoseconds passes it,
/// and the test checks that it does. The control is an offset of one second.
///
/// Break 2: the read takes `checked_add(offset).unwrap_or(now.monotonic)`, a mutation that compiles.
/// The start then reads as now, and the ticket opens.
#[test]
fn the_read_of_a_start_refuses_a_sum_past_the_clock() {
    let base = Instant::now();
    let (mut fits, mut over) = (0_u64, u64::MAX);
    while over - fits > 1 {
        let middle = fits + (over - fits) / 2;
        if base.checked_add(Duration::from_secs(middle)).is_some() {
            fits = middle;
        } else {
            over = middle;
        }
    }
    let born = Now {
        wall: SystemTime::now(),
        monotonic: base + Duration::from_secs(fits - HOUR),
    };
    assert!(
        born.monotonic
            .checked_add(Duration::from_nanos(u64::MAX))
            .is_none(),
        "the setup does not pass the clock"
    );
    let tickets = Tickets::born_at(ring, born);
    let now = Now {
        wall: born.wall,
        monotonic: born.monotonic + Duration::from_secs(1),
    };
    let wall = wall_nanos(now);
    let past = tickets.seal_raw(now, &raw(wall, u64::MAX)).unwrap();
    assert_eq!(
        tickets.open_start(now, &past),
        None,
        "a sum past the clock opened"
    );
    let inside = tickets.seal_raw(now, &raw(wall, 1_000_000_000)).unwrap();
    assert!(tickets.open_start(now, &inside).is_some(), "the control");
}

/// A start that cannot be written seals no ticket, so rustls sends none: a wall clock before 1970,
/// one past the last nanosecond that a `u64` holds, a monotonic start before the ticketer was made,
/// and one past the last nanosecond after it that a `u64` holds. Nothing is clamped. The controls
/// are the last nanosecond of each clock that fits.
///
/// Break 1: the write clamps a wall clock before 1970 to 1970. Its ticket is sealed.
/// Break 2: the write cuts the monotonic offset to a `u64` with `as`. The offset past a `u64`
/// wraps, and its ticket is sealed.
#[test]
fn a_start_that_cannot_be_written_seals_no_ticket() {
    let tickets = Tickets::new();
    let born = tickets.born();
    let now = moved(born, 60, 60);
    let at = |wall: SystemTime| Now {
        wall,
        monotonic: now.monotonic,
    };
    let last = SystemTime::UNIX_EPOCH + Duration::from_nanos(u64::MAX);
    let before_born = Now {
        wall: now.wall,
        monotonic: born.monotonic.checked_sub(Duration::from_secs(1)).unwrap(),
    };
    let farthest = born
        .monotonic
        .checked_add(Duration::from_nanos(u64::MAX))
        .expect("the clock holds the last offset");
    let cases = [
        (
            "before 1970",
            at(SystemTime::UNIX_EPOCH - Duration::from_secs(1)),
            false,
        ),
        ("past a u64", at(last + Duration::from_nanos(1)), false),
        ("before the ticketer", before_born, false),
        ("the last nanosecond", at(last), true),
        (
            "a monotonic offset past a u64",
            Now {
                wall: now.wall,
                monotonic: farthest + Duration::from_nanos(1),
            },
            false,
        ),
        (
            "the last monotonic nanosecond",
            Now {
                wall: now.wall,
                monotonic: farthest,
            },
            true,
        ),
    ];
    for (case, start, seals) in cases {
        assert_eq!(
            tickets.seal_start(now, start, b"session").is_some(),
            seals,
            "{case}"
        );
    }
}

/// Run one handshake in memory of `client` with `server`, and answer how the server made it.
fn handshake_kind(
    server: Arc<rustls::ServerConfig>,
    client: &Arc<rustls::ClientConfig>,
) -> Option<HandshakeKind> {
    let mut server = ServerConnection::new(server).unwrap();
    let mut client = ClientConnection::new(Arc::clone(client), server_name()).unwrap();
    while carry(&mut client, &mut server) | carry(&mut server, &mut client) {}
    server.handshake_kind()
}

/// The template that quinn holds seals no ticket, and a ticket of a view does not open on it, so no
/// handshake skips the view. The control resumes the same ticket on the configuration of a
/// connection.
///
/// Break: `Crypto::new` gives the template a view of the shared keys in place of its own ticketer.
/// A client of the template then gets a ticket.
#[test]
fn the_template_issues_and_opens_no_ticket() {
    let (certified, root) = another_certified();
    let keys = crate::quic::TicketKeys::new();
    let crypto = crate::quic::crypto_with(
        certified,
        Protocol::Doq,
        &keys,
        crate::tls::ClientOffer::Off,
    )
    .unwrap();
    let template = Arc::clone(crypto.template());
    let client = || {
        client_of_versions(
            root.clone(),
            &[Protocol::Doq.alpn()],
            &[&rustls::version::TLS13],
        )
    };
    let alone = client();
    assert_eq!(
        handshake_kind(Arc::clone(&template), &alone),
        Some(HandshakeKind::Full)
    );
    assert!(
        keys.tickets().seen().sealed.is_empty(),
        "the template issued a ticket"
    );

    let holding = client();
    assert_eq!(
        handshake_kind(crypto.connection(), &holding),
        Some(HandshakeKind::Full)
    );
    assert_eq!(keys.tickets().seen().sealed.len(), 2, "no ticket to offer");
    assert_eq!(
        handshake_kind(template, &holding),
        Some(HandshakeKind::Full),
        "a ticket resumed on the template"
    );
    assert_eq!(
        handshake_kind(crypto.connection(), &holding),
        Some(HandshakeKind::Resumed),
        "the control"
    );
}

/// How often each case of the drawn run of chains came up.
#[derive(Debug, Default)]
struct Came {
    /// A view that opened two tickets or more.
    many: usize,
    /// Two opened starts in opposite orders on the two clocks.
    crossed: usize,
    /// A refusal by the wall clock alone.
    wall: usize,
    /// A refusal by the monotonic clock alone.
    monotonic: usize,
    /// A refusal because no key opened the ticket.
    keyless: usize,
}

/// Over a seeded run of connections of 8 clients and steps of both clocks, no ticket opens whose
/// chain is 12 hours old by either clock, and each new ticket carries the earliest start on each
/// clock of those that its connection opened, or its own seal. A model keeps the start of each
/// ticket and its own reading of the ages. Whether a key still opens a ticket comes from
/// `open_at`, which the tests of keys hold. The run asserts that each case came up.
///
/// Break 1: `open_start` skips the age of the chain. A ticket opens where the model says no.
/// Break 2: the view keeps the last start it opened. A sealed start differs from the model.
/// Break 3: the view keeps the whole start with the earlier wall time. A sealed start differs.
#[test]
fn a_drawn_run_of_chains_never_resumes_past_12_hours() {
    let mut draw = 0x9e37_79b9_7f4a_7c15_u64;
    let mut below = |bound: u64| {
        draw ^= draw << 13;
        draw ^= draw >> 7;
        draw ^= draw << 17;
        (draw >> 11) % bound
    };
    let tickets = Tickets::new();
    let mut now = tickets.born();
    let mut clients: Vec<Vec<(Vec<u8>, Now)>> = vec![Vec::new(); 8];
    let mut came = Came::default();
    for step in 0..20_000_u32 {
        tickets.fix(now);
        let kind = below(16);
        match kind {
            0..=9 => {
                let client = &mut clients[usize::try_from(below(8)).unwrap()];
                let mut offered = Vec::new();
                if kind < 9 {
                    let wanted = 1 + below(3);
                    while u64::try_from(offered.len()).unwrap() < wanted && !client.is_empty() {
                        let pick = usize::try_from(below(client.len() as u64)).unwrap();
                        offered.push(client.remove(pick));
                    }
                }
                let connection = view(&tickets);
                let mut opened: Vec<Now> = Vec::new();
                for (ticket, start) in &offered {
                    let keyed = tickets.open_at(now, ticket).is_some();
                    let wall = now.wall.duration_since(start.wall).unwrap_or_default();
                    let monotonic = now.monotonic.saturating_duration_since(start.monotonic);
                    let (wall, monotonic) = (wall >= LIFETIME, monotonic >= LIFETIME);
                    let fresh = keyed && !wall && !monotonic;
                    let got = connection.decrypt(ticket).is_some();
                    assert_eq!(got, fresh, "step {step}: an open");
                    if !keyed {
                        came.keyless += 1;
                    } else if wall && !monotonic {
                        came.wall += 1;
                    } else if monotonic && !wall {
                        came.monotonic += 1;
                    }
                    if fresh {
                        opened.push(*start);
                    }
                }
                came.many += usize::from(opened.len() >= 2);
                for (at, one) in opened.iter().enumerate() {
                    for other in &opened[at + 1..] {
                        let apart = (one.wall < other.wall && one.monotonic > other.monotonic)
                            || (one.wall > other.wall && one.monotonic < other.monotonic);
                        came.crossed += usize::from(apart);
                    }
                }
                let expected = opened
                    .iter()
                    .copied()
                    .reduce(|one, other| Now {
                        wall: one.wall.min(other.wall),
                        monotonic: one.monotonic.min(other.monotonic),
                    })
                    .unwrap_or(now);
                for _ in 0..2 {
                    let ticket = connection.encrypt(b"session").unwrap();
                    assert_eq!(last_sealed(&tickets), expected, "step {step}: a start");
                    client.push((ticket, expected));
                }
                while client.len() > 4 {
                    client.remove(0);
                }
            }
            10..=12 => {
                let by = below(HOUR);
                now = moved(now, i64::try_from(by).unwrap(), by);
            }
            13 => now = moved(now, -i64::try_from(below(6 * HOUR)).unwrap(), 0),
            14 => now = moved(now, i64::try_from(below(12 * HOUR)).unwrap(), 0),
            _ => now = moved(now, i64::try_from(below(2 * HOUR)).unwrap(), 0),
        }
    }
    assert!(
        came.many > 0
            && came.crossed > 0
            && came.wall > 0
            && came.monotonic > 0
            && came.keyless > 0,
        "a case never came up: {came:?}"
    );
}
