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
/// opens, and a ticket 12 hours old on either clock never does.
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
                let ticket = tickets.seal_at(now, &step.to_be_bytes()).unwrap();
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
                let opened = tickets.open_at(now, ticket);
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
                    .map(|_| tickets.seal_at(at, &[thread]).unwrap())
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
            .all(|ticket| tickets.open_at(at, ticket).is_some())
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
/// ticket sealed by the one opens in the other, and after 6 hours a seal by either makes the one
/// next key. The control gives each its own keys, and a ticket of one opens nothing in the other.
#[test]
fn doq_and_doh3_of_one_certificate_share_their_keys() {
    for shared in [true, false] {
        let keys = crate::quic::TicketKeys::new();
        let configs = [Protocol::Doq, Protocol::Http3].map(|protocol| {
            let own = crate::quic::TicketKeys::new();
            let (certified, _) = another_certified();
            crate::quic::tls_config_with(certified, protocol, if shared { &keys } else { &own })
                .unwrap()
        });
        let [doq, h3] = &configs;
        let ticket = doq.ticketer.encrypt(b"session").unwrap();
        assert_eq!(h3.ticketer.decrypt(&ticket).is_some(), shared, "{shared}");
        if shared {
            keys.tickets().advance(Duration::from_secs(6 * HOUR));
            assert!(h3.ticketer.encrypt(b"later").is_some());
            assert!(doq.ticketer.encrypt(b"later").is_some());
            assert_eq!(keys.tickets().generations().len(), 2);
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
/// because the session comes back in a ticket of [`Tickets`]: the second guard against early data.
/// The control is the same configuration with tickets off, where rustls resumes from its store and
/// takes the early data. In memory, over TLS alone, which is where rustls decides.
#[test]
fn a_ticket_keeps_early_data_off_on_doq_and_doh3() {
    for protocol in [Protocol::Doq, Protocol::Http3] {
        for ticketed in [true, false] {
            let (certified, root) = another_certified();
            let mut config = crate::quic::tls_config(certified, protocol).unwrap();
            config.max_early_data_size = u32::MAX;
            if !ticketed {
                config.ticketer = Arc::new(NoTickets);
            }
            let served = Arc::new(config);
            let mut client =
                (*client_of_versions(root, &[protocol.alpn()], &[&rustls::version::TLS13])).clone();
            client.enable_early_data = true;
            let client = Arc::new(client);
            let mut wrote = None;
            let mut accepted = false;
            for round in 0..2 {
                let mut server = ServerConnection::new(Arc::clone(&served)).unwrap();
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
