//! The gate of a check: a revision that switches the zone to TLS or QUIC while the check runs
//! stops each later send, whatever path of the check it is on.

use std::sync::atomic::{AtomicBool, Ordering};

use super::*;

/// A primary on loopback whose `udp` answers each datagram, and a gate that fails once the primary
/// heard its first datagram: the revision of the switch lands right after the first send.
async fn switched_after_the_first<U>(udp: U) -> (Primary, Arc<AtomicBool>)
where
    U: FnMut(usize, &Message<'_>) -> Vec<Out> + Send + 'static,
{
    let switched = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&switched);
    let mut udp = udp;
    let primary = Primary::new(
        move |count, query| {
            seen.store(true, Ordering::SeqCst);
            udp(count, query)
        },
        |query| Some(good(query, 8)),
    )
    .await;
    (primary, switched)
}

/// A check of `apex()` with `gate`, as [`check`] runs it.
async fn gated_check(
    primary: SocketAddr,
    gate: &(dyn Fn() -> bool + Send + Sync),
) -> Result<Checked, CheckFailed> {
    let until = Instant::now() + Duration::from_secs(10);
    UpstreamClient::new()
        .check_soa_gated_waiting(primary, &apex(), until, WAIT, gate)
        .await
}

/// A primary that drops the first datagram sees no send again, one that answers TC takes no TCP
/// connect and sees no query over TCP, and one that answers FORMERR or NOTIMP to the OPT record sees
/// no query with none. Each check ends with `Withdrawn`, and no primary takes a TCP connect. Breaks:
/// the send again of the loop, the query over TCP and the query with no OPT record each skip the
/// gate; the query with no OPT record after NOTIMP alone skips it; no gate check before the TCP
/// connect, where the primary that answers TC takes one.
#[tokio::test]
async fn a_switch_after_the_first_send_stops_every_later_send() {
    let drops = |_: usize, _: &Message<'_>| Vec::new();
    let tc = |_: usize, query: &Message<'_>| vec![Out::Datagram(truncated(query, false))];
    let refusing = |rcode: Rcode| {
        move |_: usize, query: &Message<'_>| {
            let mut reply = answer(query, vec![soa(7)], None);
            reply.set_rcode(rcode);
            reply.edns = None;
            reply.answers.clear();
            vec![Out::Datagram(octets(&reply))]
        }
    };
    type Script = Box<dyn FnMut(usize, &Message<'_>) -> Vec<Out> + Send>;
    let scripts: [(&str, Script); 4] = [
        ("drops", Box::new(drops)),
        ("tc", Box::new(tc)),
        ("formerr", Box::new(refusing(Rcode::FORMERR))),
        ("notimp", Box::new(refusing(Rcode::NOTIMP))),
    ];
    for (case, mut script) in scripts {
        let (mut primary, switched) =
            switched_after_the_first(move |count, query| script(count, query)).await;
        let gate = move || !switched.load(Ordering::SeqCst);
        match gated_check(primary.address, &gate).await {
            Err(CheckFailed::Withdrawn { primary: at }) => assert_eq!(at, primary.address),
            other => panic!("{case}: {other:?}"),
        }
        // Each query of the check went out before it ended. A short wait lets loopback hand the
        // last datagram to the primary.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let heard = primary.heard();
        assert_eq!(heard.len(), 1, "{case}: {heard:?}");
        assert!(!heard[0].tcp, "{case}");
        let connects = primary.accepts.before_a_control(primary.address).await;
        assert_eq!(connects, 0, "{case}: a TCP connect went out");
    }
}

/// The open gate gives the result of today for each of these primaries.
#[tokio::test]
async fn the_open_gate_changes_nothing() {
    let mut primary = Primary::new(
        |_, query| vec![Out::Datagram(truncated(query, false))],
        |query| Some(good(query, 8)),
    )
    .await;
    let checked = gated_check(primary.address, crate::gate::OPEN)
        .await
        .unwrap();
    assert_eq!(checked.serial(), Serial::new(8));
    assert_eq!(primary.heard().len(), 2);
    assert_eq!(primary.accepts.before_a_control(primary.address).await, 1);
}
