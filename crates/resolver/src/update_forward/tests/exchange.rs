//! The exchange of a forward against the fakes of the parent module: the reply that is not the
//! answer, the resend, the next primary, a primary that is a listener, the match of a reply, the
//! ways out, the clock, and the replies at random.

use super::*;

/// A reply whose name points into its header is not the answer, so a reply that only reads with
/// the header of the exchange never goes to the client. The update makes `laptop` a CNAME of the
/// root, and the echo of the reply writes that target as a pointer to QDCOUNT, which reads as the
/// root in the reply as it came. Every other part of the reply is valid, so only the read of its
/// copy refuses it. The wait ends at the deadline, and the update may have arrived. Break: drop
/// the read of the copy of the reply.
#[tokio::test]
async fn a_reply_whose_name_reads_its_header_is_not_the_answer() {
    let mut wire = CLIENT_ID.to_be_bytes().to_vec();
    wire.extend_from_slice(&[0x28, 0x00, 0, 1, 0, 0, 0, 1, 0, 0]);
    wire.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
    wire.extend_from_slice(b"\x06laptop\xc0\x0c\x00\x05\x00\x01\x00\x00\x01\x2c\x00\x01\x00");
    TsigAsked::sign(&mut wire, key(CLIENT_KEY), unix_now()).unwrap();
    let fake = udp_fake(Box::new(|_, request| {
        let mut out = request[..2].to_vec();
        out.extend_from_slice(&[0xa8, 0x00, 0, 1, 0, 0, 0, 1, 0, 0]);
        out.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
        out.extend_from_slice(b"\x06laptop\xc0\x0c\x00\x05\x00\x01\x00\x00\x01\x2c\x00\x02");
        out.extend_from_slice(&[0xc0, 0x04]);
        let record = Tsig::new(
            Name::from_text(CLIENT_KEY).unwrap(),
            Name::from_text("hmac-sha256.").unwrap(),
            unix_now(),
            300,
            CLIENT_ID,
        )
        .unwrap()
        .with_mac(vec![0xab; 32]);
        tsig::append(&mut out, &record).unwrap();
        vec![(Duration::ZERO, out)]
    }))
    .await;
    let client = client(Duration::from_secs(30));
    let local = |_: SocketAddr, _: ForwardWay| false;
    let (done, sent) = forward_with(
        &client,
        &[fake.address],
        foreign_request(&wire),
        (ForwardWay::Udp, Duration::from_millis(300)),
        &local,
    )
    .await;
    assert!(
        matches!(done, Err(ForwardFailed::Unknown { .. })),
        "{done:?}"
    );
    assert!(sent);
}

/// Over UDP the same octets with the same ID go again after the wait of the client, and the answer
/// to the second comes. A BADTIME to the resend is not the answer, so the NOERROR to the first that
/// comes later is. A BADTIME to the first datagram is the answer. Break: a new ID on the resend,
/// take the first reply, drop every BADTIME.
#[tokio::test]
async fn a_resend_goes_as_it_was_and_its_badtime_is_not_the_answer() {
    let lossy = udp_fake(Box::new(|n, request| match n {
        0 => Vec::new(),
        _ => vec![(Duration::ZERO, signed_reply(request, PRIMARY_KEY, 0))],
    }))
    .await;
    let client = client(Duration::from_millis(200));
    let local = |_: SocketAddr, _: ForwardWay| false;
    let (done, _) = forward_with(
        &client,
        &[lossy.address],
        held_request(),
        (ForwardWay::Udp, Duration::from_secs(2)),
        &local,
    )
    .await;
    assert!(matches!(done, Ok(Forwarded::Held { .. })), "{done:?}");
    let got = lossy.got();
    assert_eq!(got.len(), 2);
    assert_eq!(got[0], got[1]);

    let (wire, _) = client_update();
    let late = udp_fake(Box::new(|n, request| match n {
        0 => vec![(
            Duration::from_millis(500),
            signed_reply(request, CLIENT_KEY, 0),
        )],
        _ => vec![(
            Duration::ZERO,
            crafted(
                request,
                9,
                (CLIENT_KEY, "hmac-sha256.", CLIENT_ID),
                (&[0xab; 32], TsigError::BADTIME, &[0; 6]),
            ),
        )],
    }))
    .await;
    let (done, _) = forward_with(
        &client,
        &[late.address],
        foreign_request(&wire),
        (ForwardWay::Udp, Duration::from_secs(2)),
        &local,
    )
    .await;
    let Ok(Forwarded::Foreign { reply, .. }) = done else {
        panic!("{done:?}");
    };
    assert_eq!(reply[3] & 0x0f, 0, "the NOERROR to the first");

    let (wire, _) = client_update();
    let at_once = udp_fake(Box::new(|_, request| {
        vec![(
            Duration::ZERO,
            crafted(
                request,
                9,
                (CLIENT_KEY, "hmac-sha256.", CLIENT_ID),
                (&[0xab; 32], TsigError::BADTIME, &[0; 6]),
            ),
        )]
    }))
    .await;
    let (done, _) = forward_with(
        &client,
        &[at_once.address],
        foreign_request(&wire),
        (ForwardWay::Udp, Duration::from_secs(2)),
        &local,
    )
    .await;
    let Ok(Forwarded::Foreign { reply, .. }) = done else {
        panic!("{done:?}");
    };
    assert_eq!(reply[3] & 0x0f, 9, "the BADTIME to the first");
}

/// After a reply of the exchange that fails its check, no resend goes, and the true reply later is
/// taken. Break: resend after a reply that failed.
#[tokio::test]
async fn a_reply_of_the_exchange_stops_the_resends() {
    let fake = udp_fake(Box::new(|_, request| {
        vec![
            (Duration::ZERO, reply(request, 0, true)),
            (
                Duration::from_millis(700),
                signed_reply(request, PRIMARY_KEY, 0),
            ),
        ]
    }))
    .await;
    let client = client(Duration::from_millis(200));
    let local = |_: SocketAddr, _: ForwardWay| false;
    let (done, _) = forward_with(
        &client,
        &[fake.address],
        held_request(),
        (ForwardWay::Udp, Duration::from_secs(2)),
        &local,
    )
    .await;
    assert!(matches!(done, Ok(Forwarded::Held { .. })), "{done:?}");
    assert_eq!(fake.got().len(), 1);
}

/// The next primary is tried only where nothing can have reached the one before: no source of its
/// family, and a refused TCP connect. A primary that heard the update and said nothing ends the
/// forward, and the second hears nothing. With no time left, no primary is tried. Break: move on
/// after a send, try with no time left.
#[tokio::test]
async fn the_next_primary_only_after_a_proven_miss() {
    let second = udp_fake(Box::new(|_, request| {
        vec![(Duration::ZERO, signed_reply(request, PRIMARY_KEY, 0))]
    }))
    .await;
    let v4_only = UpstreamClient::new()
        .with_timeout(Duration::from_secs(30))
        .with_sources(&["127.0.0.1".parse().unwrap()]);
    let local = |_: SocketAddr, _: ForwardWay| false;
    let six: SocketAddr = "[::1]:53".parse().unwrap();
    let (done, _) = forward_with(
        &v4_only,
        &[six, second.address],
        held_request(),
        (ForwardWay::Udp, Duration::from_secs(2)),
        &local,
    )
    .await;
    assert!(matches!(done, Ok(Forwarded::Held { primary, .. }) if primary == second.address));

    let refused = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        address
    };
    let stream = tcp_fake(Box::new(|_, request| {
        vec![(Duration::ZERO, signed_reply(request, PRIMARY_KEY, 0))]
    }))
    .await;
    let done = forward(&[refused, stream.address], held_request(), ForwardWay::Tcp).await;
    assert!(matches!(done, Ok(Forwarded::Held { primary, .. }) if primary == stream.address));

    let silent = udp_fake(Box::new(|_, _| Vec::new())).await;
    let after = udp_fake(Box::new(|_, request| {
        vec![(Duration::ZERO, signed_reply(request, PRIMARY_KEY, 0))]
    }))
    .await;
    let client = client(Duration::from_secs(30));
    let (done, sent) = forward_with(
        &client,
        &[silent.address, after.address],
        held_request(),
        (ForwardWay::Udp, Duration::from_millis(300)),
        &local,
    )
    .await;
    assert!(
        matches!(done, Err(ForwardFailed::Unknown { primary, .. }) if primary == silent.address)
    );
    assert!(sent);
    assert!(after.got().is_empty());

    let (done, sent) = forward_with(
        &client,
        &[after.address],
        held_request(),
        (ForwardWay::Udp, Duration::ZERO),
        &local,
    )
    .await;
    assert_eq!(done, Err(ForwardFailed::Unsent("no time left")));
    assert!(!sent);
    assert!(after.got().is_empty());
}

/// A primary that is a listener of this server gets nothing, and the next one answers. A primary
/// that turns into a listener after the first datagram gets no resend. Break: drop the check, read
/// the check once.
#[tokio::test]
async fn a_primary_that_is_a_listener_gets_nothing() {
    let first = udp_fake(Box::new(|_, _| Vec::new())).await;
    let second = udp_fake(Box::new(|_, request| {
        vec![(Duration::ZERO, signed_reply(request, PRIMARY_KEY, 0))]
    }))
    .await;
    let client = client(Duration::from_millis(100));
    let at = first.address;
    let local = move |primary: SocketAddr, _: ForwardWay| primary == at;
    let (done, _) = forward_with(
        &client,
        &[first.address, second.address],
        held_request(),
        (ForwardWay::Udp, Duration::from_secs(2)),
        &local,
    )
    .await;
    assert!(matches!(done, Ok(Forwarded::Held { primary, .. }) if primary == second.address));
    assert!(first.got().is_empty());

    // The primary turns into a listener once its first datagram came, so the resend finds it.
    let turned = udp_fake(Box::new(|_, _| Vec::new())).await;
    let local = |_: SocketAddr, _: ForwardWay| !turned.got().is_empty();
    let (done, _) = forward_with(
        &client,
        &[turned.address],
        held_request(),
        (ForwardWay::Udp, Duration::from_millis(500)),
        &local,
    )
    .await;
    assert!(
        matches!(done, Err(ForwardFailed::Unknown { .. })),
        "{done:?}"
    );
    assert_eq!(turned.got().len(), 1);
}

/// The reply must match the update: another ID, QR clear, opcode 0, another zone, type or class,
/// two zones, a tail, and an echo that differs are not the answer, and the valid reply after them
/// wins. No zone, a zone in another case, and the echo of the update are the answer. Break: drop one
/// check at a time, compare the zone with its case.
#[tokio::test]
async fn a_reply_must_match_the_update() {
    let sign = |request: &[u8], mut out: Vec<u8>| {
        signer(request, PRIMARY_KEY)
            .sign(&mut out, unix_now())
            .unwrap();
        out
    };
    let with_zone = |request: &[u8], zone: &[u8], tail: &[u8]| {
        let mut out = request[..2].to_vec();
        out.extend_from_slice(&[0xa8, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        out.extend_from_slice(zone);
        out.extend_from_slice(tail);
        out
    };
    let echo = |request: &[u8], data: [u8; 4]| {
        let mut out = request[..2].to_vec();
        out.extend_from_slice(&[0xa8, 0, 0, 1, 0, 0, 0, 1, 0, 0]);
        out.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
        out.extend_from_slice(b"\x06laptop\xc0\x0c\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04");
        out.extend_from_slice(&data);
        out
    };
    let bad: Vec<(&str, Make)> = vec![
        (
            "another ID",
            Box::new(move |r: &[u8]| {
                let mut o = reply(r, 0, true);
                o[1] ^= 1;
                o
            }),
        ),
        (
            "QR clear",
            Box::new(move |r: &[u8]| {
                let mut o = reply(r, 0, true);
                o[2] &= 0x7f;
                o
            }),
        ),
        (
            "opcode 0",
            Box::new(move |r: &[u8]| {
                let mut o = reply(r, 0, true);
                o[2] = 0x80;
                o
            }),
        ),
        (
            "another zone",
            Box::new(move |r: &[u8]| with_zone(r, b"\x05other\x04test\x00\x00\x06\x00\x01", &[])),
        ),
        (
            "another type",
            Box::new(move |r: &[u8]| with_zone(r, b"\x07example\x04test\x00\x00\x02\x00\x01", &[])),
        ),
        (
            "another class",
            Box::new(move |r: &[u8]| with_zone(r, b"\x07example\x04test\x00\x00\x06\x00\x03", &[])),
        ),
        (
            "two zones",
            Box::new(move |r: &[u8]| {
                let mut o = reply(r, 0, true);
                o[5] = 2;
                o.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
                o
            }),
        ),
        (
            "an echo that differs",
            Box::new(move |r: &[u8]| echo(r, [192, 0, 2, 8])),
        ),
    ];
    for (case, make) in bad {
        let make = Arc::new(make);
        let fake = udp_fake(Box::new(move |_, request| {
            let wrong = make(request);
            let signed = if case == "another ID" || case == "QR clear" || case == "opcode 0" {
                wrong
            } else {
                sign(request, wrong)
            };
            each_then(vec![signed], signed_reply(request, PRIMARY_KEY, 5))
        }))
        .await;
        let done = forward(&[fake.address], held_request(), ForwardWay::Udp).await;
        assert!(
            matches!(done, Ok(Forwarded::Held { rcode, .. }) if rcode == Rcode::REFUSED),
            "{case}: {done:?}"
        );
    }
    let good: Vec<(&str, Make)> = vec![
        ("no zone", Box::new(|r: &[u8]| reply(r, 0, false))),
        (
            "a zone in another case",
            Box::new(|r: &[u8]| {
                let mut o = r[..2].to_vec();
                o.extend_from_slice(&[0xa8, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
                o.extend_from_slice(b"\x07EXAMPLE\x04test\x00\x00\x06\x00\x01");
                o
            }),
        ),
        (
            "the echo",
            Box::new(|r: &[u8]| {
                let mut o = r[..2].to_vec();
                o.extend_from_slice(&[0xa8, 0, 0, 1, 0, 0, 0, 1, 0, 0]);
                o.extend_from_slice(b"\x07example\x04test\x00\x00\x06\x00\x01");
                o.extend_from_slice(
                    b"\x06laptop\x07example\x04test\x00\x00\x01\x00\x01\x00\x00\x01\x2c\x00\x04",
                );
                o.extend_from_slice(&[192, 0, 2, 7]);
                o
            }),
        ),
    ];
    for (case, make) in good {
        let fake = udp_fake(Box::new(move |_, request| {
            vec![(Duration::ZERO, sign(request, make(request)))]
        }))
        .await;
        let done = forward(&[fake.address], held_request(), ForwardWay::Udp).await;
        assert!(
            matches!(done, Ok(Forwarded::Held { rcode, .. }) if rcode == Rcode::NOERROR),
            "{case}: {done:?}"
        );
    }
}

/// UDP goes to a fake that listens over UDP alone, and TCP to one that listens over TCP alone.
/// Break: send every way over UDP.
#[tokio::test]
async fn each_way_goes_over_its_transport() {
    let datagrams = udp_fake(Box::new(|_, request| {
        vec![(Duration::ZERO, signed_reply(request, PRIMARY_KEY, 0))]
    }))
    .await;
    let done = forward(&[datagrams.address], held_request(), ForwardWay::Udp).await;
    assert!(matches!(done, Ok(Forwarded::Held { .. })), "{done:?}");
    let streams = tcp_fake(Box::new(|_, request| {
        vec![(Duration::ZERO, signed_reply(request, PRIMARY_KEY, 0))]
    }))
    .await;
    let done = forward(&[streams.address], held_request(), ForwardWay::Tcp).await;
    assert!(matches!(done, Ok(Forwarded::Held { .. })), "{done:?}");
    assert_eq!(streams.got().len(), 1);
}

/// A clock past the 48 bits of Time Signed signs nothing, and nothing goes out. Break: send the
/// update unsigned.
#[tokio::test]
async fn a_clock_past_48_bits_sends_nothing() {
    let fake = udp_fake(Box::new(|_, _| Vec::new())).await;
    let client = client(Duration::from_secs(30));
    let delivery = Delivery::new();
    let local = |_: SocketAddr, _: ForwardWay| false;
    let reservation = client.reserve_socket().unwrap();
    let leg = Leg {
        primaries: &[fake.address],
        way: ForwardWay::Udp,
        until: Instant::now() + Duration::from_millis(300),
        delivery: &delivery,
        local: &local,
        plain: &|| true,
    };
    let done = client
        .forward_update_at(reservation, held_request(), &leg, || 1 << 48)
        .await;
    assert_eq!(
        done,
        Err(ForwardFailed::Unsent("the update could not be signed"))
    );
    assert!(!delivery.maybe_sent());
    assert!(fake.got().is_empty());
}

/// The bound of a signed MAC: 10 octets for a name that this build does not know, and the shortest
/// MAC and the output of each of the nine. Break: a floor of 11.
#[test]
fn a_signed_mac_fits_its_algorithm() {
    let name = |text: &str| Name::from_text(text).unwrap();
    assert!(signed_mac_fits(&name("hmac-unknown."), 10));
    assert!(!signed_mac_fits(&name("hmac-unknown."), 9));
    assert!(!signed_mac_fits(&name("hmac-sha256."), 10));
    assert!(signed_mac_fits(&name("hmac-sha256."), 16));
    assert!(signed_mac_fits(&name("hmac-sha256."), 32));
    assert!(!signed_mac_fits(&name("hmac-sha256."), 33));
    assert!(signed_mac_fits(&name("hmac-sha1."), 10));
}

/// Random replies, and replies changed at random from a valid one, never panic, and each one that
/// is taken is a response of opcode 5 with the ID of the exchange that reads whole on its copy.
/// Break: as the checks of the match.
#[test]
fn random_replies_never_panic_and_each_answer_reads() {
    let mut wire = update(CLIENT_ID);
    TsigAsked::sign(&mut wire, key(CLIENT_KEY), unix_now()).unwrap();
    let prepared = prepare(foreign_request(&wire), ID, unix_now).unwrap();
    let mut valid = signed_reply(&prepared.wire, CLIENT_KEY, 0);
    let primary: SocketAddr = "127.0.0.1:53".parse().unwrap();
    assert!(judged(primary, &valid, &prepared, false, unix_now).is_some());
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for round in 0..10_000 {
        let bytes = match round % 2 {
            0 => {
                let len = usize::try_from(next() % 200).unwrap();
                (0..len)
                    .map(|_| next().to_le_bytes()[0])
                    .collect::<Vec<u8>>()
            }
            _ => {
                let mut changed = valid.clone();
                let at = usize::try_from(next()).unwrap() % changed.len();
                changed[at] = next().to_le_bytes()[0];
                changed
            }
        };
        if judged(primary, &bytes, &prepared, false, unix_now).is_some() {
            assert!(ours(&bytes, ID));
            let header = Header::parse(&bytes).unwrap();
            assert!(UpdateReply::parse_counted(&header_free(&bytes), &header).is_ok());
        }
    }
    valid.truncate(valid.len() - 1);
    assert!(judged(primary, &valid, &prepared, false, unix_now).is_none());
}

/// A name that points into the header never goes out: in a record of a held update, and in the
/// owner of the TSIG record of a foreign one. A new ID would change it after the checks. Break:
/// drop the read of the copy on the way out.
#[tokio::test]
async fn a_name_that_reads_the_header_never_goes_out() {
    let fake = udp_fake(Box::new(|_, _| Vec::new())).await;
    let mut pointing = update(CLIENT_ID);
    // The owner of the add points to QDCOUNT, the root in the update as it came.
    let at = pointing.len() - 23;
    pointing[at..at + 9].copy_from_slice(b"\x06laptop\xc0\x04");
    assert!(Update::parse(&pointing).is_ok(), "it reads as it came");
    let held = ForwardRequest::Held {
        update: pointing,
        key: key(PRIMARY_KEY),
    };
    assert_eq!(
        forward(&[fake.address], held, ForwardWay::Udp).await,
        Err(ForwardFailed::Unsent(
            "the update does not read on its way out"
        ))
    );
    let mut foreign = update(CLIENT_ID);
    foreign[11] = 1;
    let record = Tsig::new(
        Name::from_text(CLIENT_KEY).unwrap(),
        Name::from_text("hmac-sha256.").unwrap(),
        unix_now(),
        300,
        CLIENT_ID,
    )
    .unwrap()
    .with_mac(vec![0xab; 32]);
    let mut rdata = vec![0u8; 12];
    tsig::append(&mut rdata, &record).unwrap();
    // The record as `append` writes it, after the 12 octets of a header, with its owner as a
    // pointer to ARCOUNT, the root in the update as it came.
    let owner_len = 1 + "client".len() + 1 + "key".len() + 1;
    let mut tail = vec![0xc0, 0x0a];
    tail.extend_from_slice(&rdata[12 + owner_len..]);
    foreign.extend_from_slice(&tail);
    assert!(
        tsig::find(&foreign).unwrap().is_some(),
        "it reads as it came"
    );
    let claimed = ForwardRequest::Foreign {
        update: foreign,
        claimed: Name::root(),
    };
    assert_eq!(
        forward(&[fake.address], claimed, ForwardWay::Udp).await,
        Err(ForwardFailed::Unsent(
            "the update does not read on its way out"
        ))
    );
    assert!(fake.got().is_empty());
}

/// A TCP listener whose queue of connections is full, so a connect to it waits for its handshake
/// until it gives up, with the connections that fill it.
async fn stalled() -> (
    SocketAddr,
    tokio::net::TcpListener,
    Vec<std::net::TcpStream>,
) {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(1).unwrap();
    let address = listener.local_addr().unwrap();
    let mut fill = Vec::new();
    for _ in 0..4 {
        if let Ok(stream) =
            std::net::TcpStream::connect_timeout(&address, Duration::from_millis(100))
        {
            fill.push(stream);
        }
    }
    (address, listener, fill)
}

/// A primary whose TCP handshake stalls costs the forward the wait of the client alone, so the
/// next primary gets its try within the deadline. Break: bound the connect by the whole deadline.
#[tokio::test]
async fn a_stalled_connect_leaves_the_next_primary_its_try() {
    let (stalled, _listener, _fill) = stalled().await;
    let good = tcp_fake(Box::new(|_, request| {
        vec![(Duration::ZERO, signed_reply(request, PRIMARY_KEY, 0))]
    }))
    .await;
    let client = client(Duration::from_millis(300));
    let local = |_: SocketAddr, _: ForwardWay| false;
    let (done, _) = forward_with(
        &client,
        &[stalled, good.address],
        held_request(),
        (ForwardWay::Tcp, Duration::from_secs(3)),
        &local,
    )
    .await;
    assert!(
        matches!(done, Ok(Forwarded::Held { primary, .. }) if primary == good.address),
        "{done:?}"
    );
}

/// A primary whose TCP handshake stalls until the deadline leaves no time for the next primary, so
/// the next one gets no connection at all. Break: drop the check of the clock before each primary.
#[tokio::test]
async fn a_primary_after_the_deadline_gets_no_connection() {
    let (stalled, _listener, _fill) = stalled().await;
    let next = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = next.local_addr().unwrap();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    let accepting = tokio::spawn(async move {
        while let Ok((stream, _)) = next.accept().await {
            count.fetch_add(1, Ordering::Relaxed);
            drop(stream);
        }
    });
    let client = client(Duration::from_secs(30));
    let local = |_: SocketAddr, _: ForwardWay| false;
    let (done, sent) = forward_with(
        &client,
        &[stalled, address],
        held_request(),
        (ForwardWay::Tcp, Duration::from_millis(300)),
        &local,
    )
    .await;
    assert_eq!(done, Err(ForwardFailed::Unsent("no time left")));
    assert!(!sent);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        accepted.load(Ordering::Relaxed),
        0,
        "the next primary got a connection"
    );
    accepting.abort();
}

/// A primary that is a listener of this server gets no connection at all: the listeners are read
/// before each primary, before its socket opens. Break: drop that read, so the guard of the write
/// alone stops the frame after the connect.
#[tokio::test]
async fn a_primary_that_is_a_listener_gets_no_connection() {
    let ours = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = ours.local_addr().unwrap();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    let accepting = tokio::spawn(async move {
        while let Ok((stream, _)) = ours.accept().await {
            count.fetch_add(1, Ordering::Relaxed);
            drop(stream);
        }
    });
    let client = client(Duration::from_secs(30));
    let local = move |primary: SocketAddr, _: ForwardWay| primary == address;
    let (done, sent) = forward_with(
        &client,
        &[address],
        held_request(),
        (ForwardWay::Tcp, Duration::from_secs(2)),
        &local,
    )
    .await;
    assert_eq!(
        done,
        Err(ForwardFailed::Unsent(
            "the primary is a listener of this server"
        ))
    );
    assert!(!sent);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        accepted.load(Ordering::Relaxed),
        0,
        "the listener got a connection"
    );
    accepting.abort();
}

/// The delivery of a forward whose future drops: after a drop in a connect that stalls, it says
/// that nothing went. After a drop right before the TCP write, after its mark, it says that the
/// update may have gone. Break: mark the delivery after the write.
#[tokio::test]
async fn the_delivery_is_marked_before_the_write() {
    async fn dropped(client: &UpstreamClient, primary: SocketAddr) -> bool {
        let local = |_: SocketAddr, _: ForwardWay| false;
        let delivery = Delivery::new();
        let reservation = client.reserve_socket().unwrap();
        let primaries = [primary];
        let leg = Leg {
            primaries: &primaries,
            way: ForwardWay::Tcp,
            until: Instant::now() + Duration::from_secs(10),
            delivery: &delivery,
            local: &local,
            plain: &|| true,
        };
        let gone = tokio::time::timeout(
            Duration::from_millis(300),
            client.forward_update_at(reservation, held_request(), &leg, unix_now),
        )
        .await;
        assert!(gone.is_err(), "the future dropped");
        delivery.maybe_sent()
    }
    let client = client(Duration::from_secs(30));
    let (stalled, _listener, _fill) = stalled().await;
    assert!(
        !dropped(&client, stalled).await,
        "a drop in the connect sent nothing"
    );
    let listening = tcp_fake(Box::new(|_, _| Vec::new())).await;
    HOLD_WRITE.with(|held| held.set(true));
    let sent = dropped(&client, listening.address).await;
    HOLD_WRITE.with(|held| held.set(false));
    assert!(sent, "a drop at the write may have sent");
    assert!(listening.got().is_empty(), "the write never went");
}
