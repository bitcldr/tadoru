//! The requests of the glue under the real server of `h3`, against raw peers of quinn (ADR-367):
//! the stream that the caller takes, `stopped()`, the codes of a drop, the heads abandoned on a
//! connection, and the data of a request to its true end.

#![cfg(feature = "glue")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/peer.rs"]
mod peer;

use std::time::Duration;

use http3_quic::{DataReader, Limits, Stop};
use peer::*;
use quinn::VarInt;
use tokio::time::timeout;

/// The handler of the tests of requests, by path. Each takes its stream first.
async fn handle(asked: Asked) {
    let Asked {
        request,
        mut stream,
        streams,
        events,
    } = asked;
    let taken = streams
        .take(stream.send_id())
        .expect("a stream of this connection");
    match request.uri().path() {
        "/stop" => {
            let _ = events.send(Event::Stopped(format!("{:?}", taken.stopped.await)));
        }
        "/drop" => drop(stream),
        path => {
            let mut data = DataReader::new(taken.progress);
            let mut length = 0;
            let wait = if path == "/slow" {
                Duration::from_millis(300)
            } else {
                DEADLINE
            };
            let read = timeout(wait, async {
                loop {
                    match data.next(&mut stream).await {
                        Ok(Some(part)) => length += part.len(),
                        Ok(None) => return true,
                        Err(_) => return false,
                    }
                }
            })
            .await;
            match read {
                Ok(true) => reply(&mut stream, 200, length.to_string().as_bytes())
                    .await
                    .unwrap(),
                Ok(false) => {
                    let _ = events.send(Event::BodyFailed);
                    let sent = reply(&mut stream, 400, b"").await.is_ok();
                    let _ = events.send(Event::Answered(sent));
                }
                Err(_) => {
                    let _ = events.send(Event::BodyLate);
                }
            }
        }
    }
}

fn server() -> Served {
    serve(limits(), DEADLINE, handle)
}

#[tokio::test]
async fn empty_data_frames_and_trailers_do_not_end_the_body_early() {
    let served = server();
    let connection = raw(&served).await;
    for empties in 1..=3 {
        let mut request = head(POST, "/echo", 0);
        let empty = frame(0x00, &[]);
        request.extend(empty.repeat(empties));
        request.extend(frame(0x00, b"abc"));
        request.extend(empty.repeat(empties));
        request.extend(frame(0x00, b"de"));
        request.extend(empty.repeat(empties));
        // Trailers: a field section with `user-agent` alone.
        let mut trailers = vec![0x00, 0x00];
        trailers.extend(qpack_int(0x50, 4, 95));
        trailers.extend(qpack_int(0x00, 7, 1));
        trailers.push(b'x');
        let with_trailers = [request.clone(), frame(0x01, &trailers)].concat();
        for (name, bytes) in [("end", request), ("trailers", with_trailers)] {
            let (mut send, mut recv) = connection.open_bi().await.unwrap();
            // Octet by octet, with a pause, so DATA comes late.
            for (index, octet) in bytes.iter().enumerate() {
                send.write_all(std::slice::from_ref(octet)).await.unwrap();
                if index % 7 == 0 {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
            send.finish().unwrap();
            let answer = answer_of(&mut recv).await.unwrap();
            assert!(answer.ends_with(b"5"), "{empties} {name}: {answer:02x?}");
        }
    }
    assert_eq!(ask(&connection, "/echo").await.last(), Some(&b'0'));
}

/// A DATA frame that FIN cuts closes the connection with `H3_FRAME_ERROR`, and the reader of the
/// data never asks for trailers after it, which would reach an assert of `h3` (review H3-X-101).
#[tokio::test]
async fn a_cut_data_frame_never_reaches_the_trailers() {
    let mut served = server();
    let connection = raw(&served).await;
    let (mut send, _recv) = connection.open_bi().await.unwrap();
    send.write_all(&head(POST, "/echo", 0)).await.unwrap();
    send.write_all(&[0x00, 0x00, 0x00, 0x03, b'a'])
        .await
        .unwrap();
    send.finish().unwrap();
    assert_eq!(closed_with(&connection).await, 0x106);
    assert_eq!(served.event().await, Event::Entered(String::from("/echo")));
    assert_eq!(served.event().await, Event::BodyFailed);
    let fresh = raw(&served).await;
    assert_eq!(ask(&fresh, "/echo").await.last(), Some(&b'0'));
}

/// A flood of empty DATA frames that never pauses still lets the task go, so the wait of the
/// handler fires (review H3-A-102).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flood_of_empty_data_frames_lets_the_wait_of_the_handler_fire() {
    let mut served = server();
    let connection = raw(&served).await;
    let (mut send, _recv) = connection.open_bi().await.unwrap();
    send.write_all(&head(POST, "/slow", 0)).await.unwrap();
    let empty = flood(send, &[0x00, 0x00]);
    assert_eq!(served.event().await, Event::Entered(String::from("/slow")));
    assert_eq!(served.event().await, Event::BodyLate);
    empty.abort();
    assert_eq!(ask(&connection, "/echo").await.last(), Some(&b'0'));
}

#[tokio::test]
async fn a_cancel_after_the_request_ends_is_seen() {
    let mut served = server();
    let connection = raw(&served).await;
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&head(GET, "/stop", 0)).await.unwrap();
    send.finish().unwrap();
    assert_eq!(served.event().await, Event::Entered(String::from("/stop")));
    recv.stop(VarInt::from_u32(0x10c)).unwrap();
    assert_eq!(
        served.event().await,
        Event::Stopped(format!("{:?}", Stop::Code(0x10c)))
    );
}

#[tokio::test]
async fn a_dropped_resolver_resets_the_stream_and_never_ends_it() {
    let mut served = serve(limits(), Duration::from_millis(200), handle);
    let connection = raw(&served).await;
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&[0x01]).await.unwrap();
    assert_eq!(reset_of(&mut recv).await, 0x10b, "a reset, not FIN");
    assert_eq!(
        timeout(DEADLINE, send.stopped()).await.unwrap().unwrap(),
        Some(VarInt::from_u32(0x10b))
    );
    assert_eq!(served.event().await, Event::NoHead);
}

#[tokio::test]
async fn a_drop_after_the_take_resets_with_cancelled() {
    let served = server();
    let connection = raw(&served).await;
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&head(GET, "/drop", 0)).await.unwrap();
    send.finish().unwrap();
    assert_eq!(reset_of(&mut recv).await, 0x10c);
}

/// A head whose decoded fields pass 16 KiB gets the 431 of `h3`, ended with FIN, not a reset
/// (review H3-A-104).
#[tokio::test]
async fn a_head_past_its_fields_gets_431_and_an_end() {
    let mut served = server();
    let connection = raw(&served).await;
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&head(GET, "/echo", 16 * 1024 + 100))
        .await
        .unwrap();
    send.finish().unwrap();
    let answer = answer_of(&mut recv).await.expect("an answer with FIN");
    assert_eq!(status_of(&answer), "431", "{answer:02x?}");
    assert_eq!(served.event().await, Event::NoHead);
}

/// A QPACK integer at the front of `octets` with a prefix of `bits` bits, and the octets after it
/// (RFC 9204 section 4.1.1).
fn qpack_int_of(octets: &[u8], bits: u32) -> (usize, &[u8]) {
    let most = (1_usize << bits) - 1;
    let mut value = usize::from(octets[0]) & most;
    let mut rest = &octets[1..];
    if value == most {
        let mut shift = 0;
        loop {
            let octet = rest[0];
            rest = &rest[1..];
            value += usize::from(octet & 0x7f) << shift;
            shift += 7;
            if octet & 0x80 == 0 {
                break;
            }
        }
    }
    (value, rest)
}

/// The `:status` of the answer that begins `answer`: its HEADERS frame, decoded by the rules of
/// QPACK with the static table alone (RFC 9204 sections 4.5.2 and 4.5.4, Appendix A), as the
/// server of `h3` encodes it. Its value is a literal, never Huffman, for a status that the static
/// table does not hold, which `h3` writes in Huffman: "431" is the codes 011010, 011001 and
/// 00001 of RFC 7541 Appendix B, padded with ones, so 0x69 0x90 0xff.
fn status_of(answer: &[u8]) -> String {
    assert_eq!(answer.first(), Some(&0x01), "no HEADERS first");
    // The length of the frame, a QUIC varint (RFC 9000 section 16).
    let size = 1 << (answer[1] >> 6);
    let mut length = usize::from(answer[1] & 0x3f);
    for octet in &answer[2..1 + size] {
        length = (length << 8) | usize::from(*octet);
    }
    let payload = &answer[1 + size..1 + size + length];
    let mut fields = &payload[2..];
    // The statuses of the static table, by index.
    let indexed = [
        (24, "103"),
        (25, "200"),
        (26, "304"),
        (27, "404"),
        (28, "503"),
        (63, "100"),
        (64, "204"),
        (65, "206"),
        (66, "302"),
        (67, "400"),
        (68, "403"),
        (69, "421"),
        (70, "425"),
        (71, "500"),
    ];
    let names = [24, 25, 26, 27, 28, 63, 64, 65, 66, 67, 68, 69, 70, 71];
    while let Some(&first) = fields.first() {
        if first & 0xc0 == 0xc0 {
            let (index, rest) = qpack_int_of(fields, 6);
            if let Some((_, status)) = indexed.iter().find(|(at, _)| *at == index) {
                return (*status).to_owned();
            }
            fields = rest;
        } else if first & 0xf0 == 0x50 || first & 0xf0 == 0x40 {
            let (index, rest) = qpack_int_of(fields, 4);
            let huffman = rest[0] & 0x80 != 0;
            let (length, rest) = qpack_int_of(rest, 7);
            let value = match (huffman, &rest[..length]) {
                (true, [0x69, 0x90, 0xff]) => String::from("431"),
                (true, other) => format!("a value in Huffman: {other:02x?}"),
                (false, plain) => String::from_utf8(plain.to_vec()).unwrap(),
            };
            if first & 0x10 != 0 && names.contains(&index) {
                return value;
            }
            fields = &rest[length..];
        } else {
            panic!("a field line that this decoder does not read: {first:#04x}");
        }
    }
    panic!("no :status")
}

#[tokio::test]
async fn abandoned_heads_close_the_connection_past_their_limit() {
    let limits = Limits {
        abandoned_most: 4,
        ..limits()
    };
    let mut served = serve(limits, Duration::from_millis(200), handle);
    let connection = raw(&served).await;
    let streams = served.streams(0).await;

    // A head that never comes.
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&[0x01]).await.unwrap();
    assert_eq!(reset_of(&mut recv).await, 0x10b);
    // A head that the peer resets.
    let (mut send, _recv) = connection.open_bi().await.unwrap();
    send.write_all(&[0x01, 0x05]).await.unwrap();
    send.reset(VarInt::from_u32(0x10c)).unwrap();
    // A malformed head: no :scheme and no :path.
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&frame(0x01, &[0x00, 0x00, 0xd1]))
        .await
        .unwrap();
    send.finish().unwrap();
    assert!(answer_of(&mut recv).await.is_err());
    // A head past its bound.
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&[varint(0x01), varint(17 * 1024 + 1)].concat())
        .await
        .unwrap();
    assert_eq!(reset_of(&mut recv).await, 0x107);
    for _ in 0..4 {
        assert_eq!(served.event().await, Event::NoHead);
    }
    until(|| streams.abandoned() == 4).await;
    // At the limit, the connection serves, and the registry holds no stream that is gone.
    assert_eq!(ask(&connection, "/echo").await.last(), Some(&b'0'));
    until(|| streams.open() == 0).await;

    // One more closes it.
    let (mut send, _recv) = connection.open_bi().await.unwrap();
    send.write_all(&[0x01]).await.unwrap();
    assert_eq!(closed_with(&connection).await, 0x107);
}
