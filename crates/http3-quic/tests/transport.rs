//! The transport of the glue under the real server of `h3`, against raw peers of quinn (ADR-367):
//! the bounds of a frame, a breach that ends both halves, a frame cut by FIN, the budget of a
//! connection, the yield of a stream, and the buffers that a stream keeps.

#![cfg(feature = "glue")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/peer.rs"]
mod peer;

use std::time::Duration;

use bytes::{Buf, Bytes};
use http3_quic::Limits;
use peer::*;
use quinn::VarInt;
use tokio::time::timeout;

/// Read the body of a request with `h3` alone, to its end and its trailers, and give its length.
async fn body_of(stream: &mut Stream) -> Result<usize, h3::error::StreamError> {
    let mut length = 0;
    while let Some(part) = stream.recv_data().await? {
        length += part.remaining();
    }
    stream.recv_trailers().await?;
    Ok(length)
}

/// The handler of the tests of the transport, by path.
async fn handle(asked: Asked) {
    let Asked {
        request,
        mut stream,
        events,
        ..
    } = asked;
    match request.uri().path() {
        "/answer-now" => reply(&mut stream, 200, b"now").await.unwrap(),
        "/hold" => std::future::pending().await,
        "/early" => {
            // Read what came, until a read waits for the rest that never comes.
            while let Ok(read) = timeout(Duration::from_millis(100), stream.recv_data()).await {
                assert!(matches!(read, Ok(Some(_))), "the body failed or ended");
            }
            stream.stop_sending(h3::error::Code::H3_NO_ERROR);
            reply(&mut stream, 200, b"early").await.unwrap();
        }
        "/slow" => {
            if timeout(Duration::from_millis(300), body_of(&mut stream))
                .await
                .is_err()
            {
                let _ = events.send(Event::BodyLate);
            }
        }
        "/split" => {
            let (mut send, mut recv) = stream.split();
            let reading =
                tokio::spawn(async move { while let Ok(Some(_)) = recv.recv_data().await {} });
            let response = http::Response::builder().status(200).body(()).unwrap();
            let mut failed = send.send_response(response).await.is_err();
            for _ in 0..64 {
                if failed {
                    break;
                }
                failed = send
                    .send_data(Bytes::from(vec![7; 16 * 1024]))
                    .await
                    .is_err();
            }
            let _ = events.send(Event::WriteFailed(failed));
            reading.abort();
        }
        path => {
            if path == "/late-read" {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            match body_of(&mut stream).await {
                Ok(length) => reply(&mut stream, 200, length.to_string().as_bytes())
                    .await
                    .unwrap(),
                Err(_) => {
                    let _ = events.send(Event::BodyFailed);
                    let sent = reply(&mut stream, 400, b"").await.is_ok();
                    let _ = events.send(Event::Answered(sent));
                }
            }
        }
    }
}

fn server() -> Served {
    serve(limits(), DEADLINE, handle)
}

#[tokio::test]
async fn a_request_with_a_large_body_flows_through_the_glue() {
    let served = server();
    let connection = raw(&served).await;
    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(connection.clone()))
        .await
        .unwrap();
    tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });
    let request = http::Request::post("https://example.test/echo")
        .body(())
        .unwrap();
    let mut stream = send.send_request(request).await.unwrap();
    for _ in 0..256 {
        stream
            .send_data(Bytes::from(vec![7; 16 * 1024]))
            .await
            .unwrap();
    }
    stream.finish().await.unwrap();
    let response = stream.recv_response().await.unwrap();
    assert_eq!(response.status(), 200);
    let mut body = Vec::new();
    while let Some(mut part) = stream.recv_data().await.unwrap() {
        body.extend_from_slice(&part.copy_to_bytes(part.remaining()));
    }
    assert_eq!(body, b"4194304");
    let streams = served.streams(0).await;
    until(|| streams.held() == 0 && streams.buffered() == 0).await;
}

#[tokio::test]
async fn a_frame_past_its_bound_ends_its_stream_and_grows_no_memory() {
    let mut served = server();
    let connection = raw(&served).await;

    // An unknown frame of 1 GiB inside a body: the stream ends both ways with 0x107, the handler
    // cannot answer, and the peer could send no more than its credit.
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&head(POST, "/echo", 0)).await.unwrap();
    send.write_all(&frame(0x00, b"abc")).await.unwrap();
    send.write_all(&[varint(0x21), varint(1 << 30)].concat())
        .await
        .unwrap();
    let mut written = 0_usize;
    let stopped = loop {
        match timeout(DEADLINE, send.write(&[0; 16 * 1024]))
            .await
            .unwrap()
        {
            Ok(wrote) => written += wrote,
            Err(quinn::WriteError::Stopped(code)) => break code.into_inner(),
            Err(other) => panic!("{other:?}"),
        }
    };
    assert_eq!(stopped, 0x107);
    assert!(written <= 64 * 1024, "{written} octets went past the head");
    assert_eq!(reset_of(&mut recv).await, 0x107);
    assert_eq!(served.event().await, Event::Entered(String::from("/echo")));
    assert_eq!(served.event().await, Event::BodyFailed);
    assert_eq!(
        served.event().await,
        Event::Answered(false),
        "no answer after a breach"
    );

    // HEADERS of 17 KiB and one octet, as the first frame: the head never resolves.
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&[varint(0x01), varint(17 * 1024 + 1)].concat())
        .await
        .unwrap();
    assert_eq!(reset_of(&mut recv).await, 0x107);
    assert_eq!(served.event().await, Event::NoHead);

    // The connection serves on, and holds nothing.
    assert_eq!(ask(&connection, "/echo").await.last(), Some(&b'0'));
    let streams = served.streams(0).await;
    until(|| streams.held() == 0 && streams.buffered() == 0).await;
}

/// A breach while the handler routes, before it reads the body: it reads the breach then, and no
/// answer goes out (review H3-A-114).
#[tokio::test]
async fn a_breach_while_the_handler_routes_ends_the_stream() {
    let mut served = server();
    let connection = raw(&served).await;
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&head(POST, "/late-read", 0)).await.unwrap();
    send.write_all(&[varint(0x21), varint(1 << 30)].concat())
        .await
        .unwrap();
    assert_eq!(
        served.event().await,
        Event::Entered(String::from("/late-read"))
    );
    assert_eq!(reset_of(&mut recv).await, 0x107);
    assert_eq!(served.event().await, Event::BodyFailed);
    assert_eq!(served.event().await, Event::Answered(false));
}

/// A breach wakes a write that waits for the credit of the peer: its send fails at once, and the
/// stream is reset with 0x107 though the peer never gave credit (review H3-X-104).
#[tokio::test]
async fn a_breach_wakes_a_write_that_waits_for_credit() {
    let mut served = server();
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window(VarInt::from_u32(4096));
    let connection = raw_with(&served, transport).await;
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&head(POST, "/split", 0)).await.unwrap();
    assert_eq!(served.event().await, Event::Entered(String::from("/split")));
    // The writer fills the credit of 4 KiB and waits.
    tokio::time::sleep(Duration::from_millis(100)).await;
    send.write_all(&[varint(0x21), varint(1 << 30)].concat())
        .await
        .unwrap();
    assert_eq!(served.event().await, Event::WriteFailed(true));
    assert_eq!(reset_of(&mut recv).await, 0x107);
}

#[tokio::test]
async fn a_frame_past_16_kib_on_the_control_stream_closes_the_connection() {
    let served = server();
    let connection = raw(&served).await;
    let mut send = control(&connection).await;
    send.write_all(&[varint(0x21), varint(16 * 1024 + 1)].concat())
        .await
        .unwrap();
    assert_eq!(closed_with(&connection).await, 0x107);
}

/// A flood of small control frames: while it comes, the connection gathers at most one frame of
/// room and one buffer of its size, and it serves (review H3-A-113).
#[tokio::test]
async fn a_flood_of_small_control_frames_holds_one_frame_at_most() {
    let served = server();
    let connection = raw(&served).await;
    let send = control(&connection).await;
    let flooding = flood(send, &[0x0d, 0x01, 0x00]);
    let streams = served.streams(0).await;
    for _ in 0..50 {
        assert!(streams.held() <= 1, "{}", streams.held());
        assert!(streams.buffered() <= 16, "{}", streams.buffered());
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(ask(&connection, "/echo").await.last(), Some(&b'0'));
    flooding.abort();
    assert!(connection.close_reason().is_none());
}

/// A frame that cannot be read closes the connection with `H3_FRAME_ERROR` on any stream: a
/// padded GOAWAY, CANCEL_PUSH or MAX_PUSH_ID, and the type of a WebTransport stream (review
/// H3-X-105).
#[tokio::test]
async fn a_frame_that_cannot_be_read_closes_the_connection_with_a_frame_error() {
    for kind in [0x03_u8, 0x07, 0x0d] {
        let padded = [vec![kind, 0x0a, 0x00], varint(0x21), varint(1 << 30)].concat();
        // On the control stream, an octet at a time.
        let served = server();
        let connection = raw(&served).await;
        let mut send = control(&connection).await;
        for octet in &padded {
            send.write_all(std::slice::from_ref(octet)).await.unwrap();
        }
        assert_eq!(closed_with(&connection).await, 0x106, "{kind:#x}");
        // On a request stream, after its head.
        let served = server();
        let connection = raw(&served).await;
        let (mut send, _recv) = connection.open_bi().await.unwrap();
        send.write_all(&head(POST, "/echo", 0)).await.unwrap();
        send.write_all(&padded).await.unwrap();
        assert_eq!(closed_with(&connection).await, 0x106, "{kind:#x}");
    }
    let served = server();
    let connection = raw(&served).await;
    let (mut send, _recv) = connection.open_bi().await.unwrap();
    send.write_all(&[0x40, 0x41, 0x00]).await.unwrap();
    assert_eq!(closed_with(&connection).await, 0x106);
}

/// A DATA frame that FIN cuts, with none or part of its payload, closes the connection with
/// `H3_FRAME_ERROR` and never panics: `h3` would reach an assert of `FrameStream::poll_next` from
/// the read of the trailers (review H3-X-101). Its room goes back, and the server answers a new
/// connection.
#[tokio::test]
async fn a_data_frame_cut_by_fin_closes_the_connection_and_never_panics() {
    let mut served = server();
    for (nth, cut) in [vec![0x00, 0x01], vec![0x00, 0x05, b'a', b'b']]
        .into_iter()
        .enumerate()
    {
        let connection = raw(&served).await;
        let (mut send, _recv) = connection.open_bi().await.unwrap();
        send.write_all(&head(POST, "/echo", 0)).await.unwrap();
        send.write_all(&cut).await.unwrap();
        send.finish().unwrap();
        assert_eq!(closed_with(&connection).await, 0x106, "{cut:02x?}");
        assert_eq!(served.event().await, Event::Entered(String::from("/echo")));
        assert_eq!(served.event().await, Event::BodyFailed);
        assert_eq!(served.event().await, Event::Answered(false));
        let streams = served.streams(nth).await;
        until(|| streams.held() == 0 && streams.buffered() == 0).await;
    }
    let fresh = raw(&served).await;
    assert_eq!(ask(&fresh, "/echo").await.last(), Some(&b'0'));
}

#[tokio::test]
async fn a_stop_while_a_read_waits_answers_and_never_panics() {
    let served = server();
    let connection = raw(&served).await;
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&head(POST, "/early", 0)).await.unwrap();
    send.write_all(&[0x00, 0x05, b'a']).await.unwrap();
    let answer = answer_of(&mut recv).await.unwrap();
    assert!(answer.ends_with(b"early"), "{answer:02x?}");
    assert_eq!(
        timeout(DEADLINE, send.stopped()).await.unwrap().unwrap(),
        Some(VarInt::from_u32(0x100))
    );
}

/// A whole answer, and then the drop of a request whose body never ended: its receive side stops
/// with `H3_NO_ERROR`, not with a cancel (review H3-A-111).
#[tokio::test]
async fn a_drop_after_a_whole_answer_stops_with_no_error() {
    let served = server();
    let connection = raw(&served).await;
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&head(POST, "/answer-now", 0)).await.unwrap();
    assert!(answer_of(&mut recv).await.unwrap().ends_with(b"now"));
    assert_eq!(
        timeout(DEADLINE, send.stopped()).await.unwrap().unwrap(),
        Some(VarInt::from_u32(0x100))
    );
}

/// Three heads of about 10 KiB, each sent but for its last 101 octets: two take room, and the
/// third waits, with one waker. A body of 1 MiB still flows: DATA takes no room. Once the first
/// two end, the third goes on.
#[tokio::test]
async fn a_connection_at_its_budget_waits_and_goes_on_once_there_is_room() {
    let limits = Limits {
        held_most: 21 * 1024,
        ..limits()
    };
    let mut served = serve(limits, DEADLINE, handle);
    let connection = raw(&served).await;
    let streams = served.streams(0).await;
    let big = head(GET, "/echo", 10 * 1024);
    let (cut, rest) = big.split_at(big.len() - 100);
    let mut open = Vec::new();
    for _ in 0..3 {
        let (mut send, recv) = connection.open_bi().await.unwrap();
        send.write_all(&cut[..cut.len() - 1]).await.unwrap();
        open.push((send, recv));
    }
    let frame_length = big.len() - 1 - varint(u64::try_from(big.len()).unwrap()).len();
    until(|| streams.held() == 2 * frame_length && streams.waiting() == 1).await;

    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&head(POST, "/echo", 0)).await.unwrap();
    for _ in 0..64 {
        send.write_all(&frame(0x00, &[1; 16 * 1024])).await.unwrap();
    }
    send.finish().unwrap();
    let answer = answer_of(&mut recv).await.unwrap();
    assert!(answer.ends_with(b"1048576"), "{answer:02x?}");
    assert_eq!(streams.held(), 2 * frame_length);

    // The two that hold room end their heads, and the third goes on.
    let fixed = [&cut[cut.len() - 1..], rest].concat();
    for (send, _) in &mut open {
        send.write_all(&fixed).await.unwrap();
        send.finish().unwrap();
    }
    for (_, recv) in &mut open {
        assert!(answer_of(recv).await.unwrap().ends_with(b"0"));
    }
    for _ in 0..4 {
        assert_eq!(served.event().await, Event::Entered(String::from("/echo")));
    }
    until(|| streams.held() == 0 && streams.waiting() == 0).await;
}

/// A stream that waits for room and then ends, as its head passes its deadline, leaves no waker
/// (review H3-X-103).
#[tokio::test]
async fn a_stream_that_waits_and_ends_leaves_no_waker() {
    let limits = Limits {
        held_most: 21 * 1024,
        ..limits()
    };
    let served = serve(limits, Duration::from_millis(500), handle);
    let connection = raw(&served).await;
    let streams = served.streams(0).await;
    let big = head(GET, "/echo", 10 * 1024);
    let cut = &big[..big.len() - 100];
    let mut open = Vec::new();
    for _ in 0..3 {
        let (mut send, recv) = connection.open_bi().await.unwrap();
        send.write_all(cut).await.unwrap();
        open.push((send, recv));
    }
    until(|| streams.waiting() == 1).await;
    until(|| streams.waiting() == 0 && streams.held() == 0).await;
}

/// Trailers keep their room until the end of their stream, because `h3` can keep them while it
/// waits for the end: the budget counts them (ADR-367 point 6, review H3-A-004).
#[tokio::test]
async fn trailers_keep_their_room_until_the_stream_ends() {
    let served = server();
    let connection = raw(&served).await;
    let streams = served.streams(0).await;
    let mut trailers = vec![0x00, 0x00];
    trailers.extend(qpack_int(0x50, 4, 95));
    trailers.extend(qpack_int(0x00, 7, 1000));
    trailers.extend(vec![b'x'; 1000]);
    let trailers = frame(0x01, &trailers);
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&head(POST, "/echo", 0)).await.unwrap();
    send.write_all(&frame(0x00, b"abc")).await.unwrap();
    send.write_all(&trailers).await.unwrap();
    let length = trailers.len() - 1 - 2;
    until(|| streams.held() == length).await;
    send.finish().unwrap();
    assert!(answer_of(&mut recv).await.unwrap().ends_with(b"3"));
    until(|| streams.held() == 0).await;
}

/// A stream keeps no buffer while it waits: not the part of DATA that never came, and not the
/// buffer of a frame that went to `h3` (reviews H3-X-102 and H3-A-103).
#[tokio::test]
async fn a_stream_keeps_no_buffer_while_it_waits() {
    let mut served = server();
    let connection = raw(&served).await;
    let streams = served.streams(0).await;
    let mut open = Vec::new();
    for _ in 0..50 {
        let (mut send, recv) = connection.open_bi().await.unwrap();
        send.write_all(&head(POST, "/echo", 0)).await.unwrap();
        send.write_all(&[varint(0x00), varint(64 * 1024), vec![1; 10]].concat())
            .await
            .unwrap();
        open.push((send, recv));
    }
    // A head of 15 KiB whose handler holds it and reads nothing.
    let (mut send, recv) = connection.open_bi().await.unwrap();
    send.write_all(&head(GET, "/hold", 15 * 1024))
        .await
        .unwrap();
    open.push((send, recv));
    for _ in 0..51 {
        assert!(matches!(served.event().await, Event::Entered(_)));
    }
    // The handlers read the 10 octets of each body and wait for the rest.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        streams.buffered(),
        0,
        "the buffers kept while the streams wait"
    );
}

/// Floods of tiny frames that never pause still let the task go, so the deadlines of the caller
/// fire: unknown frames in a body under the wait of a handler, unknown frames before a head under
/// the deadline of the head, and MAX_PUSH_ID on the control stream (review H3-A-102). The flood of
/// empty DATA frames is in `tests/requests.rs`, which reads bodies with `DataReader`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn floods_of_tiny_frames_let_the_deadlines_fire() {
    let mut served = serve(limits(), Duration::from_millis(500), handle);
    let connection = raw(&served).await;

    let (mut send, _recv) = connection.open_bi().await.unwrap();
    send.write_all(&head(POST, "/slow", 0)).await.unwrap();
    let inside = flood(send, &[0x21, 0x00]);
    assert_eq!(served.event().await, Event::Entered(String::from("/slow")));
    assert_eq!(served.event().await, Event::BodyLate);
    inside.abort();

    let (send, mut recv) = connection.open_bi().await.unwrap();
    let unknown = flood(send, &[0x21, 0x00]);
    assert!(
        timeout(DEADLINE, answer_of(&mut recv))
            .await
            .unwrap()
            .is_err(),
        "the head passed its deadline"
    );
    assert_eq!(served.event().await, Event::NoHead);
    unknown.abort();

    let pushes = flood(control(&connection).await, &[0x0d, 0x01, 0x00]);
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&[0x01]).await.unwrap();
    assert!(
        timeout(DEADLINE, answer_of(&mut recv))
            .await
            .unwrap()
            .is_err()
    );
    assert_eq!(served.event().await, Event::NoHead);
    assert_eq!(ask(&connection, "/echo").await.last(), Some(&b'0'));
    pushes.abort();
}
