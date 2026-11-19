//! The transport of the glue under the real server of `h3`, against raw peers of quinn (ADR-367):
//! the bounds of a frame, a breach that ends both halves, and a frame cut by FIN.

#![cfg(feature = "glue")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

#[path = "support/peer.rs"]
mod peer;

use std::time::Duration;

use bytes::{Buf, Bytes};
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
    serve(DEADLINE, handle)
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

    // The connection serves on.
    assert_eq!(ask(&connection, "/echo").await.last(), Some(&b'0'));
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
/// the read of the trailers (review H3-X-101). The server answers a new connection.
#[tokio::test]
async fn a_data_frame_cut_by_fin_closes_the_connection_and_never_panics() {
    let mut served = server();
    for cut in [vec![0x00, 0x01], vec![0x00, 0x05, b'a', b'b']] {
        let connection = raw(&served).await;
        let (mut send, _recv) = connection.open_bi().await.unwrap();
        send.write_all(&head(POST, "/echo", 0)).await.unwrap();
        send.write_all(&cut).await.unwrap();
        send.finish().unwrap();
        assert_eq!(closed_with(&connection).await, 0x106, "{cut:02x?}");
        assert_eq!(served.event().await, Event::Entered(String::from("/echo")));
        assert_eq!(served.event().await, Event::BodyFailed);
        assert_eq!(served.event().await, Event::Answered(false));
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

