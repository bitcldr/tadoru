//! The reader of the answers of the API, at a server end of its own that closes with octets of the
//! request unread.

use std::io::{self, Read as _, Write as _};
use std::os::unix::net::UnixStream;
use std::thread;

use crate::lists::answer::exchange;

const HEAD: &[u8] = b"POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\n";

/// [`exchange`] of `body` with a server end that reads `read` octets, writes `answer` and closes.
fn closed_after(read: usize, body: &[u8], answer: &'static str) -> io::Result<String> {
    let (mut client, mut server) = UnixStream::pair().expect("a pair of sockets");
    let serving = thread::spawn(move || {
        let mut taken = vec![0; read];
        server.read_exact(&mut taken).expect("the octets come");
        server
            .write_all(answer.as_bytes())
            .expect("the answer goes");
    });
    let got = exchange(&mut client, HEAD, body);
    serving.join().expect("the server end");
    got
}

/// The server end takes one octet of the body and leaves one, so the stream ends with a reset.
/// Breaks: a reset after the whole answer is a failure. A reset after a cut answer, after an answer
/// with no length, or with no answer is not.
#[test]
fn a_reset_is_an_end_after_the_whole_answer_only() {
    let one = HEAD.len() + 1;
    let whole = "HTTP/1.1 413 Payload Too Large\r\ncontent-length: 4\r\n\r\nlong";
    assert_eq!(closed_after(one, b"ab", whole).expect("the answer"), whole);
    for cut in [
        "HTTP/1.1 413 Payload Too Large\r\ncontent-length: 5\r\n\r\nlong",
        "HTTP/1.1 413 Payload Too Large\r\n\r\nlong",
        "HTTP/1.1 413 Payload Too Large\r\ncontent-length: 0\r\n",
        "",
    ] {
        let error = closed_after(one, b"ab", cut).expect_err(cut);
        assert_eq!(error.kind(), io::ErrorKind::ConnectionReset, "{cut}");
    }
}

/// The server end closes before the body is out: it does not fit the buffers of the socket, so its
/// write fails. Breaks: that failure hides the answer.
#[test]
fn a_body_that_the_server_does_not_take_leaves_the_answer() {
    let whole = "HTTP/1.1 413 Payload Too Large\r\ncontent-length: 0\r\n\r\n";
    let body = vec![b'x'; 16 << 20];
    assert_eq!(
        closed_after(HEAD.len(), &body, whole).expect("the answer"),
        whole
    );
}
