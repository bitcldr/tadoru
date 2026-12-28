//! One request over a stream and its answer.
//!
//! A server can answer from the head alone, such as with 413, and close while octets of the request
//! are unread. Linux then ends the stream of the client with a reset and not with an end, after the
//! octets that the server wrote, and a write of the body can fail too. Neither is a failure where
//! the whole answer is there.

use std::io::{self, Read, Write};

/// Write `head` and `body` to `stream`, then read the answer to its end. A reset is an end of the
/// answer only where the answer holds as many octets of a body as its `Content-Length` names.
pub fn exchange(stream: &mut (impl Read + Write), head: &[u8], body: &[u8]) -> io::Result<String> {
    stream.write_all(head)?;
    // A server that has closed takes no body. Whether it answered, the read says.
    match stream.write_all(body) {
        Err(error) if !is_closed(&error) => return Err(error),
        _ => {}
    }
    let mut answer = Vec::new();
    match stream.read_to_end(&mut answer) {
        Err(error) if !(is_closed(&error) && is_whole(&answer)) => return Err(error),
        _ => {}
    }
    String::from_utf8(answer).map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))
}

/// Whether `error` says that the other end has closed.
fn is_closed(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe
    )
}

/// Whether `answer` has a head and the whole body that the head names by `Content-Length`.
fn is_whole(answer: &[u8]) -> bool {
    let Some(end) = answer.windows(4).position(|four| four == b"\r\n\r\n") else {
        return false;
    };
    let (head, body) = answer.split_at(end + 4);
    String::from_utf8_lossy(head)
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .and_then(|(_, length)| length.trim().parse::<usize>().ok())
        == Some(body.len())
}
