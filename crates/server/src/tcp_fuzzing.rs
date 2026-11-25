//! The checks of the fuzz target `tcp_frames`: the length prefix and the pipelining of a plain TCP
//! connection, fed through the reader of the connection over an in-memory stream, with no socket.
//!
//! The first octet of an input picks how the rest is written to the connection: all at once, or in
//! pieces of 1, 2 or 7 octets, so a length prefix that arrives split in two reads is reached. The
//! rest is the stream the peer sends: any octets, then the end of the stream. What the target
//! holds the connection to, against a second reader of the framing written here:
//!
//! - It never panics, and it never hangs: the connection ends once the peer has ended its stream.
//! - What it writes is a run of whole frames, each a length and a message of that length, and each
//!   message is a response of at least a header.
//! - It answers only a frame the peer sent whole. Each answer carries the identifier of a frame
//!   whose message holds a header and is no response, and no frame is answered twice. So a prefix
//!   or a body that the stream ends inside gets no answer, a frame is never read across its
//!   boundary, and a message is never read from the octets of two frames.
//! - Where the stream ends between two frames, no answer is lost and the way the octets arrive
//!   changes nothing: the answers of the whole write and of the pieces are the same set, and where
//!   the input holds few distinct messages, each is the one that the same message gets alone on a
//!   connection of its own.

use std::net::SocketAddr;
use std::time::Duration;

use pipeline::DnsService;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// How long one connection may take, in all. A connection of this input does no waiting of its
/// own, so a longer run is a hang.
const DEADLINE: Duration = Duration::from_secs(10);

/// The most distinct messages for which each is also sent alone.
const MOST_ALONE: usize = 8;

/// The octets of the stream cut into frames, by the reader written here: the whole frames in
/// order, and whether the stream ends at a frame boundary.
fn split(mut octets: &[u8]) -> (Vec<&[u8]>, bool) {
    let mut frames = Vec::new();
    loop {
        if octets.is_empty() {
            return (frames, true);
        }
        let [high, low, rest @ ..] = octets else {
            return (frames, false);
        };
        let length = usize::from(*high) * 256 + usize::from(*low);
        if rest.len() < length {
            return (frames, false);
        }
        frames.push(&rest[..length]);
        octets = &rest[length..];
    }
}

/// The octets of one message, with its length in front.
fn framed(message: &[u8]) -> Vec<u8> {
    let mut octets = u16::try_from(message.len())
        .map(u16::to_be_bytes)
        .unwrap_or([0xff, 0xff])
        .to_vec();
    octets.extend_from_slice(message);
    octets
}

/// Whether a message is a query that the pipeline can name: it holds a header, and the response
/// bit is clear. The identifier is its first two octets.
fn queries(message: &[u8]) -> bool {
    message.len() >= 12 && message[2] & 0x80 == 0
}

/// What one connection wrote for the octets `sent`, written in pieces of `chunk` octets: the
/// messages of its frames, or what went wrong.
async fn connection(
    service: &DnsService,
    sent: &[u8],
    chunk: usize,
) -> Result<Vec<Vec<u8>>, String> {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let peer: SocketAddr = "192.0.2.1:53535"
        .parse()
        .map_err(|_| String::from("an address"))?;
    let arrived_on: SocketAddr = "192.0.2.53:53"
        .parse()
        .map_err(|_| String::from("an address"))?;
    let serving = tokio::spawn(crate::tcp::serve_stream(
        server,
        peer,
        arrived_on,
        service.clone(),
        1232,
    ));
    let (mut reader, mut writer) = tokio::io::split(client);
    let sending = async {
        for piece in sent.chunks(chunk) {
            // A connection that closed has no more to read. What it wrote is still checked.
            if writer.write_all(piece).await.is_err() {
                return;
            }
            // Let the connection read what it has before the next piece comes, so a piece of one
            // octet is read alone and not together with the next.
            tokio::task::yield_now().await;
        }
        let _ = writer.shutdown().await;
    };
    let receiving = async {
        let mut written = Vec::new();
        reader.read_to_end(&mut written).await.map(|_| written)
    };
    let both = tokio::time::timeout(DEADLINE, async { tokio::join!(sending, receiving) });
    let (_, written) = both
        .await
        .map_err(|_| String::from("the connection did not end after the end of the stream"))?;
    let written = written.map_err(|error| format!("reading what the connection wrote: {error}"))?;
    match tokio::time::timeout(DEADLINE, serving).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(error))) => return Err(format!("the connection failed: {error}")),
        Ok(Err(error)) => return Err(format!("the connection task failed: {error}")),
        Err(_) => return Err(String::from("the connection task did not end")),
    }
    let (messages, whole) = split(&written);
    if !whole {
        return Err(format!(
            "the connection wrote {} octets that end inside a frame",
            written.len()
        ));
    }
    Ok(messages.into_iter().map(<[u8]>::to_vec).collect())
}

/// Each answer is a response with an identifier of a query that the peer sent whole, and no query
/// has two answers.
fn from_the_frames(frames: &[&[u8]], answers: &[Vec<u8>], how: &str) -> Result<(), String> {
    let mut asked: Vec<[u8; 2]> = frames
        .iter()
        .filter(|message| queries(message))
        .map(|message| [message[0], message[1]])
        .collect();
    for answer in answers {
        if answer.len() < 12 || answer[2] & 0x80 == 0 {
            return Err(format!("{how}: a frame that is no response: {answer:02x?}"));
        }
        let id = [answer[0], answer[1]];
        let Some(at) = asked.iter().position(|held| *held == id) else {
            return Err(format!(
                "{how}: an answer with the identifier {id:02x?}, which no frame the peer sent whole \
                 holds, or which was answered already"
            ));
        };
        asked.swap_remove(at);
    }
    Ok(())
}

/// The checks of the module documentation over `data`, for the target and the tests: the rule
/// that failed, if one did. `service` answers from a zone, takes no rate limit and holds no
/// forwarder, so the same message gets the same answer.
pub async fn frames_for_fuzzing(service: &DnsService, data: &[u8]) -> Result<(), String> {
    let Some((&control, sent)) = data.split_first() else {
        return Ok(());
    };
    let chunk = [usize::MAX, 1, 2, 7][usize::from(control & 3)];
    let (frames, clean) = split(sent);

    let mut whole = connection(service, sent, usize::MAX).await?;
    from_the_frames(&frames, &whole, "written whole")?;
    let mut pieces = connection(service, sent, chunk).await?;
    from_the_frames(&frames, &pieces, "written in pieces")?;
    if !clean {
        return Ok(());
    }

    whole.sort();
    pieces.sort();
    if whole != pieces {
        return Err(format!(
            "the stream written whole got {} answers, and in pieces of {chunk} octets {}, and they \
             differ",
            whole.len(),
            pieces.len()
        ));
    }
    let mut distinct: Vec<&[u8]> = frames.clone();
    distinct.sort_unstable();
    distinct.dedup();
    if distinct.len() > MOST_ALONE {
        return Ok(());
    }
    let mut alone = std::collections::HashMap::new();
    for message in distinct {
        let answers = connection(service, &framed(message), usize::MAX).await?;
        if answers.len() > 1 {
            return Err(format!("{} answers to one message", answers.len()));
        }
        alone.insert(message, answers);
    }
    let mut expected: Vec<Vec<u8>> = frames
        .iter()
        .flat_map(|message| alone.get(message).into_iter().flatten().cloned())
        .collect();
    expected.sort();
    if whole != expected {
        return Err(format!(
            "the pipelined stream got {} answers, and its messages one at a time {}",
            whole.len(),
            expected.len()
        ));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A service over the zone of the transport tests, with no rate limit.
    fn service() -> DnsService {
        let service = DnsService::new().with_zones(crate::testing::zones());
        let running = service.settings();
        let world = ["0.0.0.0/0", "::/0"]
            .iter()
            .filter_map(|net| dns_proto::IpNet::parse(net))
            .collect();
        service.reload(
            tadoru_core::Revision::new(1),
            pipeline::Settings {
                zone_query_from: world,
                rates: tadoru_core::RateLimits::off(),
                ..running
            },
        );
        service
    }

    /// A query for `example.test` of type A.
    fn query(id: u16) -> Vec<u8> {
        let mut bytes = id.to_be_bytes().to_vec();
        bytes.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        bytes.extend_from_slice(b"\x07example\x04test\x00\x00\x01\x00\x01");
        bytes
    }

    /// A message that holds a header and is a response, so the connection stays silent.
    fn response(id: u16) -> Vec<u8> {
        let mut bytes = query(id);
        bytes[2] |= 0x80;
        bytes
    }

    /// The stream of the seeds and tests: a control octet, then each message with its length.
    fn stream(control: u8, messages: &[Vec<u8>]) -> Vec<u8> {
        let mut data = vec![control];
        for message in messages {
            data.extend(framed(message));
        }
        data
    }

    /// The seeds of the target, each by name: `TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p server
    /// seeds` writes them to `fuzz/seeds/tcp_frames/`.
    fn seeds() -> Vec<(&'static str, Vec<u8>)> {
        let half_prefix = vec![0, 0];
        let mut cut_body = stream(0, &[query(1)]);
        cut_body.truncate(cut_body.len() - 5);
        let mut cut_after_one = stream(1, &[query(1)]);
        cut_after_one.extend_from_slice(&[0, 40, 0x12, 0x34]);
        let mut huge_claim = vec![0, 0xff, 0xff];
        huge_claim.extend_from_slice(&query(3));
        vec![
            ("one-query", stream(0, &[query(1)])),
            ("pipelined", stream(0, &[query(1), query(2), query(3)])),
            ("by-octet", stream(1, &[query(1), query(2)])),
            ("by-two", stream(2, &[query(1), query(2)])),
            ("by-seven", stream(3, &[query(1), query(2), query(3)])),
            ("same-twice", stream(0, &[query(7), query(7)])),
            (
                "response-between",
                stream(0, &[query(1), response(2), query(3)]),
            ),
            (
                "short-then-query",
                stream(2, &[Vec::new(), vec![1], vec![0; 11], query(4)]),
            ),
            ("half-prefix", half_prefix),
            ("cut-body", cut_body),
            ("cut-after-one", cut_after_one),
            ("huge-claim", huge_claim),
            ("no-stream", vec![0]),
        ]
    }

    #[tokio::test]
    async fn the_seeds_are_written_and_hold() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/tcp_frames");
        let service = service();
        for (name, data) in seeds() {
            let checked = frames_for_fuzzing(&service, &data).await;
            assert_eq!(checked, Ok(()), "{name}");
            let path = dir.join(name);
            if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(&path, &data).unwrap();
            }
            assert_eq!(
                std::fs::read(&path).ok().as_ref(),
                Some(&data),
                "{name} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p server seeds"
            );
        }
    }

    /// The reader written here cuts a stream as RFC 1035 section 4.2.2 does, and says where it
    /// stops inside a frame.
    #[test]
    fn the_second_reader_cuts_frames_and_marks_a_cut_tail() {
        assert_eq!(split(&[]), (vec![], true));
        assert_eq!(split(&[0, 0]), (vec![&[][..]], true));
        assert_eq!(
            split(&[0, 2, 9, 8, 0, 1, 7]),
            (vec![&[9, 8][..], &[7][..]], true)
        );
        assert_eq!(split(&[0]), (vec![], false));
        assert_eq!(split(&[0, 3, 1, 2]), (vec![], false));
        assert_eq!(split(&[0, 1, 5, 0, 3, 1]), (vec![&[5][..]], false));
        // A prefix of 256 or more is two octets, high first.
        let mut long = vec![1, 0];
        long.extend(std::iter::repeat_n(1u8, 256));
        assert_eq!(split(&long).0.len(), 1);
    }

    /// A query is answered once, and a response, a message without a header and a frame cut short
    /// get nothing.
    #[tokio::test]
    async fn only_a_whole_query_is_answered() {
        let service = service();
        let asked = [
            query(0x0101),
            response(0x0202),
            vec![0xab; 5],
            query(0x0303),
        ];
        let data = stream(0, &asked);
        let answers = connection(&service, &data[1..], usize::MAX).await.unwrap();
        let mut ids: Vec<u16> = answers
            .iter()
            .map(|answer| u16::from_be_bytes([answer[0], answer[1]]))
            .collect();
        ids.sort_unstable();
        assert_eq!(ids, [0x0101, 0x0303]);

        let mut cut = framed(&query(0x0404));
        cut.pop();
        for chunk in [usize::MAX, 1] {
            let answers = connection(&service, &cut, chunk).await.unwrap();
            assert!(answers.is_empty(), "a body cut short was answered");
        }
    }

    /// Pipelined queries are answered once each, however the octets arrive, with each prefix
    /// split from its body at every place.
    #[tokio::test]
    async fn pipelined_queries_are_answered_once_each_at_every_split() {
        let service = service();
        let sent: Vec<u8> = (1..=5u16).flat_map(|id| framed(&query(id))).collect();
        for chunk in [usize::MAX, 1, 2, 3, 7, 11] {
            let answers = connection(&service, &sent, chunk).await.unwrap();
            let mut ids: Vec<u16> = answers
                .iter()
                .map(|answer| u16::from_be_bytes([answer[0], answer[1]]))
                .collect();
            ids.sort_unstable();
            assert_eq!(ids, [1, 2, 3, 4, 5], "pieces of {chunk}");
        }
    }

    /// The check says what it found where the connection answers a frame that was not sent whole,
    /// answers one twice, or writes what is no response.
    #[test]
    fn the_checks_name_an_answer_the_peer_did_not_ask_for() {
        let asked = query(1);
        let frames: Vec<&[u8]> = vec![&asked];
        let mut answer = query(1);
        answer[2] |= 0x80;
        assert_eq!(
            from_the_frames(&frames, std::slice::from_ref(&answer), "x"),
            Ok(())
        );
        assert!(from_the_frames(&frames, &[answer.clone(), answer.clone()], "x").is_err());
        let mut other = answer.clone();
        other[1] = 9;
        assert!(from_the_frames(&frames, &[other], "x").is_err());
        assert!(from_the_frames(&frames, &[query(1)], "x").is_err());
        assert!(from_the_frames(&frames, &[vec![0, 1, 0x80]], "x").is_err());
        // A response sent by the peer is not a query, so an answer to its identifier is wrong.
        let response = response(5);
        let frames: Vec<&[u8]> = vec![&response];
        let mut answer = query(5);
        answer[2] |= 0x80;
        assert!(from_the_frames(&frames, &[answer], "x").is_err());
    }

    /// Every file under `regressions/tcp_frames/` holds the checks. The target has found no
    /// crash, so the directory holds no input, and this says so rather than passing on nothing.
    #[tokio::test]
    async fn every_regression_holds() {
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/regressions/tcp_frames");
        let mut found = Vec::new();
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            if path.is_file()
                && !name.starts_with('.')
                && path.extension().is_none_or(|e| e != "md")
            {
                found.push((name, std::fs::read(&path).unwrap()));
            }
        }
        assert!(
            found.is_empty(),
            "flip this assertion with the first crash file"
        );
        let service = service();
        for (name, data) in found {
            let checked = frames_for_fuzzing(&service, &data).await;
            assert_eq!(checked, Ok(()), "{name}");
        }
    }
}
