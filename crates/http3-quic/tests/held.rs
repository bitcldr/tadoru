//! The proof of ADR-367 point 2 against the real reader of frames of `h3` 0.0.8: with the reads of
//! [`http3_quic::frames::Reader`], `h3` holds nothing of a stream between two calls, and the glue
//! holds at most one frame.
//!
//! The source of each test has its octets waiting, as a peer that never pauses does, or waits at
//! every third read, as a peer that sends a frame in pieces does. Each step
//! is one call that `h3` makes: `FrameStream::poll_next` for the control stream
//! (`ConnectionInner::poll_control`, `connection.rs:509-528`), and the steps of
//! `RequestStream::poll_recv_data` for a request stream (`connection.rs:854-909`): the next frame
//! where no DATA is left, then `poll_data`. After each step, a replay of the script up to that
//! step takes the buffer of `h3` out with `FrameStream::into_inner` and counts its octets and its
//! entries with `BufRecvStream::take_chunk`. Each script of up to a few thousand steps is counted
//! after every step. The flood of 100,000 frames is counted at five steps alone, a sample.
//!
//! The controls hand each read on as it comes, as a glue that gathers nothing does: with pauses,
//! `h3` then holds a part of a frame between two calls, and the count finds it.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use h3::frame::FrameStream;
use h3::proto::frame::{Frame, PayloadLen};
use h3::quic::{RecvStream, StreamErrorIncoming, StreamId};
use h3::stream::BufRecvStream;
use http3_quic::frames::{Kind, Reader, Room, Took};

/// A stream of the peer, read by the rules of the glue, or handed whole where `naive` is set, as a
/// glue with no reader would. Where `pauses` is set, every third read waits once, and where
/// `gathers` is off, each read goes on as it comes.
struct Source {
    reader: Reader,
    input: Vec<u8>,
    at: usize,
    cut: usize,
    gathered: Vec<u8>,
    naive: bool,
    pauses: bool,
    gathers: bool,
    reads: usize,
    /// What the glue had gathered at the last pause.
    paused_with: Option<usize>,
}

impl Source {
    fn new(kind: Kind, input: &[u8], cut: usize) -> Self {
        Self {
            reader: Reader::new(kind),
            input: input.to_vec(),
            at: 0,
            cut,
            gathered: Vec::new(),
            naive: false,
            pauses: false,
            gathers: true,
            reads: 0,
            paused_with: None,
        }
    }

    fn pausing(mut self) -> Self {
        self.pauses = true;
        self
    }

    fn gathering_nothing(mut self) -> Self {
        self.gathers = false;
        self
    }

    fn naive(input: &[u8], cut: usize) -> Self {
        Self {
            naive: true,
            ..Self::new(Kind::Request, input, cut)
        }
    }

    fn rest(&mut self, most: usize) -> Vec<u8> {
        let size = most.min(self.cut).min(self.input.len() - self.at);
        let octets = self.input[self.at..self.at + size].to_vec();
        self.at += size;
        octets
    }
}

impl RecvStream for Source {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        if self.naive {
            let octets = self.rest(usize::MAX);
            return Poll::Ready(Ok((!octets.is_empty()).then(|| Bytes::from(octets))));
        }
        loop {
            let room = match self.reader.room() {
                Err(breach) => {
                    return Poll::Ready(Err(StreamErrorIncoming::StreamTerminated {
                        error_code: breach.code(),
                    }));
                }
                Ok(Room::Ended) => return Poll::Ready(Ok(None)),
                Ok(Room::Read(room)) => room,
            };
            // The pause comes before each read, also inside a frame that is gathered, so a call can
            // end with part of a frame in the glue (review H3-Y-001).
            self.reads += 1;
            if self.pauses && self.reads.is_multiple_of(3) {
                self.paused_with = Some(self.gathered.len());
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            if self.at == self.input.len() {
                self.reader.ended();
                let gathered = std::mem::take(&mut self.gathered);
                return Poll::Ready(Ok((!gathered.is_empty()).then(|| Bytes::from(gathered))));
            }
            let octets = self.rest(room);
            match self.reader.took(&octets) {
                Ok(Took::Hand) => {
                    self.gathered.extend_from_slice(&octets);
                    let gathered = std::mem::take(&mut self.gathered);
                    return Poll::Ready(Ok(Some(Bytes::from(gathered))));
                }
                Ok(Took::Gather) if self.gathers => self.gathered.extend_from_slice(&octets),
                Ok(Took::Gather) => return Poll::Ready(Ok(Some(Bytes::from(octets)))),
                Err(breach) => {
                    return Poll::Ready(Err(StreamErrorIncoming::StreamTerminated {
                        error_code: breach.code(),
                    }));
                }
            }
        }
    }

    fn stop_sending(&mut self, _error_code: u64) {}

    fn recv_id(&self) -> StreamId {
        StreamId::try_from(0).unwrap()
    }
}

/// What one step gave.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Step {
    Pending,
    Frame,
    Data(usize),
    End,
    Failed,
}

/// The steps of `h3` over one stream.
struct Calls {
    frames: FrameStream<Source, Bytes>,
    control: bool,
    /// The DATA left of the frame that `h3` decoded last.
    left: usize,
}

impl Calls {
    fn new(source: Source, control: bool) -> Self {
        Self {
            frames: FrameStream::new(BufRecvStream::new(source)),
            control,
            left: 0,
        }
    }

    /// One call of `h3`. The type of a unidirectional stream is read before, as
    /// `AcceptRecvStream::poll_type` reads it: one varint.
    fn step(&mut self) -> Step {
        let mut cx = Context::from_waker(Waker::noop());
        if self.control || self.left == 0 {
            let polled = self.frames.poll_next(&mut cx);
            match polled {
                Poll::Ready(Ok(Some(Frame::Data(PayloadLen(length))))) if !self.control => {
                    self.left = length;
                }
                Poll::Ready(Ok(Some(_))) => return Step::Frame,
                Poll::Ready(Ok(None)) => return Step::End,
                Poll::Ready(Err(_)) => return Step::Failed,
                Poll::Pending => return Step::Pending,
            }
        }
        match self.frames.poll_data(&mut cx) {
            Poll::Ready(Ok(Some(mut part))) => {
                use bytes::Buf as _;
                let size = part.remaining();
                part.advance(size);
                self.left -= size;
                Step::Data(size)
            }
            Poll::Ready(Ok(None)) => Step::Data(0),
            Poll::Ready(Err(_)) => Step::Failed,
            Poll::Pending => Step::Pending,
        }
    }

    /// The octets and the entries that `h3` holds.
    fn held(self) -> (usize, usize) {
        let mut stream = self.frames.into_inner();
        let (mut octets, mut entries) = (0, 0);
        while let Some(chunk) = stream.take_chunk(usize::MAX) {
            octets += chunk.len();
            entries += 1;
        }
        (octets, entries)
    }
}

/// Run the steps of a fresh stream, and give what each step gave and what `h3` held after the last.
fn run(make: &dyn Fn() -> (Source, bool), steps: usize) -> (Vec<Step>, (usize, usize)) {
    let (source, control) = make();
    let mut calls = Calls::new(source, control);
    let mut seen = Vec::new();
    for _ in 0..steps {
        let step = calls.step();
        let done = matches!(step, Step::End | Step::Failed);
        seen.push(step);
        if done {
            break;
        }
    }
    (seen, calls.held())
}

/// Each step of a script, with what `h3` holds after it: never anything.
fn holds_nothing_between_calls(make: &dyn Fn() -> (Source, bool), every: usize) -> Vec<Step> {
    let (all, _) = run(make, usize::MAX);
    for steps in (1..=all.len()).step_by(every).chain([all.len()]) {
        let (seen, held) = run(make, steps);
        assert_eq!(seen, all[..steps], "a replay that differs");
        assert_eq!(
            held,
            (0, 0),
            "h3 held octets after step {steps} of {}",
            all.len()
        );
    }
    all
}

/// The control stream: its type, SETTINGS, then `count` frames of MAX_PUSH_ID(0) with no pause.
fn push_ids(count: usize) -> Vec<u8> {
    let mut input = vec![0x04, 0x00];
    for _ in 0..count {
        input.extend([0x0d, 0x01, 0x00]);
    }
    input
}

/// The control stream of `count` frames, its type read as `poll_type` reads it: one varint, in one
/// piece.
fn control(count: usize, cut: usize, shape: fn(Source) -> Source) -> impl Fn() -> (Source, bool) {
    move || {
        let input = [[0x00].as_slice(), &push_ids(count)].concat();
        let mut source = shape(Source::new(Kind::Unidirectional, &input, cut));
        let mut cx = Context::from_waker(Waker::noop());
        loop {
            match source.poll_data(&mut cx) {
                Poll::Ready(Ok(Some(kind))) => {
                    assert_eq!(kind.as_ref(), [0x00]);
                    break;
                }
                Poll::Pending => continue,
                other => panic!("no type: {other:?}"),
            }
        }
        (source, true)
    }
}

#[test]
fn a_flood_of_small_control_frames_leaves_nothing_in_h3() {
    for cut in [1, 3, 1000, usize::MAX] {
        for shape in [std::convert::identity, Source::pausing] {
            let all = holds_nothing_between_calls(&control(300, cut, shape), 1);
            let frames = all.iter().filter(|step| **step == Step::Frame).count();
            assert_eq!(frames, 301, "SETTINGS and 300 frames, cut {cut}");
            assert_eq!(all.last(), Some(&Step::End));
        }
    }
}

/// With pauses, a glue that gathers nothing leaves a part of a frame in `h3` between two calls:
/// the count above finds what it is for.
#[test]
fn a_glue_that_gathers_nothing_leaves_parts_in_h3() {
    let make = control(50, 1, |source| source.pausing().gathering_nothing());
    let (all, _) = run(&make, usize::MAX);
    let held = (1..=all.len())
        .filter(|steps| run(&make, *steps).1 != (0, 0))
        .count();
    assert!(held > 0, "h3 held nothing in {} steps", all.len());
}

#[test]
fn a_flood_of_100000_control_frames_leaves_nothing_in_h3() {
    let input = [[0x00].as_slice(), &push_ids(100_000)].concat();
    let make = move || {
        let mut source = Source::new(Kind::Unidirectional, &input, usize::MAX);
        let mut cx = Context::from_waker(Waker::noop());
        let _ = source.poll_data(&mut cx);
        (source, true)
    };
    // A sample of five steps: a replay to every step would take 5 * 10^9 steps.
    for steps in [1, 777, 50_000, 100_001, 100_002] {
        let (seen, held) = run(&make, steps);
        assert_eq!(seen.len(), steps);
        assert_eq!(held, (0, 0), "after {steps}");
    }
}

/// The same flood, handed as it comes, as a glue with no reader hands it: `h3` keeps a buffer that
/// grows with the flood. This is the attack of H3-Q-001, and the control of the tests above.
#[test]
fn without_the_reader_h3_keeps_the_flood() {
    let input = [0x0d_u8, 0x01, 0x00].repeat(2000);
    let make = || (Source::naive(&input, usize::MAX), true);
    let (seen, (octets, entries)) = run(&make, 10);
    assert_eq!(seen.len(), 10);
    assert_eq!(octets, (2000 - 10) * 3, "h3 holds the rest of the flood");
    assert_eq!(entries, 1);
}

/// A request: HEADERS, `count` DATA frames of one octet, three empty DATA frames between them, an
/// unknown frame with varints of eight octets, a DATA frame of 2 KiB, and HEADERS of trailers.
fn request(count: usize) -> Vec<u8> {
    let mut input = vec![0x01, 0x03, 0xa1, 0xa2, 0xa3];
    for index in 0..count {
        input.extend([0x00, 0x01, 0x42]);
        if index == count / 2 {
            input.extend([0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
            input.extend([
                0xc0, 0, 0, 0, 0, 0, 0, 0x21, 0xc0, 0, 0, 0, 0, 0, 0, 0x02, 0xb1, 0xb2,
            ]);
        }
    }
    input.extend([0x00, 0x48, 0x00]);
    input.extend(vec![7; 2048]);
    input.extend([0x01, 0x01, 0xc1]);
    input
}

#[test]
fn a_request_of_many_small_frames_leaves_nothing_in_h3() {
    for (cut, pauses) in [(1, false), (2, true), (1000, false), (usize::MAX, true)] {
        let input = request(100);
        let make = move || {
            let source = Source::new(Kind::Request, &input, cut);
            (if pauses { source.pausing() } else { source }, false)
        };
        let all = holds_nothing_between_calls(&make, 1);
        let data: usize = all
            .iter()
            .map(|step| match step {
                Step::Data(size) => *size,
                _ => 0,
            })
            .sum();
        assert_eq!(data, 100 + 2048, "every octet of DATA, cut {cut}");
        assert_eq!(
            all.iter().filter(|step| **step == Step::Data(0)).count(),
            3,
            "three empty frames"
        );
        assert_eq!(all.last(), Some(&Step::End));
    }
}

#[test]
fn the_glue_gathers_at_most_one_frame() {
    // HEADERS at its bound, read one octet at a time: the glue gathers it whole, and hands it once.
    let mut input = vec![0x01, 0x80, 0x00, 0x44, 0x00];
    input.extend(vec![9; usize::try_from(Reader::HEADERS_MOST).unwrap()]);
    let mut source = Source::new(Kind::Request, &input, 1);
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(Ok(Some(frame))) = source.poll_data(&mut cx) else {
        panic!("no frame");
    };
    assert_eq!(frame.len(), input.len());
    assert!(frame.len() <= Reader::HEAD_MOST + usize::try_from(Reader::HEADERS_MOST).unwrap());
    let Poll::Ready(Ok(None)) = source.poll_data(&mut cx) else {
        panic!("no end");
    };
}

/// A pause inside a frame that is gathered leaves the part in the glue and nothing in `h3`, and the
/// frame goes on once, whole (review H3-Y-001).
#[test]
fn a_pause_inside_a_gathered_frame_leaves_nothing_in_h3() {
    let mut input = vec![0x01, 0x40, 0x40];
    input.extend(vec![9; 64]);
    let make = || (Source::new(Kind::Request, &input, 1).pausing(), false);
    let (all, _) = run(&make, usize::MAX);
    for steps in 1..=all.len() {
        let (_, held) = run(&make, steps);
        assert_eq!(held, (0, 0), "after step {steps}");
    }
    assert_eq!(
        all.iter().filter(|step| **step == Step::Frame).count(),
        1,
        "one frame"
    );
    assert!(
        all.iter().filter(|step| **step == Step::Pending).count() > 10,
        "{all:?}"
    );
    // The glue held a part of the payload at a pause, and handed the frame once.
    let mut source = make().0;
    let mut cx = Context::from_waker(Waker::noop());
    let mut parts = Vec::new();
    let mut handed = Vec::new();
    loop {
        match source.poll_data(&mut cx) {
            Poll::Pending => parts.push(source.paused_with.unwrap()),
            Poll::Ready(Ok(Some(frame))) => handed.push(frame),
            Poll::Ready(Ok(None)) => break,
            other => panic!("{other:?}"),
        }
    }
    assert!(
        parts.iter().any(|part| *part > 3),
        "no pause inside the payload: {parts:?}"
    );
    assert_eq!(
        handed,
        [Bytes::from(input.clone())],
        "the frame goes on once, whole"
    );
}
