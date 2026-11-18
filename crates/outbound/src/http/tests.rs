#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

fn complete(length: usize, status: u16) -> Result<Read, Problem> {
    Ok(Read::Complete {
        length,
        status: Status::new(status).unwrap(),
    })
}

fn unreadable(at: usize) -> Result<Read, Problem> {
    Err(Problem::HeadUnreadable { at })
}

const ESTABLISHED: &[u8] = b"HTTP/1.1 200 Connection established\r\n\r\n";

#[test]
fn a_200_ends_after_its_empty_line_and_leaves_the_tunnel_bytes() {
    assert_eq!(read(ESTABLISHED), complete(39, 200));
    let mut input = ESTABLISHED.to_vec();
    input.extend(b"\x16\x03\x01 the first bytes of TLS");
    assert_eq!(read(&input), complete(39, 200));
}

#[test]
fn every_2xx_is_a_success_and_others_are_not() {
    for code in 100..=599u16 {
        let status = Status::new(code).unwrap();
        assert_eq!(status.is_success(), (200..300).contains(&code), "{code}");
    }
    for code in [0, 99, 600, 999] {
        assert_eq!(Status::new(code), None);
    }
}

/// Each final code is the status of the head: 204, 101, 407, 403 and 502 among them, with a
/// field line, with a reason phrase that holds tabs and bytes of obs-text, and with none.
#[test]
fn each_final_code_ends_its_head_with_its_status() {
    for code in [101, 200, 204, 299, 300, 403, 407, 502, 599] {
        let head = format!("HTTP/1.0 {code} Reason\twith \u{e9}\r\nVia: 1.1 proxy\r\n\r\n");
        assert_eq!(read(head.as_bytes()), complete(head.len(), code), "{code}");
        let bare = format!("HTTP/1.1 {code}\r\n\r\n");
        assert_eq!(read(bare.as_bytes()), complete(16, code), "{code}");
    }
}

/// An interim answer is passed over, and the final one gives the status and the length of both.
/// 101 is final.
#[test]
fn an_interim_answer_is_passed_over_and_101_is_final() {
    let input =
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 102\r\nX: y\r\n\r\nHTTP/1.1 200 OK\r\n\r\n!";
    assert_eq!(read(input), complete(66, 200));
    let input = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\n\r\nHTTP/1.1 200 OK\r\n\r\n";
    assert_eq!(read(input), complete(48, 101));
    assert_eq!(read(b"HTTP/1.1 100 Continue\r\n\r\n"), Ok(Read::Incomplete));
}

#[test]
fn a_head_cut_at_each_length_is_incomplete() {
    let head = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic\r\n\r\n";
    for cut in 0..head.len() {
        assert_eq!(read(&head[..cut]), Ok(Read::Incomplete), "cut at {cut}");
    }
    assert_eq!(read(head), complete(head.len(), 407));
}

/// The bound counts every head. A final head that ends at byte 8192 reads, and one that ends at
/// 8193 is refused once 8192 bytes are in, with or without an interim head before it.
#[test]
fn the_heads_end_within_8_kib_or_are_refused_at_the_bound() {
    for interim in [&b""[..], b"HTTP/1.1 100 Continue\r\n\r\n"] {
        let mut head = interim.to_vec();
        head.extend(b"HTTP/1.1 200 OK\r\nX: ");
        let filler = 8192 - head.len() - 4;
        head.extend(std::iter::repeat_n(b'a', filler));
        head.extend(b"\r\n\r\n");
        assert_eq!(head.len(), 8192);
        assert_eq!(read(&head), complete(8192, 200));
        let mut longer = head.clone();
        longer.insert(head.len() - 4, b'a');
        assert_eq!(read(&longer[..8191]), Ok(Read::Incomplete));
        assert_eq!(read(&longer[..8192]), Err(Problem::HeadTooLarge));
        assert_eq!(read(&longer), Err(Problem::HeadTooLarge));
    }
}

/// Bytes past the bound do not count. A head whose last LF is byte 8193 is refused, though the
/// input holds that LF. A head that ends at byte 8192 reads, with the bytes after it left for the
/// tunnel.
#[test]
fn bytes_past_the_bound_do_not_end_a_head() {
    let mut input = b"HTTP/1.1 200 OK\r\nX: ".to_vec();
    input.resize(8189, b'a');
    input.extend(b"\r\n\r\n");
    assert_eq!(input.len(), 8193);
    assert_eq!(read(&input), Err(Problem::HeadTooLarge));
    input.remove(30);
    input.extend(b"tunnel");
    assert_eq!(read(&input), complete(8192, 200));
}

/// A proxy that is not HTTP, such as one that answers in SOCKS5 or SSH, is refused at its first
/// byte, and not at the bound.
#[test]
fn an_answer_that_is_not_http_is_refused_at_its_first_wrong_byte() {
    let cases: [(&[u8], usize); 12] = [
        (b"\x05\x00", 0),
        (b"SSH-2.0-OpenSSH", 0),
        (b"HTTP/2 200\r\n\r\n", 5),
        (b"HTTP/1.2 200\r\n\r\n", 7),
        (b"HTTP/1.1  200", 9),
        (b"HTTP/1.1 2x0", 10),
        (b"HTTP/1.1 600 Bad\r\n\r\n", 9),
        (b"HTTP/1.1 099\r\n\r\n", 9),
        (b"HTTP/1.1 200OK\r\n\r\n", 12),
        (b"HTTP/1.1 20\r\n\r\n", 11),
        // An empty first line, and a first line too short: refused at the CR that ends it.
        (b"\r\n", 0),
        (b"HT\r\n", 2),
    ];
    for (input, at) in cases {
        assert_eq!(
            read(input),
            unreadable(at),
            "{:?}",
            String::from_utf8_lossy(input)
        );
    }
}

#[test]
fn each_broken_line_is_refused_where_it_breaks() {
    let cases: [(&[u8], usize); 11] = [
        // A bare LF ends the status line, and one ends a field line.
        (b"HTTP/1.1 200 OK\n\r\n", 15),
        (b"HTTP/1.1 200 OK\r\nX: y\n\r\n", 21),
        // A CR that no LF follows is refused at the byte after it.
        (b"HTTP/1.1 200 O\rK\r\n\r\n", 15),
        (b"HTTP/1.1 200 OK\r\nX: \ry\r\n\r\n", 21),
        // The obsolete folding, a space before the colon, an empty name, no colon.
        (b"HTTP/1.1 200 OK\r\nX: y\r\n z\r\n\r\n", 23),
        (b"HTTP/1.1 200 OK\r\nX : y\r\n\r\n", 18),
        (b"HTTP/1.1 200 OK\r\n: y\r\n\r\n", 17),
        (b"HTTP/1.1 200 OK\r\nNoColon\r\n\r\n", 24),
        // A NUL in a field value, and a DEL in a reason phrase.
        (b"HTTP/1.1 200 OK\r\nX: \0\r\n\r\n", 20),
        // A delimiter, and a byte past ASCII, in the name of a field.
        (b"HTTP/1.1 200 OK\r\nX(y): z\r\n\r\n", 18),
        (b"HTTP/1.1 200 OK\r\n\xe9: z\r\n\r\n", 17),
    ];
    for (input, at) in cases {
        assert_eq!(
            read(input),
            unreadable(at),
            "{:?}",
            String::from_utf8_lossy(input)
        );
    }
    assert_eq!(read(b"HTTP/1.1 200 O\x7fK\r\n\r\n"), unreadable(14));
}

// The oracle: properties that hold for every input, over a set built from the heads above cut and
// changed at random. A seeded generator keeps each run the same.

struct Generator(u64);

impl Generator {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap()).unwrap()
    }
}

const PIECES: [&[u8]; 12] = [
    b"HTTP/1.1 ",
    b"HTTP/1.0 ",
    b"200",
    b"100",
    b"407",
    b" OK",
    b"\r\n",
    b"\r",
    b"\n",
    b"X: y",
    b":",
    b" ",
];

fn inputs() -> Vec<Vec<u8>> {
    let mut generator = Generator(0x9e37_79b9_7f4a_7c15);
    let mut inputs = Vec::new();
    for _ in 0..4000 {
        let mut input = Vec::new();
        for _ in 0..generator.below(12) {
            input.extend(PIECES[generator.below(PIECES.len())]);
        }
        if generator.below(4) == 0 && !input.is_empty() {
            let place = generator.below(input.len());
            input[place] = u8::try_from(generator.below(256)).unwrap();
        }
        inputs.push(input);
    }
    inputs.push(ESTABLISHED.to_vec());
    inputs.push(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204\r\n\r\n".to_vec());
    inputs
}

#[test]
fn every_input_holds_the_properties_of_the_reader() {
    for input in inputs() {
        if let Err(broken) = super::oracle::holds(&input) {
            panic!("{broken}: {:?}", String::from_utf8_lossy(&input));
        }
    }
}

/// Review OH-001: the first digit of a code is 1 to 5, so a code outside 100 to 599 is refused at
/// that digit, whole or cut, and after an interim head too.
#[test]
fn a_code_outside_100_to_599_is_refused_at_its_first_digit() {
    for digit in *b"069" {
        let mut cut = b"HTTP/1.1 ".to_vec();
        cut.push(digit);
        assert_eq!(read(&cut), unreadable(9), "{}", char::from(digit));
        let mut whole = cut.clone();
        whole.extend(b"00 Reason\r\n\r\n");
        assert_eq!(read(&whole), unreadable(9), "{}", char::from(digit));
    }
    assert_eq!(read(b"HTTP/1.1 5"), Ok(Read::Incomplete));
    assert_eq!(read(b"HTTP/1.1 59"), Ok(Read::Incomplete));
    assert_eq!(read(b"HTTP/1.1 5x"), unreadable(10));
    assert_eq!(read(b"HTTP/1.1 55x"), unreadable(11));
    let interim = b"HTTP/1.1 100 Continue\r\n\r\n";
    let mut after = interim.to_vec();
    after.extend(b"HTTP/1.1 7");
    assert_eq!(read(&after), unreadable(34));
}

/// A name that holds every character of a token reads.
#[test]
fn a_name_of_every_token_character_reads() {
    let head = b"HTTP/1.1 200 OK\r\n!#$%&'*+-.^_`|~09azAZ: v\r\n\r\n";
    assert_eq!(read(head), complete(head.len(), 200));
}

/// Review OH-002: a value and a reason phrase take the bytes 0x80 and 0xFF, the obs-text of RFC
/// 9110 section 5.5.
#[test]
fn a_value_and_a_reason_take_obs_text() {
    for byte in [0x80, 0xFF] {
        let mut head = b"HTTP/1.1 200 O".to_vec();
        head.push(byte);
        head.extend(b"K\r\nX: a");
        head.push(byte);
        head.extend(b"b\r\n\r\n");
        assert_eq!(read(&head), complete(head.len(), 200), "{byte:#x}");
    }
}

/// An interim head that fills the bound to its last byte leaves no room for the final head.
#[test]
fn an_interim_head_that_fills_the_bound_is_too_large() {
    let mut head = b"HTTP/1.1 100 Continue\r\nX: ".to_vec();
    head.resize(8188, b'a');
    head.extend(b"\r\n\r\n");
    assert_eq!(head.len(), 8192);
    assert_eq!(read(&head), Err(Problem::HeadTooLarge));
    head.extend(b"HTTP/1.1 200 OK\r\n\r\n");
    assert_eq!(read(&head), Err(Problem::HeadTooLarge));
}

/// The refusal of the route of a secret and the failure of a request say the same, word for word,
/// for each password that a kind cannot carry: the misfits of `core` against the problems here.
/// Break: change the words of one side.
#[test]
fn each_misfit_of_core_says_what_its_problem_says() {
    use tadoru_core::PasswordMisfit;
    for (misfit, problem) in [
        (PasswordMisfit::Socks5Empty, Problem::PasswordEmpty),
        (PasswordMisfit::Socks5TooLong, Problem::PasswordTooLong),
        (PasswordMisfit::BasicControl, Problem::BasicPassword),
    ] {
        assert_eq!(misfit.to_string(), problem.to_string(), "{misfit:?}");
    }
}
