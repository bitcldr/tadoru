//! The registry read of publication: what the image tag of a release holds in GHCR, read with
//! `skopeo inspect --raw`. A tag that answers gives the SHA-256 of the raw bytes of its manifest,
//! the digest that `check-payload` prints for the image index. A missing tag is read only from the
//! exact error that the one supported skopeo printed for it on GHCR when it was measured, parsed as
//! a whole. Every other answer stops the run.

use std::path::Path;
use std::process::Command;
#[cfg(test)]
use std::time::Duration;

use sha2::{Digest as _, Sha256};

use crate::error::Error;
use crate::publication::{Digest, ImageTag};
use crate::run::{self, Attempt, Limits, Vars, escaped};

/// What `skopeo --version` of the one supported skopeo prints: the version pinned in the publish
/// job, whose errors the fixtures of this module are.
pub const SKOPEO_VERSION: &str = "skopeo version 1.13.3\n";

/// The time that one skopeo command may take, in the tests of the real program.
#[cfg(test)]
pub const DEADLINE: Duration = Duration::from_secs(60);

/// The most output kept of one skopeo command: room for any manifest, and for its errors.
pub const LIMITS: Limits = Limits {
    stdout: 4 << 20,
    stderr: 64 << 10,
};

/// The errors of the supported skopeo that mean the tag is missing, with `{reference}`, `{tag}`
/// and `{repository}` put in. Measured on 2026-11-18 with skopeo 1.13.3 of Ubuntu 24.04, logged in
/// to GHCR: a package that does not exist yet and a missing tag of a package that exists both give
/// this error, and a refused token gives another.
const MISSING: &[&str] = &[
    "Error parsing image name \"{reference}\": reading manifest {tag} in {repository}: manifest unknown",
];

/// The exit code with which the supported skopeo reports an error.
const FAILED: i32 = 1;

/// Every skopeo command runs in the C locale.
const LOCALE: [(&str, &str); 1] = [("LC_ALL", "C")];

/// A skopeo command, in the C locale.
pub fn skopeo(path: &Path, args: &[&str]) -> Command {
    run::command(Path::new("."), path, args, Vars::Add(&LOCALE))
}

/// The arguments that ask skopeo for its version.
pub const VERSION_ARGS: [&str; 1] = ["--version"];

/// The arguments that read the manifest of the tag `version` of `image`.
pub fn inspect_args(image: &str, version: &str) -> [String; 3] {
    [
        "inspect".to_owned(),
        "--raw".to_owned(),
        reference(image, version),
    ]
}

/// The reference of the tag `version` of `image`, as skopeo takes it.
pub fn reference(image: &str, version: &str) -> String {
    format!("docker://{image}:{version}")
}

/// Reads the tag `version` of `image`, such as `ghcr.io/bitcldr/tadoru`, with the skopeo at
/// `path`, after it checks that this skopeo is the supported one. Publication runs the same
/// commands through its own runner; this proves them against a real program.
#[cfg(test)]
pub fn read_image_tag(
    path: &Path,
    image: &str,
    version: &str,
    deadline: Duration,
) -> Result<ImageTag, Error> {
    check_version(&run::attempt(
        skopeo(path, &VERSION_ARGS),
        deadline,
        LIMITS,
    )?)?;
    let args = inspect_args(image, version);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let attempt = run::attempt(skopeo(path, &args), deadline, LIMITS)?;
    read_tag(image, version, &attempt)
}

/// The answer of `skopeo --version` names the supported skopeo.
pub fn check_version(attempt: &Attempt) -> Result<(), Error> {
    match attempt {
        Attempt::Ended {
            code: Some(0),
            stdout,
            ..
        } if stdout.as_slice() == SKOPEO_VERSION.as_bytes() => Ok(()),
        Attempt::Ended {
            code: Some(0),
            stdout,
            ..
        } => Err(Error::SkopeoVersion {
            found: escaped(&String::from_utf8_lossy(stdout)),
            expected: SKOPEO_VERSION.trim_end().to_owned(),
        }),
        other => Err(Error::SkopeoFailed {
            answer: answer(other),
        }),
    }
}

/// Whether an answer of skopeo is a refusal of its login or its access, which another try gives
/// again: an explicit HTTP 401 or 403 at any request, such as the 403 at the bearer token that
/// GHCR gave for a refused token on 2026-11-18, or `error parsing HTTP 403 response body` of a
/// manifest request (containers/image, `docker/distribution_error.go`), or `unauthorized` or
/// `denied`.
pub fn refused(attempt: &Attempt) -> bool {
    let Attempt::Ended {
        code: Some(FAILED),
        stderr,
        ..
    } = attempt
    else {
        return false;
    };
    let Some(message) = envelope(stderr) else {
        return false;
    };
    [
        "invalid status code from registry 401",
        "invalid status code from registry 403",
        "error parsing HTTP 401 response body",
        "error parsing HTTP 403 response body",
        "unexpected HTTP status: 401",
        "unexpected HTTP status: 403",
        "unauthorized: ",
        "denied: ",
    ]
    .iter()
    .any(|words| message.contains(words))
}

/// What the answer of `skopeo inspect --raw` for the tag `version` of `image` says.
pub fn read_tag(image: &str, version: &str, attempt: &Attempt) -> Result<ImageTag, Error> {
    image_tag(&reference(image, version), version, attempt, MISSING)
}

/// What an answer of `skopeo inspect --raw <reference>` says of the tag. `missing` holds the errors
/// that mean a missing tag.
fn image_tag(
    reference: &str,
    version: &str,
    attempt: &Attempt,
    missing: &[&str],
) -> Result<ImageTag, Error> {
    let refused = || Error::RegistryRead {
        reference: reference.to_owned(),
        answer: answer(attempt),
    };
    let Attempt::Ended {
        code,
        stdout,
        stderr,
    } = attempt
    else {
        return Err(refused());
    };
    if *code == Some(0) {
        if stdout.is_empty() {
            return Err(Error::RegistryEmpty {
                reference: reference.to_owned(),
            });
        }
        let digest = format!("sha256:{:x}", Sha256::digest(stdout));
        return Ok(ImageTag::At(Digest::try_from(digest)?));
    }
    let message = envelope(stderr).filter(|_| *code == Some(FAILED) && stdout.is_empty());
    match message {
        Some(message) if is_missing(&message, reference, version, missing) => Ok(ImageTag::Missing),
        _ => Err(refused()),
    }
}

/// Whether `message` is, as a whole, one of the errors `missing` for this reference.
fn is_missing(message: &str, reference: &str, version: &str, missing: &[&str]) -> bool {
    let repository = reference
        .strip_prefix("docker://")
        .and_then(|rest| rest.strip_suffix(&format!(":{version}")))
        .unwrap_or_default();
    missing.iter().any(|template| {
        let known = template
            .replace("{reference}", reference)
            .replace("{tag}", version)
            .replace("{repository}", repository);
        message == known
    })
}

/// The message of the one error line that the supported skopeo writes:
/// `time="<RFC 3339>" level=fatal msg="<message>"` and a newline, alone on stderr, with the message
/// quoted as Go quotes it. Anything else gives none. A second line fails too: no raw newline may
/// stand in the time, in the message or after its closing quote.
fn envelope(stderr: &str) -> Option<String> {
    let line = stderr.strip_suffix('\n')?;
    let rest = line.strip_prefix("time=\"")?;
    let (time, rest) = rest.split_once('"')?;
    if !rfc3339(time) {
        return None;
    }
    let quoted = rest.strip_prefix(" level=fatal msg=\"")?;
    let (message, after) = unquote(quoted)?;
    after.is_empty().then_some(message)
}

/// Whether `text` is a date and time of RFC 3339: `YYYY-MM-DDTHH:MM:SS`, an optional fraction, and
/// `Z` or an offset `+HH:MM` or `-HH:MM`, each field in its range. A leap second (`:60`) is refused:
/// skopeo prints none.
fn rfc3339(text: &str) -> bool {
    let bytes = text.as_bytes();
    let number = |from: usize, len: usize| -> Option<u32> {
        let field = text.get(from..from + len)?;
        field
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| field.parse().ok())
            .flatten()
    };
    let at = |index: usize, wanted: u8| bytes.get(index) == Some(&wanted);
    let fields = (
        number(0, 4),
        number(5, 2),
        number(8, 2),
        number(11, 2),
        number(14, 2),
        number(17, 2),
    );
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = fields
    else {
        return false;
    };
    let shape = at(4, b'-') && at(7, b'-') && at(10, b'T') && at(13, b':') && at(16, b':');
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    };
    let in_range = (1..=days).contains(&day) && hour < 24 && minute < 60 && second < 60;
    let mut rest = text.get(19..).unwrap_or_default();
    if let Some(fraction) = rest.strip_prefix('.') {
        let digits = fraction.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            return false;
        }
        rest = &fraction[digits..];
    }
    let zone = rest == "Z" || offset(rest);
    shape && in_range && zone
}

/// Whether `zone` is an offset of RFC 3339, such as `+05:30`: a sign, an hour below 24 and a
/// minute below 60.
fn offset(zone: &str) -> bool {
    let part = |range: std::ops::Range<usize>| {
        zone.get(range)
            .filter(|field| field.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|field| field.parse::<u32>().ok())
    };
    let shape = zone.len() == 6
        && (zone.starts_with('+') || zone.starts_with('-'))
        && zone.get(3..4) == Some(":");
    shape
        && matches!((part(1..3), part(4..6)), (Some(hour), Some(minute)) if hour < 24 && minute < 60)
}

/// The text of a Go quoted string up to its closing quote, unescaped, and what follows the quote.
fn unquote(quoted: &str) -> Option<(String, &str)> {
    let mut message = String::new();
    let mut chars = quoted.char_indices();
    while let Some((at, c)) = chars.next() {
        match c {
            '"' => return Some((message, &quoted[at + 1..])),
            '\\' => {
                let (_, escape) = chars.next()?;
                let hex = |count: usize, chars: &mut std::str::CharIndices<'_>| {
                    let digits: String = chars.by_ref().take(count).map(|(_, c)| c).collect();
                    let valid =
                        digits.len() == count && digits.chars().all(|c| c.is_ascii_hexdigit());
                    valid
                        .then(|| u32::from_str_radix(&digits, 16).ok())
                        .flatten()
                };
                let unescaped = match escape {
                    '"' => '"',
                    '\\' => '\\',
                    'n' => '\n',
                    't' => '\t',
                    'r' => '\r',
                    // Go writes `\x` for a byte that is not UTF-8: above 0x7f it is no character.
                    'x' => char::from_u32(hex(2, &mut chars)?).filter(char::is_ascii)?,
                    'u' => char::from_u32(hex(4, &mut chars)?)?,
                    'U' => char::from_u32(hex(8, &mut chars)?)?,
                    _ => return None,
                };
                message.push(unescaped);
            }
            c if c.is_control() => return None,
            c => message.push(c),
        }
    }
    None
}

/// An answer of skopeo, for a message: its exit and the last line it wrote to stderr, with its
/// control characters escaped.
fn answer(attempt: &Attempt) -> String {
    match attempt {
        Attempt::TimedOut { after } => format!("no answer within {} s", after.as_secs_f32()),
        Attempt::TooLong { stream, limit } => format!("more than {limit} bytes on {stream}"),
        Attempt::Ended { code, stderr, .. } => {
            let exit = code.map_or("a signal".to_owned(), |code| format!("exit {code}"));
            let last = stderr.lines().rev().find(|line| !line.trim().is_empty());
            let line: String = last
                .unwrap_or("nothing on stderr")
                .chars()
                .take(500)
                .collect();
            format!("{exit}: {}", escaped(&line))
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    const REFERENCE: &str = "docker://ghcr.io/bitcldr/tadoru:1.0.0";
    const VERSION: &str = "1.0.0";

    /// The error of skopeo 1.13.3 of Ubuntu 24.04 for a tag of `ghcr.io/bitcldr/tadoru`, which did
    /// not exist yet, as measured on 2026-11-18 (for the tag `0.0.0-probe`), with the tag 1.0.0.
    const MISSING_LINE: &str = "time=\"2026-11-18T13:15:51Z\" level=fatal msg=\"Error parsing image name \\\"docker://ghcr.io/bitcldr/tadoru:1.0.0\\\": reading manifest 1.0.0 in ghcr.io/bitcldr/tadoru: manifest unknown\"\n";

    /// The error of the same skopeo with a refused token, measured the same day.
    const FORBIDDEN_LINE: &str = "time=\"2026-11-18T13:15:52Z\" level=fatal msg=\"Error parsing image name \\\"docker://ghcr.io/bitcldr/tadoru:1.0.0\\\": Requesting bearer token: invalid status code from registry 403 (Forbidden)\"\n";

    fn ended(code: Option<i32>, stdout: &[u8], stderr: &str) -> Attempt {
        Attempt::Ended {
            code,
            stdout: stdout.to_vec(),
            stderr: stderr.to_owned(),
        }
    }

    fn classify(attempt: &Attempt) -> Result<ImageTag, Error> {
        image_tag(REFERENCE, VERSION, attempt, MISSING)
    }

    #[test]
    fn the_envelope_gives_the_whole_unescaped_message() {
        let message = envelope(MISSING_LINE).expect("the measured line");
        assert_eq!(
            message,
            "Error parsing image name \"docker://ghcr.io/bitcldr/tadoru:1.0.0\": reading manifest 1.0.0 in ghcr.io/bitcldr/tadoru: manifest unknown"
        );
        let escapes = "time=\"2026-11-18T13:15:51Z\" level=fatal msg=\"a\\\\b\\tc\\nd\\re\\\"f\\x41\\u00e9\\U0001F600\"\n";
        assert_eq!(
            envelope(escapes).as_deref(),
            Some("a\\b\tc\nd\re\"fA\u{e9}\u{1F600}")
        );
    }

    #[test]
    fn any_other_envelope_gives_no_message() {
        let line = MISSING_LINE.trim_end();
        let with = |msg: &str| format!("time=\"2026-11-18T13:15:51Z\" level=fatal msg=\"{msg}\"\n");
        for (case, stderr) in [
            ("no final newline", line.to_owned()),
            ("two lines", format!("warning\n{MISSING_LINE}")),
            ("two envelopes", format!("{MISSING_LINE}{MISSING_LINE}")),
            ("a trailing error", format!("{line} more\n")),
            ("text after the quote", format!("{line}x\n")),
            (
                "level error",
                MISSING_LINE.replace("level=fatal", "level=error"),
            ),
            (
                "no time",
                MISSING_LINE.replace("time=\"2026-11-18T13:15:51Z\" ", ""),
            ),
            ("an invalid escape", with("a\\qb")),
            ("a short hex escape", with("a\\x4")),
            ("a byte above ASCII", with("a\\x80")),
            ("a raw control", with("a\u{7}b")),
            (
                "no closing quote",
                "time=\"2026-11-18T13:15:51Z\" level=fatal msg=\"abc\n".to_owned(),
            ),
            (
                "the 1.25 format",
                "Error: parsing image name \"x\": manifest unknown\n".to_owned(),
            ),
        ] {
            assert_eq!(envelope(&stderr), None, "{case}");
        }
        // An escaped quote inside the message does not end it early.
        let inner = with("a \\\"b: manifest unknown\\\"");
        assert_eq!(
            envelope(&inner).as_deref(),
            Some("a \"b: manifest unknown\"")
        );
    }

    #[test]
    fn the_time_of_the_envelope_is_rfc_3339() {
        for good in [
            "2026-11-18T13:15:51Z",
            "2024-02-29T23:59:59.5+05:30",
            "2000-02-29T00:00:00-00:00",
        ] {
            assert!(rfc3339(good), "{good}");
            let stderr = MISSING_LINE.replace("2026-11-18T13:15:51Z", good);
            assert!(envelope(&stderr).is_some(), "{good}");
        }
        for bad in [
            "1",
            "T",
            "",
            "2026-99-99T99:99:99Z",
            "2023-02-29T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-11-18 13:15:51Z",
            "2026-11-18T13:15:51",
            "2026-11-18T13:15:51.Z",
            "2026-11-18T13:15:51+5:30",
            "2026-11-18T13:15:51+24:00",
            "2026-11-18T13:15:51+05:60",
            "2026-11-18T13:15:51*05:30",
            "2026-11-18T24:00:00Z",
            "2026-11-18T13:60:00Z",
            "2026-11-18T13:15:61Z",
            "2026-11-18T13:15:60Z",
            "2016-12-31T23:59:60Z",
            "+026-11-18T13:15:51Z",
        ] {
            assert!(!rfc3339(bad), "{bad}");
            let stderr = MISSING_LINE.replace("2026-11-18T13:15:51Z", bad);
            assert_eq!(envelope(&stderr), None, "{bad}");
        }
    }

    #[test]
    fn a_missing_error_with_a_leap_second_stops() {
        let leap = MISSING_LINE.replace("13:15:51Z", "13:15:60Z");
        let found = classify(&ended(Some(1), b"", &leap));
        assert!(
            matches!(found, Err(Error::RegistryRead { .. })),
            "{found:?}"
        );
    }

    #[test]
    fn a_missing_tag_is_read_only_from_the_measured_error_as_a_whole() {
        let missing = ended(Some(1), b"", MISSING_LINE);
        assert_eq!(classify(&missing).ok(), Some(ImageTag::Missing));
        let nested =
            MISSING_LINE.replace("manifest unknown\"", "manifest unknown: manifest unknown\"");
        let other_tag = MISSING_LINE.replace("manifest 1.0.0", "manifest 1.0.1");
        let other_repo =
            MISSING_LINE.replace("in ghcr.io/bitcldr/tadoru", "in ghcr.io/other/tadoru");
        let no_prefix = MISSING_LINE.replace(
            "Error parsing image name \\\"docker://ghcr.io/bitcldr/tadoru:1.0.0\\\": ",
            "",
        );
        for (case, attempt) in [
            ("nested", ended(Some(1), b"", &nested)),
            ("another tag", ended(Some(1), b"", &other_tag)),
            ("another repository", ended(Some(1), b"", &other_repo)),
            ("no prefix", ended(Some(1), b"", &no_prefix)),
            ("exit 2", ended(Some(2), b"", MISSING_LINE)),
            ("a signal", ended(None, b"", MISSING_LINE)),
            ("stdout", ended(Some(1), b"{", MISSING_LINE)),
            (
                "two lines",
                ended(Some(1), b"", &format!("w\n{MISSING_LINE}")),
            ),
        ] {
            let found = classify(&attempt);
            assert!(
                matches!(found, Err(Error::RegistryRead { .. })),
                "{case}: {found:?}"
            );
        }
    }

    #[test]
    fn an_explicit_401_or_403_at_any_request_is_a_refusal_and_nothing_else_is() {
        let line = |cause: &str| {
            format!(
                "time=\"2026-11-18T13:15:52Z\" level=fatal msg=\"Error parsing image name \\\"docker://ghcr.io/bitcldr/tadoru:1.0.0\\\": {cause}\"\n"
            )
        };
        let manifest = "reading manifest 1.0.0 in ghcr.io/bitcldr/tadoru";
        for cause in [
            format!(
                "{manifest}: error parsing HTTP 403 response body: invalid character '<' looking for beginning of value"
            ),
            format!(
                "{manifest}: error parsing HTTP 401 response body: unexpected end of JSON input"
            ),
            format!("{manifest}: received unexpected HTTP status: 403 Forbidden"),
            format!("{manifest}: unauthorized: authentication required"),
            "Requesting bearer token: invalid status code from registry 401 (Unauthorized)"
                .to_owned(),
        ] {
            assert!(refused(&ended(Some(1), b"", &line(&cause))), "{cause}");
        }
        assert!(refused(&ended(Some(1), b"", FORBIDDEN_LINE)));
        // The controls: a 500, the network, and the measured missing tag are no refusal.
        for stderr in [
            line(&format!(
                "{manifest}: error parsing HTTP 500 response body: invalid character '<'"
            )),
            line("pinging container registry ghcr.io: dial tcp: lookup ghcr.io: no such host"),
            MISSING_LINE.to_owned(),
        ] {
            assert!(!refused(&ended(Some(1), b"", &stderr)), "{stderr}");
        }
        assert_eq!(
            classify(&ended(Some(1), b"", MISSING_LINE)).ok(),
            Some(ImageTag::Missing)
        );
    }

    #[test]
    fn a_401_a_403_a_network_error_and_no_answer_stop() {
        let network = "time=\"2026-11-18T12:57:02Z\" level=fatal msg=\"Error parsing image name \\\"docker://ghcr.io/bitcldr/tadoru:1.0.0\\\": pinging container registry ghcr.io: Get \\\"https://ghcr.io/v2/\\\": dial tcp: lookup ghcr.io: no such host\"\n";
        let unauthorized =
            MISSING_LINE.replace("manifest unknown", "unauthorized: authentication required");
        let control = "time=\"2026-11-18T13:15:51Z\" level=fatal msg=\"bad \u{1b}[31m\"\n";
        let too_long = Attempt::TooLong {
            stream: run::Stream::Stdout,
            limit: 9,
        };
        let deadline = Attempt::TimedOut {
            after: Duration::from_secs(60),
        };
        for (case, attempt, line) in [
            (
                "403",
                ended(Some(1), b"", FORBIDDEN_LINE),
                "403 (Forbidden)",
            ),
            (
                "401",
                ended(Some(1), b"", &unauthorized),
                "authentication required",
            ),
            ("network", ended(Some(1), b"", network), "no such host"),
            ("nothing", ended(Some(1), b"", ""), "nothing on stderr"),
            ("a control", ended(Some(1), b"", control), "bad \\u{1b}[31m"),
            ("too long", too_long, "more than 9 bytes on stdout"),
            ("deadline", deadline, "no answer within 60 s"),
        ] {
            let found = classify(&attempt);
            assert!(
                matches!(&found, Err(Error::RegistryRead { answer, .. }) if answer.contains(line)),
                "{case}: {found:?}"
            );
        }
    }

    #[test]
    fn a_present_tag_gives_the_digest_of_the_raw_bytes() {
        let found = classify(&ended(Some(0), b"{}", ""));
        let digest = "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a";
        let expected = ImageTag::At(Digest::try_from(digest.to_owned()).expect("digest"));
        assert_eq!(found.ok(), Some(expected));
        let newline = classify(&ended(Some(0), b"{}\n", ""));
        assert!(matches!(newline, Ok(ImageTag::At(other)) if other.to_string() != digest));
        let empty = classify(&ended(Some(0), b"", ""));
        assert!(
            matches!(empty, Err(Error::RegistryEmpty { .. })),
            "{empty:?}"
        );
    }

    #[test]
    fn every_skopeo_command_runs_in_the_c_locale() {
        let command = skopeo(Path::new("skopeo"), &["--version"]);
        let locale = command
            .get_envs()
            .find(|(name, _)| *name == "LC_ALL")
            .and_then(|(_, value)| value);
        assert_eq!(locale, Some(std::ffi::OsStr::new("C")));
    }

    /// A fake skopeo. `--version` prints `version` and exits with `version_code`. `inspect --raw`
    /// of the reference, in the C locale, prints `out`, writes `err` and exits with `code`, after
    /// `sleep` seconds. Any other call fails with exit 9.
    struct Fake {
        version: &'static str,
        version_code: i32,
        out: &'static [u8],
        err: &'static str,
        code: i32,
        sleep: u32,
    }

    const PRESENT: Fake = Fake {
        version: SKOPEO_VERSION,
        version_code: 0,
        out: b"{\"schemaVersion\":2}",
        err: "",
        code: 0,
        sleep: 0,
    };

    /// The fake in a temporary directory, and its path.
    fn fake(fake: &Fake) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().expect("temporary directory");
        std::fs::write(dir.path().join("out"), fake.out).expect("out");
        std::fs::write(dir.path().join("err"), fake.err).expect("err");
        let root = dir.path().display();
        let Fake {
            version,
            version_code,
            code,
            sleep,
            ..
        } = fake;
        let script = format!(
            "#!/bin/sh\n\
             if [ \"$#\" = 1 ] && [ \"$1\" = --version ]; then printf '%s' '{version}'; exit {version_code}; fi\n\
             if [ \"$#\" = 3 ] && [ \"$1\" = inspect ] && [ \"$2\" = --raw ] && [ \"$3\" = '{REFERENCE}' ] && [ \"$LC_ALL\" = C ]; then\n\
             if [ {sleep} != 0 ]; then exec sleep {sleep}; fi\n\
             cat '{root}/out'; cat '{root}/err' >&2; exit {code}; fi\n\
             echo \"fake skopeo: $* LC_ALL=$LC_ALL\" >&2; exit 9\n"
        );
        let draft = dir.path().join("skopeo.new");
        std::fs::write(&draft, script).expect("script");
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
        std::fs::set_permissions(&draft, mode).expect("mode");
        let path = dir.path().join("skopeo");
        std::fs::rename(&draft, &path).expect("rename");
        wait_until_runnable(&path);
        (dir, path)
    }

    /// Waits until the script can be run. While a test writes the script, another test of the same
    /// process can fork and hold a copy of the write handle until its own exec, and a run of the
    /// script then fails with "text file busy" (ETXTBSY) whatever the rename did. Once one run
    /// starts, no copy is open any more, so no later run can hit it.
    fn wait_until_runnable(path: &Path) {
        const TEXT_FILE_BUSY: i32 = 26;
        let give_up = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            match std::process::Command::new(path).arg("--version").output() {
                Err(error)
                    if error.raw_os_error() == Some(TEXT_FILE_BUSY)
                        && std::time::Instant::now() < give_up =>
                {
                    std::thread::sleep(Duration::from_millis(1));
                }
                _ => return,
            }
        }
    }

    fn read(path: &Path, deadline: Duration) -> Result<ImageTag, Error> {
        read_image_tag(path, "ghcr.io/bitcldr/tadoru", VERSION, deadline)
    }

    #[test]
    fn the_runner_reads_the_tag_with_the_supported_skopeo() {
        let (_dir, path) = fake(&PRESENT);
        let digest = "sha256:bafebd36189ad3688b7b3915ea55d461e0bfcfbdde11e54b0a123999fb6be50f";
        let expected = ImageTag::At(Digest::try_from(digest.to_owned()).expect("digest"));
        assert_eq!(read(&path, DEADLINE).ok(), Some(expected));
        let (_dir, path) = fake(&Fake {
            out: b"",
            err: MISSING_LINE,
            code: 1,
            ..PRESENT
        });
        assert_eq!(read(&path, DEADLINE).ok(), Some(ImageTag::Missing));
        // Partial stdout and then a failure is never a digest.
        let (_dir, path) = fake(&Fake {
            out: b"{\"sch",
            err: FORBIDDEN_LINE,
            code: 1,
            ..PRESENT
        });
        assert!(matches!(
            read(&path, DEADLINE),
            Err(Error::RegistryRead { .. })
        ));
        // An ambiguous stderr stops.
        let (_dir, path) = fake(&Fake {
            out: b"",
            err: "manifest unknown\n",
            code: 1,
            ..PRESENT
        });
        assert!(matches!(
            read(&path, DEADLINE),
            Err(Error::RegistryRead { .. })
        ));
    }

    #[test]
    fn another_skopeo_is_refused_before_any_read() {
        // The fake would answer the read with a digest: the refusal comes first.
        for version in [
            "skopeo version 1.25.1 commit: 849f8f0f\n",
            "skopeo version 1.13.3",
            "",
        ] {
            let (_dir, path) = fake(&Fake { version, ..PRESENT });
            let found = read(&path, DEADLINE);
            assert!(
                matches!(found, Err(Error::SkopeoVersion { .. })),
                "{version:?}: {found:?}"
            );
        }
        // A skopeo that fails to give its version is not a wrong version.
        let (_dir, path) = fake(&Fake {
            version_code: 3,
            ..PRESENT
        });
        let found = read(&path, DEADLINE);
        assert!(
            matches!(&found, Err(Error::SkopeoFailed { answer }) if answer.starts_with("exit 3")),
            "{found:?}"
        );
        let found = read(Path::new("/nonexistent/skopeo"), DEADLINE);
        assert!(matches!(found, Err(Error::Start { .. })), "{found:?}");
    }

    #[test]
    fn a_read_past_its_deadline_stops() {
        let (_dir, path) = fake(&Fake {
            sleep: 5,
            ..PRESENT
        });
        let started = std::time::Instant::now();
        let found = read(&path, Duration::from_millis(300));
        assert!(
            matches!(&found, Err(Error::RegistryRead { answer, .. }) if answer.contains("no answer within 0.3 s")),
            "{found:?}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "the deadline held"
        );
    }
}
