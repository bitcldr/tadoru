//! What one `gh api --include` command answered: the HTTP status and headers of each page, and
//! the output of its `--jq` filter. The publish job reads every answer of GitHub this way, so a
//! refusal keeps its status, and a rate limit keeps the wait that GitHub asks for. This module is
//! pure: `publish.rs` runs the command.
#![cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "release publish of task 19 reads GitHub through it"
    )
)]

use std::time::Duration;

use crate::run::{Attempt, escaped};

/// The shortest wait after a secondary rate limit that names no time, and after a spent primary
/// limit whose answer has no date.
pub const SECONDARY_WAIT: Duration = Duration::from_secs(60);

/// The status and the headers of one HTTP answer, as `--include` prints them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    pub status: u16,
    /// Each header with its name in lower case.
    pub headers: Vec<(String, String)>,
}

impl Page {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(found, _)| found == name)
            .map(|(_, value)| value.as_str())
    }
}

/// The output of `gh api --include`, split into the pages and the text of the filter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Included {
    pub pages: Vec<Page>,
    /// The output of `--jq` for each page, in order, or the body of an error.
    pub body: String,
}

/// How one command of `gh api` ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// Every page answered 200, and gh ended with 0: the output of the filter.
    Done(String),
    /// No answer that can be trusted, which may change: a status of 5xx, a failure of the network
    /// before any answer, or no end within the deadline.
    Again(String),
    /// A rate limit of GitHub, and the wait it asks for.
    Limited { wait: Duration, detail: String },
    /// GitHub refused the request with a status of 4xx, which another try does not change.
    Refused { status: u16, detail: String },
    /// gh itself cannot give an answer, and another try does not change that: it is not logged
    /// in, its arguments or its filter failed, its output passed its limit, or its output is not
    /// what a read of a list needs (another status than 200, or not the form of `--include`).
    Unusable(String),
}

/// Splits the output of `gh api --include`. Each page is a status line `HTTP/<version> <code>
/// [<reason>]`, its headers, an empty line, and then its body. The body of a page of 200 is the
/// output of the filter, up to the next status line: a JSON value never starts with `HTTP/`. gh
/// stops at the first answer that is not 200, so all that follows its headers is its body, even
/// a line that starts with `HTTP/`. Anything else gives none.
pub fn split(stdout: &str) -> Option<Included> {
    let mut pages = Vec::new();
    let mut body = String::new();
    let mut lines = stdout.split_inclusive('\n').peekable();
    while let Some(line) = lines.next() {
        let status = status_line(line_text(line))?;
        let mut headers = Vec::new();
        loop {
            let line = line_text(lines.next()?);
            if line.is_empty() {
                break;
            }
            let (name, value) = line.split_once(':')?;
            if name.is_empty() || !name.bytes().all(is_token) {
                return None;
            }
            headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
        }
        pages.push(Page { status, headers });
        if status != 200 {
            body.extend(lines);
            break;
        }
        while let Some(line) = lines.next_if(|line| !line.starts_with("HTTP/")) {
            body.push_str(line);
        }
    }
    Some(Included { pages, body })
}

/// A line without its `\n` or `\r\n`.
fn line_text(line: &str) -> &str {
    let line = line.strip_suffix('\n').unwrap_or(line);
    line.strip_suffix('\r').unwrap_or(line)
}

/// The code of a status line: `HTTP/1.0`, `HTTP/1.1`, `HTTP/2` or `HTTP/2.0`, a space, three
/// digits, and the end or a space and a reason.
fn status_line(line: &str) -> Option<u16> {
    let (version, rest) = line.strip_prefix("HTTP/")?.split_once(' ')?;
    if !["1.0", "1.1", "2", "2.0"].contains(&version) {
        return None;
    }
    let (code, reason) = rest.split_at_checked(3)?;
    let digits = code.bytes().all(|b| b.is_ascii_digit());
    let reason = reason.is_empty() || reason.starts_with(' ');
    (digits && reason).then(|| code.parse().ok()).flatten()
}

/// A character of a header name (RFC 9110, `tchar`).
fn is_token(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// The exit with which gh reports that it is not logged in.
const NOT_LOGGED_IN: i32 = 4;

/// The words with which gh and the HTTP client of Go report a failure of the network, before or
/// after a request was sent.
const NETWORK: [&str; 12] = [
    "error connecting to",
    "connection reset",
    "connection refused",
    "i/o timeout",
    "tls handshake timeout",
    "eof",
    "context deadline exceeded",
    "no such host",
    "server misbehaving",
    "network is unreachable",
    "stream error",
    "timeout awaiting response headers",
];

/// What one read of `gh api --include` answered: every page must be 200. `wall` is the time of
/// this machine, in seconds since 1970, which counts only where an answer of a spent rate limit
/// has no date.
pub fn answer(attempt: &Attempt, wall: u64) -> Answer {
    answer_of(attempt, wall, false)
}

/// What one write of `gh api --include` answered: one answer of 2xx is done, such as 201 for a
/// new release or 204 for a deletion.
pub fn written(attempt: &Attempt, wall: u64) -> Answer {
    answer_of(attempt, wall, true)
}

fn answer_of(attempt: &Attempt, wall: u64, write: bool) -> Answer {
    let (code, stdout, stderr) = match attempt {
        Attempt::TimedOut { after } => {
            return Answer::Again(format!("no answer within {} s", after.as_secs_f32()));
        }
        Attempt::TooLong { stream, limit } => {
            return Answer::Unusable(format!("more than {limit} bytes on {stream}"));
        }
        Attempt::Ended {
            code,
            stdout,
            stderr,
        } => (*code, stdout, stderr),
    };
    let exit = code.map_or("a signal".to_owned(), |code| format!("exit {code}"));
    let last = stderr.lines().rev().find(|line| !line.trim().is_empty());
    let line: String = last
        .unwrap_or("nothing on stderr")
        .chars()
        .take(300)
        .collect();
    let detail = format!("{exit}: {}", escaped(&line));
    let text = String::from_utf8_lossy(stdout);
    let included = split(&text);
    if code == Some(0) {
        return match included {
            Some(included)
                if write
                    && included.pages.len() == 1
                    && included
                        .pages
                        .iter()
                        .all(|page| (200..300).contains(&page.status)) =>
            {
                Answer::Done(included.body)
            }
            Some(included)
                if !write
                    && !included.pages.is_empty()
                    && included.pages.iter().all(|page| page.status == 200) =>
            {
                Answer::Done(included.body)
            }
            Some(included) => {
                let statuses: Vec<String> = included
                    .pages
                    .iter()
                    .map(|page| page.status.to_string())
                    .collect();
                Answer::Unusable(format!(
                    "the statuses {} where a read needs 200 on each page, and a write one 2xx",
                    statuses.join(", ")
                ))
            }
            None => Answer::Unusable(format!("an output that is not of --include; {detail}")),
        };
    }
    if code == Some(NOT_LOGGED_IN) {
        return Answer::Unusable(format!("gh is not logged in; {detail}"));
    }
    let failed = included
        .as_ref()
        .and_then(|included| included.pages.iter().find(|page| page.status != 200));
    let Some(page) = failed else {
        // No answer of an error. A failure of the network may pass, and a failure of gh itself,
        // such as of its arguments or its filter, does not, nor does output that is not of
        // --include with no word of the network.
        let lower = stderr.to_ascii_lowercase();
        let network = NETWORK.iter().any(|words| lower.contains(words));
        return if network {
            Answer::Again(detail)
        } else {
            Answer::Unusable(detail)
        };
    };
    let body = included
        .as_ref()
        .map_or("", |included| included.body.as_str());
    let detail = format!("HTTP {}, {detail}", page.status);
    if let Some(wait) = limit_wait(page, body, stderr, wall) {
        return Answer::Limited { wait, detail };
    }
    match page.status {
        500.. => Answer::Again(detail),
        status => Answer::Refused { status, detail },
    }
}

/// The wait that a rate limit of GitHub asks for, or none where `page` is no rate limit: a 429,
/// or a 403 that names a wait, a spent primary limit or a secondary limit. The wait is
/// `retry-after` first, in seconds or as a date measured against the date of the answer. Then
/// the reset of a spent primary limit, measured against the date of the answer, or against
/// `wall` and no less than a minute where it has none. Then a minute.
fn limit_wait(page: &Page, body: &str, stderr: &str, wall: u64) -> Option<Duration> {
    let spent = page.header("x-ratelimit-remaining") == Some("0");
    let secondary = [body, stderr]
        .iter()
        .any(|text| text.to_ascii_lowercase().contains("secondary rate limit"));
    let retry_after = page.header("retry-after");
    let limited =
        page.status == 429 || (page.status == 403 && (spent || secondary || retry_after.is_some()));
    if !limited {
        return None;
    }
    let date = page.header("date").and_then(http_date);
    let after = |at: u64, since: u64| Duration::from_secs(at.saturating_sub(since).max(1));
    if let Some(value) = retry_after {
        if let Ok(seconds) = value.parse::<u64>() {
            return Some(Duration::from_secs(seconds));
        }
        if let (Some(at), Some(date)) = (http_date(value), date) {
            return Some(after(at, date));
        }
    }
    let reset = page
        .header("x-ratelimit-reset")
        .and_then(|value| value.parse::<u64>().ok());
    match (spent, reset, date) {
        (true, Some(reset), Some(date)) => Some(after(reset, date)),
        (true, Some(reset), None) => Some(after(reset, wall).max(SECONDARY_WAIT)),
        _ => Some(SECONDARY_WAIT),
    }
}

/// The seconds since 1970 of an HTTP date, such as `Wed, 18 Nov 2026 17:46:39 GMT`, the one
/// form that GitHub writes (RFC 9110, IMF-fixdate). A date before 1970 gives none.
fn http_date(text: &str) -> Option<u64> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mut parts = text.split(' ');
    let (_, day, month, year, time, zone) = (
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
        parts.next()?,
    );
    let digits = |field: &str, len: usize| {
        (field.len() == len && field.bytes().all(|b| b.is_ascii_digit()))
            .then(|| field.parse::<u64>().ok())
            .flatten()
    };
    if zone != "GMT" || parts.next().is_some() {
        return None;
    }
    let month = u64::try_from(MONTHS.iter().position(|name| *name == month)?).ok()? + 1;
    let (day, year) = (digits(day, 2)?, digits(year, 4)?);
    let mut clock = time.split(':').map(|field| digits(field, 2));
    let (hour, minute, second) = (clock.next()??, clock.next()??, clock.next()??);
    let in_range = (1..=31).contains(&day) && hour < 24 && minute < 60 && second <= 60;
    if clock.next().is_some() || !in_range || year < 1970 {
        return None;
    }
    // Days from 1970-01-01 to the date, by the civil calendar.
    let (y, m) = if month <= 2 {
        (year.checked_sub(1)?, month + 9)
    } else {
        (year, month - 3)
    };
    let era = y / 400;
    let of_era = y - era * 400;
    let of_year = (153 * m + 2) / 5 + day - 1;
    let of_cycle = of_era * 365 + of_era / 4 - of_era / 100 + of_year;
    let days = (era * 146_097 + of_cycle).checked_sub(719_468)?;
    days.checked_mul(86_400)?
        .checked_add(hour * 3600 + minute * 60 + second)
}

/// One page as gh 2.104.0 printed it with `--include` on 2026-11-18, with the headers given.
#[cfg(test)]
pub fn page(status: &str, headers: &[&str], filtered: &str) -> String {
    let mut text = format!("HTTP/2.0 {status}\n");
    for header in headers {
        text.push_str(header);
        text.push_str("\r\n");
    }
    text.push_str("\r\n");
    if !filtered.is_empty() {
        text.push_str(filtered);
        text.push('\n');
    }
    // gh ends each page with an empty line.
    text.push('\n');
    text
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn ended(code: i32, stdout: &str, stderr: &str) -> Attempt {
        Attempt::Ended {
            code: Some(code),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.to_owned(),
        }
    }

    /// The time of this machine in the tests: the date of `DATE`.
    const WALL: u64 = 1_795_023_999;
    const DATE: &str = "Date: Wed, 18 Nov 2026 17:46:39 GMT";

    fn read(attempt: &Attempt) -> Answer {
        answer(attempt, WALL)
    }

    /// The literal output of gh 2.104.0 with `--include` for two pages of a list, as `od -c`
    /// showed it on 2026-11-18: the status line ends with `\n`, each header with `\r\n`.
    const LITERAL: &str = "HTTP/2.0 200 OK\nContent-Type: application/json; charset=utf-8\r\nDate: Wed, 18 Nov 2026 17:46:39 GMT\r\nX-Ratelimit-Remaining: 4999\r\n\r\n{\"name\":\"v2\"}\n{\"name\":\"v1\"}\n\nHTTP/2.0 200 OK\nDate: Wed, 18 Nov 2026 17:46:40 GMT\r\n\r\n{\"name\":\"v0\"}\n\n";

    #[test]
    fn the_pages_of_a_paginated_read_give_the_whole_filter_output() {
        let found = read(&ended(0, LITERAL, ""));
        assert_eq!(
            found,
            Answer::Done(
                "{\"name\":\"v2\"}\n{\"name\":\"v1\"}\n\n{\"name\":\"v0\"}\n\n".to_owned()
            )
        );
        let split = split(LITERAL).expect("split");
        assert_eq!(split.pages.len(), 2);
        assert_eq!(
            split.pages[0].headers[2],
            ("x-ratelimit-remaining".to_owned(), "4999".to_owned())
        );
        // An empty list has a page and no value.
        let empty = page("200 OK", &[DATE], "");
        assert_eq!(read(&ended(0, &empty, "")), Answer::Done("\n".to_owned()));
        // HTTP/1.1 and HTTP/2 status lines, with and without a reason, read the same.
        for status in [
            "HTTP/1.1 200 OK",
            "HTTP/2 200",
            "HTTP/1.0 200 OK",
            "HTTP/2.0 200",
        ] {
            let stdout = format!("{status}\n{DATE}\r\n\r\n{{\"name\":\"v0\"}}\n\n");
            assert!(
                matches!(read(&ended(0, &stdout, "")), Answer::Done(_)),
                "{status}"
            );
        }
    }

    #[test]
    fn every_page_of_a_read_must_be_200() {
        let good = page("200 OK", &[DATE], "{\"name\":\"v2\"}");
        for status in ["204 No Content", "206 Partial Content", "201 Created"] {
            let alone = page(status, &[DATE], "");
            let found = read(&ended(0, &alone, ""));
            assert!(matches!(found, Answer::Unusable(_)), "{status}: {found:?}");
            let after = [good.clone(), page(status, &[DATE], "")].concat();
            let found = read(&ended(0, &after, ""));
            assert!(
                matches!(found, Answer::Unusable(_)),
                "after a page, {status}: {found:?}"
            );
        }
        // No page at all is no answer.
        assert!(matches!(read(&ended(0, "", "")), Answer::Unusable(_)));
    }

    #[test]
    fn a_status_line_or_a_header_name_out_of_form_is_not_an_answer() {
        for stdout in [
            "HTTP/garbage 200 OK\n: ignored\r\n\r\n",
            "HTTP/3 200 OK\r\n\r\n",
            "HTTP/1.1 20 OK\r\n\r\n",
            "HTTP/1.1 2000 OK\r\n\r\n",
            "HTTP/1.1 200OK\r\n\r\n",
            "HTTP/1.1 200 OK\n: empty name\r\n\r\n",
            "HTTP/1.1 200 OK\nBad Name: x\r\n\r\n",
            "HTTP/1.1 200 OK\nNo-Colon\r\n\r\n",
            "HTTP/1.1 200 OK\nDate: x\r\n",
            "{\"name\":\"v0\"}\n",
        ] {
            assert_eq!(split(stdout), None, "{stdout:?}");
            let found = read(&ended(0, stdout, ""));
            assert!(
                matches!(found, Answer::Unusable(_)),
                "{stdout:?}: {found:?}"
            );
        }
    }

    #[test]
    fn a_later_page_that_fails_discards_every_page() {
        let first = page("200 OK", &[DATE], "{\"name\":\"v2\"}");
        let failed = [
            first.clone(),
            page("502 Bad Gateway", &[DATE], "{\"message\":\"Server Error\"}"),
        ]
        .concat();
        let found = read(&ended(1, &failed, "gh: Server Error (HTTP 502)\n"));
        assert!(
            matches!(&found, Answer::Again(detail) if detail.contains("HTTP 502")),
            "{found:?}"
        );
        // The request of the next page reached no server: the pages before are not the list.
        let found = read(&ended(1, &first, "error connecting to api.github.com\n"));
        assert!(matches!(found, Answer::Again(_)), "{found:?}");
        let found = read(&ended(1, "", "error connecting to api.github.com\n"));
        assert!(matches!(found, Answer::Again(_)), "{found:?}");
        // The control: the same pages with exit 0 are the list.
        assert!(matches!(read(&ended(0, &first, "")), Answer::Done(_)));
    }

    #[test]
    fn a_5xx_is_read_again_whatever_its_body_holds() {
        // HTTP/1.1 with no reason, and an HTML body with a line that starts with HTTP/.
        let html = "<html>\nHTTP/1.1 503 is all we know\nX-Page: no\r\n\r\n</html>\n";
        for status in [
            "HTTP/1.1 502",
            "HTTP/1.1 503 Service Unavailable",
            "HTTP/2.0 500",
        ] {
            let stdout = format!("{status}\nContent-Type: text/html\r\n{DATE}\r\n\r\n{html}");
            let found = read(&ended(1, &stdout, "gh: HTTP 503\n"));
            assert!(matches!(found, Answer::Again(_)), "{status}: {found:?}");
            // The body of the error stays its body: no second page is read out of it.
            let split = split(&stdout).expect("split");
            assert_eq!(
                (split.pages.len(), split.body.as_str()),
                (1, html),
                "{status}"
            );
        }
        // Output that is not of --include, with a failure, is read again only where stderr names
        // the network.
        let found = read(&ended(1, "garbage\n", "gh: something\n"));
        assert!(matches!(found, Answer::Unusable(_)), "{found:?}");
        let found = read(&ended(1, "garbage\n", "read: connection reset by peer\n"));
        assert!(matches!(found, Answer::Again(_)), "{found:?}");
    }

    #[test]
    fn a_refusal_of_4xx_is_not_tried_again() {
        for (status, code) in [
            ("401 Unauthorized", 401),
            ("403 Forbidden", 403),
            ("404 Not Found", 404),
            ("422 Unprocessable Entity", 422),
        ] {
            let stdout = page(
                status,
                &[DATE, "X-Ratelimit-Remaining: 4000"],
                "{\"message\":\"no\"}",
            );
            let found = read(&ended(1, &stdout, "gh: no\n"));
            assert!(
                matches!(found, Answer::Refused { status, .. } if status == code),
                "{status}: {found:?}"
            );
        }
        let found = read(&Attempt::TimedOut {
            after: Duration::from_secs(60),
        });
        assert!(matches!(found, Answer::Again(_)), "{found:?}");
    }

    #[test]
    fn a_failure_of_gh_itself_stops_at_once() {
        // Not logged in: gh ends with 4 and prints nothing.
        let found = read(&ended(
            4,
            "",
            "To get started with GitHub CLI, please run:  gh auth login\n",
        ));
        assert!(
            matches!(&found, Answer::Unusable(detail) if detail.contains("not logged in")),
            "{found:?}"
        );
        // A filter that fails on a page of 200.
        let first = page("200 OK", &[DATE], "");
        let found = read(&ended(1, &first, "cannot iterate over: null\n"));
        assert!(matches!(found, Answer::Unusable(_)), "{found:?}");
        // A usage error, before any request.
        let found = read(&ended(
            1,
            "",
            "unknown flag: --paginatee\n\nUsage:  gh api <endpoint> [flags]\n",
        ));
        assert!(matches!(found, Answer::Unusable(_)), "{found:?}");
        let found = read(&Attempt::TooLong {
            stream: crate::run::Stream::Stdout,
            limit: 10,
        });
        assert!(matches!(found, Answer::Unusable(_)), "{found:?}");
        // The control: the network, with the same output, is read again.
        let found = read(&ended(
            1,
            &first,
            "Get \"https://api.github.com/x\": read: connection reset by peer\n",
        ));
        assert!(matches!(found, Answer::Again(_)), "{found:?}");
    }

    fn wait(found: Answer) -> Option<u64> {
        match found {
            Answer::Limited { wait, .. } => Some(wait.as_secs()),
            _ => None,
        }
    }

    fn limited(status: &str, headers: &[&str], body: &str) -> Answer {
        read(&ended(1, &page(status, headers, body), "gh: limit\n"))
    }

    #[test]
    fn a_rate_limit_gives_the_wait_that_github_asks_for() {
        // Retry-After wins, also on a 403.
        let found = limited("429 Too Many Requests", &[DATE, "Retry-After: 120"], "{}");
        assert_eq!(wait(found), Some(120));
        let found = limited("403 Forbidden", &[DATE, "Retry-After: 30"], "{}");
        assert_eq!(wait(found), Some(30));
        // A spent primary limit waits until its reset, measured against the date of the answer.
        let reset = "X-Ratelimit-Reset: 1795024299";
        let spent = "X-Ratelimit-Remaining: 0";
        let found = limited("403 Forbidden", &[DATE, spent, reset], "{}");
        assert_eq!(wait(found), Some(300));
        // With no date, against the clock of this machine, and never less than a minute.
        let found = limited("403 Forbidden", &[spent, reset], "{}");
        assert_eq!(wait(found), Some(300));
        let soon = format!("X-Ratelimit-Reset: {}", WALL + 30);
        let found = limited("403 Forbidden", &[spent, &soon], "{}");
        assert_eq!(wait(found), Some(60));
        // A secondary limit with no time waits a minute.
        let body = "{\"message\":\"You have exceeded a secondary rate limit.\"}";
        let found = limited(
            "403 Forbidden",
            &[DATE, "X-Ratelimit-Remaining: 4000"],
            body,
        );
        assert_eq!(wait(found), Some(60));
        let found = limited("429 Too Many Requests", &[DATE], "{}");
        assert_eq!(wait(found), Some(60));
        // The control: a 403 with requests left and no word of a limit is a refusal.
        let found = limited(
            "403 Forbidden",
            &[DATE, "X-Ratelimit-Remaining: 4000", reset],
            "{}",
        );
        assert!(
            matches!(found, Answer::Refused { status: 403, .. }),
            "{found:?}"
        );
    }

    #[test]
    fn a_retry_after_date_is_measured_against_the_date_of_the_answer() {
        let at = |value: &str| format!("Retry-After: {value}");
        let future = at("Wed, 18 Nov 2026 17:51:39 GMT");
        let found = limited("429 Too Many Requests", &[DATE, &future], "{}");
        assert_eq!(wait(found), Some(300));
        // The clock of this machine does not count: the date of the answer does.
        let later = "Date: Wed, 18 Nov 2026 17:49:39 GMT";
        let found = limited("429 Too Many Requests", &[later, &future], "{}");
        assert_eq!(wait(found), Some(120));
        // A date that has passed asks for no wait, and the run waits a second.
        let past = at("Wed, 18 Nov 2026 17:40:00 GMT");
        let found = limited("429 Too Many Requests", &[DATE, &past], "{}");
        assert_eq!(wait(found), Some(1));
        // A malformed value, or a date with no date of the answer, falls to the rules after it.
        for value in ["soon", "-5", "Wed, 18 Nov 2026 17:51:39 UTC", ""] {
            let found = limited("429 Too Many Requests", &[DATE, &at(value)], "{}");
            assert_eq!(wait(found), Some(60), "{value}");
        }
        let found = limited("429 Too Many Requests", &[&future], "{}");
        assert_eq!(wait(found), Some(60));
    }

    #[test]
    fn values_of_the_network_at_their_bounds_never_panic() {
        let found = limited(
            "429 Too Many Requests",
            &[DATE, "Retry-After: 18446744073709551615"],
            "{}",
        );
        assert_eq!(wait(found), Some(u64::MAX));
        let zero = "Date: Sat, 01 Jan 0000 00:00:00 GMT";
        let reset = "X-Ratelimit-Reset: 18446744073709551615";
        let found = limited(
            "403 Forbidden",
            &[zero, "X-Ratelimit-Remaining: 0", reset],
            "{}",
        );
        assert_eq!(wait(found), Some(u64::MAX - WALL));
        assert_eq!(http_date("Sat, 01 Jan 0000 00:00:00 GMT"), None);
        assert_eq!(
            http_date("Fri, 31 Dec 9999 23:59:59 GMT"),
            Some(253_402_300_799)
        );
    }

    #[test]
    fn an_http_date_gives_its_seconds() {
        assert_eq!(http_date("Wed, 18 Nov 2026 17:46:39 GMT"), Some(WALL));
        assert_eq!(http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(
            http_date("Tue, 29 Feb 2028 12:00:00 GMT"),
            Some(1_835_438_400)
        );
        for bad in [
            "Wed, 18 Nov 2026 17:46:39 UTC",
            "Wed, 18 Foo 2026 17:46:39 GMT",
            "Wed, 8 Nov 2026 17:46:39 GMT",
            "Wed, 18 Nov 2026 24:00:00 GMT",
            "Wed, 18 Nov 2026 17:46 GMT",
            "Wed, 18 Nov +026 17:46:39 GMT",
            "Wed, 31 Dec 1969 23:59:59 GMT",
            "",
        ] {
            assert_eq!(http_date(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_write_is_done_on_one_answer_of_2xx() {
        for status in ["201 Created", "204 No Content", "200 OK"] {
            let found = written(&ended(0, &page(status, &[DATE], ""), ""), WALL);
            assert!(matches!(found, Answer::Done(_)), "{status}: {found:?}");
            // The control: a read takes 200 alone.
            let read_found = read(&ended(0, &page(status, &[DATE], ""), ""));
            assert_eq!(
                matches!(read_found, Answer::Done(_)),
                status == "200 OK",
                "{status}"
            );
        }
        let two = [page("200 OK", &[DATE], ""), page("200 OK", &[DATE], "")].concat();
        assert!(matches!(
            written(&ended(0, &two, ""), WALL),
            Answer::Unusable(_)
        ));
        let found = written(&ended(0, &page("302 Found", &[DATE], ""), ""), WALL);
        assert!(matches!(found, Answer::Unusable(_)), "{found:?}");
        let found = written(
            &ended(
                1,
                &page("422 Unprocessable Entity", &[DATE], "{}"),
                "gh: no\n",
            ),
            WALL,
        );
        assert!(
            matches!(found, Answer::Refused { status: 422, .. }),
            "{found:?}"
        );
    }
}
