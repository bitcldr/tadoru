//! The filters of `GET /api/queries` (`docs/10-web-console/06-query-log.md`, "The filters").
//!
//! Each parameter reads into the `Filter` of `state`, or answers a 400 that names what the
//! parameter takes. No text of a request goes further than this: `state` binds each value.

use dns_proto::{Name, Rcode, RecordType};
use state::telemetry::{Filter, MAX_VALUES, NameFilter, NamePart, Policy, Source, Values};

use super::Range;
use crate::problem::Problem;

/// The filter of one request, from its parameters, or the 400 of the first one that does not
/// read.
pub(super) fn filter_of(asked: &Range) -> Result<Filter, Problem> {
    let subtree = switch("subtree", asked.subtree.as_deref())?;
    let name = match (asked.name.as_deref(), subtree) {
        (None, None) => None,
        (None, Some(_)) => {
            return Err(Problem::bad_request(
                "subtree goes with name: it says whether the names under that name match too",
            ));
        }
        (Some(text), subtree) => Some(name_filter(text, subtree.unwrap_or(false))?),
    };
    let name_contains = asked.name_contains.as_deref().map(name_part).transpose()?;
    let client = match asked.client.as_deref().map(str::parse) {
        None => None,
        Some(Ok(address)) => Some(address),
        Some(Err(_)) => return Err(Problem::bad_request("the client has to be an IP address")),
    };
    let sources = Source::ALL.map(Source::label).join(", ");
    let policies = Policy::ALL.map(Policy::label).join(", ");
    Ok(Filter {
        name,
        name_contains,
        client,
        qtype: values("qtype", asked.qtype.as_deref(), qtype, QTYPE_TAKES)?,
        rcode: values("rcode", asked.rcode.as_deref(), rcode, RCODE_TAKES)?,
        failure: switch("failure", asked.failure.as_deref())?,
        source: values(
            "source",
            asked.source.as_deref(),
            Source::from_label,
            &sources,
        )?,
        policy: values(
            "policy",
            asked.policy.as_deref(),
            Policy::from_label,
            &policies,
        )?,
        group: one("group", asked.group.as_deref())?,
        client_name: one("client_name", asked.client_name.as_deref())?,
    })
}

const QTYPE_TAKES: &str =
    "a record type by name, such as AAAA or TYPE65, or by number, from 0 to 65535";
const RCODE_TAKES: &str =
    "a response code by name, such as SERVFAIL or RCODE23, or by number, from 0 to 4095";

/// A name, folded and written as `queries` holds it. The root with `subtree` is refused: it
/// covers every name, so the caller leaves the filter out.
fn name_filter(text: &str, subtree: bool) -> Result<NameFilter, Problem> {
    // The log holds a byte outside ASCII as its escape, such as `\195`, so a name sent in
    // Unicode would match no row. It is refused rather than answered with nothing.
    if !text.is_ascii() {
        return Err(Problem::bad_request(format!(
            "name: {text:?} holds letters outside ASCII. Send the xn-- form of the name, such \
             as xn--mnchen-3ya.de for münchen.de"
        )));
    }
    let Some(name) = Name::from_text(text) else {
        return Err(Problem::bad_request(format!(
            "name: {text:?} is not a domain name. Send one name, such as www.example.com"
        )));
    };
    if !subtree {
        return Ok(NameFilter::exact(&name));
    }
    NameFilter::subtree(&name).ok_or_else(|| {
        Problem::bad_request(
            "name: the root with subtree=true is every name, so leave name and subtree out to \
             read every row",
        )
    })
}

/// Part of a name, as `queries` holds it. Each rule that `NamePart::new` holds is checked here
/// first, in this order, so each one has its own detail: empty, past 255 characters, outside
/// ASCII, then a space or a control character. The length counts characters, as its detail says,
/// and comes before any text is echoed, so a detail echoes 255 characters at most.
fn name_part(text: &str) -> Result<NamePart, Problem> {
    if text.is_empty() {
        return Err(Problem::bad_request(
            "name_contains takes part of a name, such as ads. Leave it out for every row",
        ));
    }
    if text.chars().nth(NamePart::MAX_LEN).is_some() {
        return Err(Problem::bad_request(format!(
            "name_contains takes {} characters at most",
            NamePart::MAX_LEN
        )));
    }
    if !text.is_ascii() {
        return Err(Problem::bad_request(format!(
            "name_contains: {text:?} holds letters outside ASCII. Search the ASCII text that the \
             log shows: an internationalized name holds its xn-- form, such as xn--mnchen-3ya, \
             and a byte outside ASCII holds its escape, such as \\195"
        )));
    }
    NamePart::new(text).ok_or_else(|| {
        Problem::bad_request(format!(
            "name_contains: {text:?} holds a space or a control character. The log writes such \
             a byte as its escape, such as \\032 for a space, so send the escape"
        ))
    })
}

/// One to [`MAX_VALUES`] values, separated by commas, each read by `read`. `None` where the
/// parameter is left out.
fn values<T>(
    parameter: &str,
    text: Option<&str>,
    read: impl Fn(&str) -> Option<T>,
    takes: &str,
) -> Result<Option<Values<T>>, Problem> {
    let Some(text) = text else {
        return Ok(None);
    };
    // One past the cap is enough to refuse, so a long list is not split whole.
    let parts: Vec<&str> = text.split(',').take(MAX_VALUES + 1).collect();
    let read: Vec<T> = parts
        .iter()
        .map(|part| {
            read(part).ok_or_else(|| {
                Problem::bad_request(format!(
                    "{parameter}: {part:?} cannot be read. It takes {takes}, and several \
                     separated by commas"
                ))
            })
        })
        .collect::<Result<_, _>>()?;
    // `split` gives one part at least, so only a list past the cap is refused here.
    Values::new(read).map(Some).ok_or_else(|| {
        Problem::bad_request(format!(
            "{parameter} takes {MAX_VALUES} values at most, separated by commas"
        ))
    })
}

/// A type by name, or by its number in plain decimal digits.
fn qtype(text: &str) -> Option<u16> {
    RecordType::parse(text)
        .map(RecordType::value)
        .or_else(|| number(text))
}

/// A code by name, or by its number up to [`Rcode::MAX`].
fn rcode(text: &str) -> Option<u16> {
    Rcode::parse(text)
        .or_else(|| number(text).and_then(Rcode::new))
        .map(Rcode::value)
}

/// A number in decimal digits alone, since `u16::from_str` takes a leading `+` too.
fn number(text: &str) -> Option<u16> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// `true` or `false`, and nothing else. `None` where the parameter is left out.
fn switch(parameter: &str, text: Option<&str>) -> Result<Option<bool>, Problem> {
    match text {
        None => Ok(None),
        Some("true") => Ok(Some(true)),
        Some("false") => Ok(Some(false)),
        Some(text) => Err(Problem::bad_request(format!(
            "{parameter}: {text:?} cannot be read. It takes true or false"
        ))),
    }
}

/// One value, which is not empty, as the column holds it. `None` where the parameter is left
/// out.
fn one(parameter: &str, text: Option<&str>) -> Result<Option<String>, Problem> {
    match text {
        Some("") => Err(Problem::bad_request(format!(
            "{parameter} takes one name. Leave it out for every row"
        ))),
        text => Ok(text.map(str::to_string)),
    }
}

/// A word of `source`: where an answer came from.
// The words of the schema. The handler reads the text with `Source::from_label`, and
// `the_closed_words_are_enums_of_the_schema` holds the two lists together.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum QuerySource {
    Cache,
    Stale,
    Synthesized,
    Forwarded,
    Recursed,
    Local,
    Blocked,
}

/// A word of `policy`: whether the blocking policy ran for a query.
// Held to `Policy` as `QuerySource` is to `Source`.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum QueryPolicy {
    Applied,
    Bypassed,
    Disabled,
    GroupOff,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A request with these parameters, as the router reads them.
    fn asked(query: &str) -> Range {
        let uri: axum::http::Uri = format!("/api/queries?{query}").parse().unwrap();
        axum::extract::Query::<Range>::try_from_uri(&uri).unwrap().0
    }

    fn detail(query: &str) -> String {
        let problem = filter_of(&asked(query)).unwrap_err();
        assert_eq!(problem.status, 400, "{query}");
        assert_eq!(problem.kind, "/problems/bad-request", "{query}");
        problem.detail
    }

    #[test]
    fn no_parameter_asks_nothing() {
        assert_eq!(filter_of(&asked("")).unwrap(), Filter::default());
    }

    #[test]
    fn each_filter_reads_its_values() {
        let filter = filter_of(&asked(
            "name=WWW.Example.COM&qtype=AAAA,1,type65&rcode=SERVFAIL,refused,23,RCODE3\
             &failure=true&source=cache,blocked&policy=group-off&group=kids\
             &client_name=kids-tablet&client=192.0.2.7",
        ))
        .unwrap();
        let name = Name::from_text("www.example.com.").unwrap();
        assert_eq!(filter.name, Some(NameFilter::exact(&name)));
        assert_eq!(filter.qtype, Values::new(vec![28, 1, 65]));
        assert_eq!(filter.rcode, Values::new(vec![2, 5, 23, 3]));
        assert_eq!(filter.failure, Some(true));
        assert_eq!(
            filter.source,
            Values::new(vec![Source::Cache, Source::Blocked])
        );
        assert_eq!(filter.policy, Values::new(vec![Policy::GroupOff]));
        assert_eq!(filter.group.as_deref(), Some("kids"));
        assert_eq!(filter.client_name.as_deref(), Some("kids-tablet"));
        assert_eq!(filter.client, Some([192, 0, 2, 7].into()));

        assert_eq!(filter.name_contains, None);
        let filter = filter_of(&asked("name_contains=AdS")).unwrap();
        assert_eq!(filter.name_contains, NamePart::new("ads"));
        assert_eq!(filter.name, None);
        // With `name` and `subtree`, each filter is set, and both apply.
        let filter =
            filter_of(&asked("name=example.com&subtree=true&name_contains=_DM%25")).unwrap();
        assert_eq!(
            filter.name,
            NameFilter::subtree(&Name::from_text("example.com").unwrap())
        );
        assert_eq!(filter.name_contains, NamePart::new("_dm%"));

        let filter = filter_of(&asked("name=Example.com&subtree=true&failure=false")).unwrap();
        assert_eq!(
            filter.name,
            NameFilter::subtree(&Name::from_text("example.com").unwrap())
        );
        assert_eq!(filter.failure, Some(false));
        let filter = filter_of(&asked("name=example.com&subtree=false")).unwrap();
        assert_eq!(
            filter.name,
            Some(NameFilter::exact(&Name::from_text("example.com").unwrap()))
        );
        // The highest code and the highest type read.
        let filter = filter_of(&asked("rcode=4095&qtype=65535")).unwrap();
        assert_eq!(filter.rcode, Values::new(vec![4095]));
        assert_eq!(filter.qtype, Values::new(vec![65535]));
    }

    /// Sixteen values read, and seventeen are refused by name.
    #[test]
    fn a_filter_takes_sixteen_values_at_most() {
        let sixteen = vec!["1"; MAX_VALUES].join(",");
        let filter = filter_of(&asked(&format!("rcode={sixteen}"))).unwrap();
        assert_eq!(filter.rcode, Values::new(vec![1; MAX_VALUES]));
        let seventeen = vec!["cache"; MAX_VALUES + 1].join(",");
        assert!(detail(&format!("source={seventeen}")).contains("16 values at most"));
    }

    /// Each value that does not read is refused, and the problem names what the filter takes.
    #[test]
    fn a_value_that_does_not_read_names_what_the_filter_takes() {
        let refused = detail("source=cached");
        assert!(refused.contains("\"cached\""), "{refused}");
        assert!(
            refused.contains("cache, stale, synthesized, forwarded, recursed, local, blocked"),
            "{refused}"
        );
        let refused = detail("policy=off");
        assert!(
            refused.contains("applied, bypassed, disabled, group-off"),
            "{refused}"
        );
        for query in [
            "rcode=4096",
            "rcode=RCODE4096",
            "rcode=%2B1",
            "rcode=-1",
            "rcode=",
            "rcode=SERVFAIL,",
            "rcode=SERVFAIL,,REFUSED",
            "rcode=SERV%20FAIL",
            "qtype=65536",
            "qtype=TYPE65536",
            "qtype=AAAAA",
            "qtype=%2B28",
            "source=Cache",
            "source=",
            "policy=group_off",
        ] {
            let refused = detail(query);
            assert!(
                refused.contains("cannot be read. It takes"),
                "{query}: {refused}"
            );
        }
        for query in [
            "failure=yes",
            "failure=1",
            "failure=",
            "subtree=TRUE&name=a.b",
        ] {
            assert!(detail(query).contains("true or false"), "{query}");
        }
        assert!(detail("name=").contains("not a domain name"));
        assert!(detail("name=a..b").contains("not a domain name"));
        // A name in Unicode is refused and asks for its `xn--` form. Its escape is ASCII, and
        // reads as the column holds it.
        assert!(detail("name=m%C3%BCnchen.de").contains("xn-- form"));
        assert!(detail("name=m%C3%BCnchen.de&subtree=true").contains("xn-- form"));
        let filter = filter_of(&asked("name=xn--mnchen-3ya.de")).unwrap();
        assert_eq!(
            filter.name,
            Some(NameFilter::exact(
                &Name::from_text("xn--mnchen-3ya.de").unwrap()
            ))
        );
        assert!(filter_of(&asked("name=m%5C195%5C188nchen.de")).is_ok());
        assert!(detail("group=").contains("group takes one name"));
        assert!(detail("client_name=").contains("client_name takes one name"));
        assert!(detail("client=not-an-address").contains("IP address"));
    }

    /// `subtree` without `name` is refused, and so is the root with `subtree`.
    #[test]
    fn subtree_needs_a_name_under_the_root() {
        assert!(detail("subtree=true").contains("subtree goes with name"));
        assert!(detail("subtree=false").contains("subtree goes with name"));
        assert!(detail("name=.&subtree=true").contains("the root with subtree=true"));
        // The root alone is one name, and reads.
        let filter = filter_of(&asked("name=.")).unwrap();
        assert_eq!(filter.name, Some(NameFilter::exact(&Name::root())));
    }

    /// `name_contains` takes 1 to 255 characters from `!` to `~`, folded, and each other text is
    /// refused with the detail of its first rule, in the order of `name_part`: empty, too long,
    /// outside ASCII, then a space or a control character.
    #[test]
    fn name_contains_takes_part_of_a_name() {
        let read = |query: &str| filter_of(&asked(query)).unwrap().name_contains;
        assert_eq!(read("name_contains=%25"), NamePart::new("%"));
        assert_eq!(read("name_contains=_"), NamePart::new("_"));
        assert_eq!(read("name_contains=%5C195"), NamePart::new("\\195"));
        assert_eq!(read("name_contains=."), NamePart::new("."));
        let most = "a".repeat(255);
        assert_eq!(read(&format!("name_contains={most}")), NamePart::new(&most));

        assert!(detail("name_contains=").contains("takes part of a name"));
        let long = detail(&format!("name_contains={}", "a".repeat(256)));
        assert_eq!(long, "name_contains takes 255 characters at most");
        // A name that the log can show is longer than 255 characters where it holds escapes,
        // and the rule of the search refuses it: 63 bytes of `\000` in one label.
        let escaped = format!("{}.example.", "\\000".repeat(63));
        assert!(Name::from_text(&escaped).is_some());
        let refused = detail(&format!("name_contains={}", escaped.replace('\\', "%5C")));
        assert_eq!(refused, "name_contains takes 255 characters at most");
        let unicode = detail("name_contains=m%C3%BCnchen");
        assert!(
            unicode.contains("\"münchen\" holds letters outside ASCII"),
            "{unicode}"
        );
        assert!(unicode.contains("xn--mnchen-3ya"), "{unicode}");
        assert!(unicode.contains("\\195"), "{unicode}");
        for query in [
            "name_contains=a%20b",
            "name_contains=%09",
            "name_contains=%00",
            "name_contains=a%7F",
        ] {
            assert!(
                detail(query).contains("holds a space or a control character"),
                "{query}"
            );
        }
        // The order of the rules: the length first, then the letters, then the spaces.
        let first = detail(&format!("name_contains={}%C3%BC", "a".repeat(255)));
        assert_eq!(first, "name_contains takes 255 characters at most");
        assert!(detail("name_contains=%C3%BC%20").contains("outside ASCII"));
        // The length counts characters: 130 letters of two bytes each are 260 bytes but 130
        // characters, so they get the advice of ASCII, and 256 letters of one byte the length.
        let wide = detail(&format!("name_contains={}", "%C3%BC".repeat(130)));
        assert!(wide.contains("holds letters outside ASCII"), "{wide}");
        let wide = detail(&format!("name_contains={}", "%C3%BC".repeat(256)));
        assert_eq!(wide, "name_contains takes 255 characters at most");
        // `subtree` is a mode of `name`, and `name_contains` is not one.
        assert!(detail("subtree=true&name_contains=a").contains("subtree goes with name"));
    }

    /// Every one byte, and texts of every length about the cap, read or are refused by one rule
    /// written here apart from the code: 1 to 255 bytes, each from `!` to `~`. The filter holds
    /// the text in lower case.
    #[test]
    fn name_contains_reads_by_its_rule_alone() {
        let rule = |text: &str| {
            (1..=255).contains(&text.len())
                && text.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
        };
        let mut texts: Vec<String> = (0..=255_u8)
            .map(|byte| char::from(byte).to_string())
            .collect();
        for len in [0, 1, 2, 254, 255, 256, 300] {
            texts.push("Z".repeat(len));
        }
        texts.push("ab cd".to_string());
        for text in texts {
            let mut asked = asked("");
            asked.name_contains = Some(text.clone());
            match filter_of(&asked) {
                Ok(filter) => {
                    assert!(rule(&text), "{text:?} read");
                    let folded = text.to_ascii_lowercase();
                    assert_eq!(filter.name_contains, NamePart::new(&folded), "{text:?}");
                    assert!(filter.name_contains.is_some(), "{text:?}");
                    assert_eq!(
                        filter,
                        Filter {
                            name_contains: filter.name_contains.clone(),
                            ..Filter::default()
                        }
                    );
                }
                Err(problem) => {
                    assert!(!rule(&text), "{text:?} was refused: {}", problem.detail);
                    assert_eq!(problem.status, 400);
                }
            }
        }
    }

    /// The words of each schema are the labels of `state`, in the same order.
    #[test]
    fn the_closed_words_are_enums_of_the_schema() {
        use utoipa::PartialSchema as _;
        let words = |schema| serde_json::to_value(schema).unwrap()["enum"].clone();
        assert_eq!(
            words(QuerySource::schema()),
            serde_json::json!(Source::ALL.map(Source::label))
        );
        assert_eq!(
            words(QueryPolicy::schema()),
            serde_json::json!(Policy::ALL.map(Policy::label))
        );
    }

    /// Any text in any filter reads or answers a 400, and never panics. The text is made of
    /// pieces of good values and of pieces that no value holds, seeded so a failure repeats.
    #[test]
    fn any_text_reads_or_is_refused() {
        const PIECES: [&str; 17] = [
            ",",
            ".",
            "\\.",
            "SERVFAIL",
            "rcode",
            "TYPE",
            "RCODE",
            "4095",
            "65536",
            "-",
            "+",
            "group-off",
            "é",
            "\u{1f600}",
            " ",
            "%",
            "_",
        ];
        const PARAMETERS: [&str; 10] = [
            "name",
            "name_contains",
            "qtype",
            "rcode",
            "failure",
            "source",
            "policy",
            "group",
            "client_name",
            "client",
        ];
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = |bound: usize| {
            // xorshift64*, as the property test of the cursor uses.
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            usize::try_from(state.wrapping_mul(0x2545_f491_4f6c_dd1d) % bound as u64).unwrap()
        };
        let mut read = 0;
        for _ in 0..4096 {
            let pieces = next(40);
            let text: String = (0..pieces).map(|_| PIECES[next(PIECES.len())]).collect();
            let mut asked = asked("");
            let parameter = PARAMETERS[next(PARAMETERS.len())];
            let field = match parameter {
                "name" => &mut asked.name,
                "name_contains" => &mut asked.name_contains,
                "qtype" => &mut asked.qtype,
                "rcode" => &mut asked.rcode,
                "failure" => &mut asked.failure,
                "source" => &mut asked.source,
                "policy" => &mut asked.policy,
                "group" => &mut asked.group,
                "client_name" => &mut asked.client_name,
                _ => &mut asked.client,
            };
            *field = Some(text.clone());
            match filter_of(&asked) {
                Ok(_) => read += 1,
                Err(problem) => assert_eq!(problem.status, 400, "{parameter}={text:?}"),
            }
        }
        // Some texts read, so the arms that read one run too.
        assert!(read > 0);
    }
}
