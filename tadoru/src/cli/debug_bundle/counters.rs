//! `counters.txt`: the metrics that have a row, in the text form of Prometheus, with stand-ins in the
//! labels that name something.

use std::fmt::Write as _;

use settings::shareable::StandIns;

mod rows;
mod words;

use super::health::day_of;
use rows::{DAYS, HISTOGRAMS, Label, METRICS, SUMMARIES, Shows};
use words::WORDS;

/// The most bytes of the file.
const BYTES: usize = 1024 * 1024;

/// The metrics as they go out.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Counters {
    pub(super) text: String,
    /// The lines that did not fit.
    pub(super) left_out: usize,
}

/// The lines of `text` that have a row. A comment at the end counts the samples that have none.
pub(super) fn shared(text: &str, stand_ins: &mut StandIns) -> Counters {
    let mut shown = Counters {
        text: String::new(),
        left_out: 0,
    };
    let mut unlisted = 0_usize;
    for line in text.lines().filter(|line| !line.is_empty()) {
        let line = match line.strip_prefix('#') {
            Some(comment) => match type_of(comment) {
                Some(line) => line,
                // The help of a metric is in the manual, and it is free text here.
                None => continue,
            },
            None => match sample(line, stand_ins) {
                Some(line) => line,
                None => {
                    unlisted += 1;
                    continue;
                }
            },
        };
        // The last line below fits in the room that this leaves.
        if shown.left_out > 0 || shown.text.len() + line.len() + 64 > BYTES {
            shown.left_out += 1;
            continue;
        }
        shown.text.push_str(&line);
        shown.text.push('\n');
    }
    if unlisted > 0 {
        let _ = writeln!(shown.text, "# samples with no row: {unlisted}");
    }
    shown
}

/// The name of a metric, the end of the name of its sample, and its labels.
type Found = (&'static str, &'static str, &'static [Label]);

/// The row of the metric `name`, where the name of a sample can end in the part of a histogram or of
/// a summary.
fn row_of(name: &str) -> Option<Found> {
    ["", "_bucket", "_sum", "_count"]
        .into_iter()
        .find_map(|end| {
            let base = name.strip_suffix(end)?;
            let (metric, labels) = METRICS.iter().find(|(metric, _)| *metric == base)?;
            let has = match end {
                "" => true,
                "_bucket" => HISTOGRAMS.contains(metric),
                _ => HISTOGRAMS.contains(metric) || SUMMARIES.contains(metric),
            };
            has.then_some((*metric, end, *labels))
        })
}

/// The comment `TYPE` of a metric with a row.
fn type_of(comment: &str) -> Option<String> {
    let mut words = comment.split_ascii_whitespace();
    if words.next() != Some("TYPE") {
        return None;
    }
    let (metric, end, _) = row_of(words.next()?)?;
    let given = words.next()?;
    let kind = ["counter", "gauge", "histogram", "summary"]
        .into_iter()
        .find(|kind| *kind == given)?;
    end.is_empty().then(|| format!("# TYPE {metric} {kind}"))
}

/// One sample, or `None` where its metric has no row or the line does not read.
fn sample(line: &str, stand_ins: &mut StandIns) -> Option<String> {
    let name = line.split(['{', ' ']).next()?;
    let (metric, end, rows) = row_of(name)?;
    let rest = &line[name.len()..];
    let (labels, value) = match rest.strip_prefix('{') {
        Some(rest) => labels_of(rest)?,
        None => (Vec::new(), rest),
    };
    // A count is a whole number of 64 bits. Another text is no count, and rounding it makes a wrong one.
    let counts = metric.ends_with("_total") || ["_bucket", "_count"].contains(&end);
    let mut value = match counts {
        true => value.trim().parse::<u64>().ok()?.to_string(),
        false => number(value.trim())?,
    };
    if DAYS.contains(&metric) {
        value = day_of(value.parse().ok()?).to_string();
    }
    let mut shown = Vec::with_capacity(labels.len());
    let mut unlisted = 0_usize;
    for (name, text) in &labels {
        // The edge of a bucket is on each histogram.
        let row = match *name {
            "le" if end == "_bucket" => Some(("le", Shows::Share)),
            name => rows.iter().copied().find(|(key, _)| *key == name),
        };
        match row {
            Some((key, shows)) => {
                shown.push(format!("{key}=\"{}\"", label(shows, text, stand_ins)))
            }
            None => unlisted += 1,
        }
    }
    if unlisted > 0 {
        shown.push(format!("unlisted=\"{unlisted}\""));
    }
    Some(match shown.is_empty() {
        true => format!("{metric}{end} {value}"),
        false => format!("{metric}{end}{{{}}} {value}", shown.join(",")),
    })
}

/// The labels of a sample, each with its text, and what follows the bracket.
type Labels<'a> = (Vec<(&'a str, String)>, &'a str);

/// The labels in `rest`, which starts behind `{`.
fn labels_of(mut rest: &str) -> Option<Labels<'_>> {
    let mut labels = Vec::new();
    loop {
        if let Some(value) = rest.strip_prefix('}') {
            return Some((labels, value));
        }
        let (key, quoted) = rest.split_once("=\"")?;
        let mut text = String::new();
        let mut letters = quoted.char_indices();
        let end = loop {
            match letters.next()? {
                (at, '"') => break at,
                (_, '\\') => text.push(match letters.next()?.1 {
                    'n' => '\n',
                    letter => letter,
                }),
                (_, letter) => text.push(letter),
            }
        };
        labels.push((key, text));
        rest = &quoted[end + 1..];
        rest = rest.strip_prefix(',').unwrap_or(rest);
    }
}

fn label(shows: Shows, text: &str, stand_ins: &mut StandIns) -> String {
    match shows {
        // The word of this program and not the text of the server.
        Shows::Word => String::from(WORDS.binary_search(&text).map_or("other", |at| WORDS[at])),
        Shows::Number => text
            .parse::<u16>()
            .map_or_else(|_| String::from("other"), |number| number.to_string()),
        Shows::Share => number(text).unwrap_or_else(|| String::from("other")),
        Shows::Named(named) => stand_ins.shown(named, text),
        Shows::WordOr(words, named) => match words.iter().find(|word| **word == text) {
            Some(word) => String::from(*word),
            None => stand_ins.shown(named, text),
        },
    }
}

/// The number of `text`, written again, so no digits of the server go out that the number lacks.
fn number(text: &str) -> Option<String> {
    if let Ok(whole) = text.parse::<u64>() {
        return Some(whole.to_string());
    }
    let number: f64 = text.parse().ok()?;
    match number {
        // Digits past the largest number are no infinity.
        _ if number.is_infinite() && text.contains(|c: char| c.is_ascii_digit()) => None,
        f64::INFINITY => Some(String::from("+Inf")),
        f64::NEG_INFINITY => Some(String::from("-Inf")),
        _ => Some(number.to_string()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
