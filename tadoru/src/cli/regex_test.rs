//! `tadoru regex-test`: which names a pattern blocks, alone or in the rules that run.

use super::{PathBuf, Roots};

/// Say what one pattern does to the names after it, reading no file.
///
/// The pattern becomes a real rule and the names go through the real matcher. So a pattern this
/// refuses is a pattern `blocking.toml` refuses, and a name this matches is a name the same rule
/// matches in the server. Whether the query loses the name is a longer question, because a list,
/// an allow rule, the kill switch and a `bypass` client all speak as well. A test that compared
/// the two texts itself answers about this function rather than about the server.
pub fn regex_pattern(words: &[String], qtype: &str, invert: bool) -> std::process::ExitCode {
    reported(one_pattern(words, qtype, invert))
}

/// Say what the pattern rules of the running revision do to these names, group by group.
///
/// Read-only, and it takes no lock. It reads the pointer and the generation directory the way
/// `show` does, so it answers while the server runs and it changes nothing in a state root this
/// process has no business writing to.
pub fn regex_running(roots: &Roots, words: &[String], qtype: &str) -> std::process::ExitCode {
    reported(running_patterns(roots, words, qtype))
}

/// Print the report, or the refusal, and say which of the two it was.
///
/// The two forms build their whole report before anything prints it, so a test reads what an
/// operator reads. A version that printed as it went could only be tested by what it refused,
/// which is the half of this command that matters least.
fn reported(report: Result<String, String>) -> std::process::ExitCode {
    match report {
        Ok(text) => {
            print!("{text}");
            std::process::ExitCode::SUCCESS
        }
        Err(problem) => {
            eprintln!("tadoru regex-test: {problem}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn one_pattern(words: &[String], qtype: &str, invert: bool) -> Result<String, String> {
    let qtype = qtype_of(qtype)?;
    let Some((pattern, names)) = words.split_first() else {
        return Err(String::from(
            "takes a pattern and then the names to test it against",
        ));
    };
    if names.is_empty() {
        return Err(format!(
            "names the pattern {pattern} and no name to test it against. Write the names after \
             it, or ask the running configuration with --running"
        ));
    }

    let mut rule = blocklist::RegexRule::new(0, pattern.clone(), blocklist::Action::Block);
    rule.invert = invert;
    // The rule's own check first, because it names the pattern and the limit it passed. The
    // compile below says only that a program would not build.
    rule.check()
        .map_err(|problem| format!("{pattern} is not a rule this server can use: {problem}"))?;
    let group = tadoru_core::GroupName::default_group();
    let refuse = |problem: blocklist::BlocklistError| {
        format!("{pattern} is not a rule this server can use: {problem}")
    };
    // A program of one pattern, which is what a revision holding this one rule would build.
    let programs =
        std::sync::Arc::new(blocklist::Programs::compile([rule.pattern.as_str()]).map_err(refuse)?);
    let block = std::sync::Arc::new(
        blocklist::Patterns::of(
            [std::sync::Arc::new(rule)],
            blocklist::Action::Block,
            &group,
            &programs,
        )
        .map_err(refuse)?,
    );
    // The same pair a group of a revision holds, with nothing in the allow half. `search` below
    // is then the call the query path makes.
    let held =
        blocklist::GroupPatterns::new(programs, Default::default(), block).map_err(refuse)?;

    let kind = match invert {
        true => "an inverted block rule",
        false => "a block rule",
    };
    let mut report = format!("{pattern} as {kind} for query type {qtype}\n");
    for name in names {
        let text = escaped_name(name)?;
        let answer = match held.search(&text).block(qtype).is_some() {
            true => "blocked",
            false => "not blocked",
        };
        report.push_str(&format!("  {name}: {answer}\n"));
    }
    Ok(report)
}

fn running_patterns(roots: &Roots, words: &[String], qtype: &str) -> Result<String, String> {
    let qtype = qtype_of(qtype)?;
    if words.is_empty() {
        return Err(String::from("takes the names to ask about"));
    }

    let generations = config::Generations::new(&roots.state.path);
    let revision = generations
        .current()
        .map_err(|error| error.to_string())?
        .ok_or("there is no configuration yet: nothing has been adopted")?;
    let files = generations
        .files(revision)
        .map_err(|error| error.to_string())?;
    // A file a revision does not hold is a file nobody wrote, which is no rules and the default
    // group. Both files are optional, and this is the same answer the readers give for one that
    // is not on disk.
    let text = |name: &str| {
        files
            .get(&PathBuf::from(name))
            .map(|(contents, _)| String::from_utf8_lossy(contents).into_owned())
    };
    // The path under the config root rather than the bare file name. A `path` source is resolved
    // against the parent of the file it was named in, so a bare name points that at the current
    // directory. Found by review.
    let blocking = match text(settings::blocking::FILE) {
        Some(text) => {
            settings::Blocking::from_text(&text, &roots.config.path.join(settings::blocking::FILE))
                .map_err(|error| error.to_string())?
        }
        None => settings::Blocking::default(),
    };
    let clients = match text(settings::clients::FILE) {
        Some(text) => {
            settings::clients::from_text(&text, &roots.config.path.join(settings::clients::FILE))
                .map_err(|error| error.to_string())?
        }
        None => settings::clients::Checked::default(),
    };
    // The same builder the validator runs, so the sets here are the sets the server holds. The
    // config root is the argument it names a refusal with, and nothing under it is read.
    let per_group = settings::patterns::compile(&roots.config.path, &blocking, &clients)
        .map_err(|error| error.to_string())?;

    // The second line is said once, because the lines below are about the pattern rules and a
    // reader who takes them for the whole decision reads them wrong. A name list can block a
    // name no pattern matches, and a name a list blocked keeps the list's answer rather than the
    // rule's. Review found the first version claiming the rule's answer for that case.
    let mut report = format!(
        "revision {revision}, query type {qtype}\nthis reads the pattern rules only, and a name \
         list can block or allow a name on its own\n"
    );
    for name in words {
        let text = escaped_name(name)?;
        report.push_str(&format!("{name}\n"));
        // The group list rather than the compiled map, because a group carries two things the
        // answer needs: whether it tests anything at all, and what its blocked answer is.
        // `compile` writes one entry per group of this same revision, so a name it does not hold
        // is a wiring error in this server rather than a configuration somebody wrote.
        for group in clients.groups() {
            let Some(held) = per_group.get(&group.name) else {
                report.push_str(&format!(
                    "  {}: this build compiled no pattern rules for the group\n",
                    group.name
                ));
                continue;
            };
            // A group with `blocking = false` tests nothing, so a rule that matches here is a
            // rule the query path never reaches. Saying which rule would have matched is a lie
            // about what the server does. Found by review.
            if !group.blocking {
                report.push_str(&format!(
                    "  {}: nothing is tested, because the group sets blocking = false\n",
                    group.name
                ));
                continue;
            }
            // One search of the group's program, read by both halves, the same as the query path
            // does it.
            let searched = held.search(&text);
            // The allow half first, because that is the order the query path asks in: an allow
            // pattern is the last chance to cancel a block, and a block pattern cannot beat it.
            let answer = if let Some(rule) = searched.allow(qtype) {
                format!("allow rule {} matches", rule.pattern)
            } else if let Some(rule) = searched.block(qtype) {
                // "matches, and its answer is", rather than "blocked, and the server answers
                // with". A name a list blocked already answers from that list, and the pattern
                // below only matched. Both versions before this one said more than that. Found
                // by review, twice.
                format!(
                    "block rule {} matches, and its answer is {}",
                    rule.pattern,
                    answer_for(rule, group, &blocking, qtype)
                )
            } else {
                String::from("no pattern rule matches")
            };
            report.push_str(&format!("  {}: {answer}\n", group.name));
        }
    }
    Ok(report)
}

/// What this rule answers for this group and this query type.
///
/// This rule rather than this server. The caller reaches here with a pattern that matched, and a
/// name a list blocked first never reaches the pattern at all. So this is the answer of the rule
/// it is given, and the report says so in those words.
///
/// The query type is here because the answer depends on it. A mode carries an address per family,
/// and a question for the other family gets an empty answer rather than that address. A transfer
/// is decided before the rules, whatever the mode says, and `block_report` answers a TXT question
/// ahead of the mode.
/// A version of this that read the mode alone reported an address for every type, which review
/// found.
///
/// It repeats the order of `pipeline`, which is the only place that builds the answer for real.
/// Two copies of one order can differ, so a change there needs a change here. The alternative,
/// asking `pipeline` for a synthesized message, needs a `Question` and a `Hit` that no offline
/// command holds.
fn answer_for(
    rule: &blocklist::RegexRule,
    group: &settings::clients::GroupConfig,
    blocking: &settings::Blocking,
    qtype: blocklist::RecordType,
) -> String {
    use blocklist::RecordType;

    if matches!(qtype, RecordType::AXFR | RecordType::IXFR) {
        return String::from(
            "the decision of a zone transfer, which comes before the blocking rules: the zone where \
             its transfer rules allow the client, and a refusal where they do not",
        );
    }
    if blocking.block_report() && qtype == RecordType::TXT {
        return String::from("a TXT record explaining the block, because block_report is on");
    }
    // Rule, then group, then global. The rule's own `mode` is the override, and a group that
    // names none takes what `blocking.toml` says.
    let answer = rule
        .mode
        .or(group.blocked)
        .unwrap_or_else(|| blocking.blocked());
    if answer == tadoru_core::Blocked::NxDomain {
        return String::from("NXDOMAIN");
    }
    // The addresses per family, the way `pipeline` reads the mode. `Blocked::v4` is not this:
    // `zero` answers the null address and reports no address of its own.
    let (four, six) = match answer {
        tadoru_core::Blocked::Zero => (
            Some(std::net::Ipv4Addr::UNSPECIFIED.to_string()),
            Some(std::net::Ipv6Addr::UNSPECIFIED.to_string()),
        ),
        tadoru_core::Blocked::NoData | tadoru_core::Blocked::NxDomain => (None, None),
        tadoru_core::Blocked::V4(four) => (Some(four.to_string()), None),
        tadoru_core::Blocked::V6(six) => (None, Some(six.to_string())),
        tadoru_core::Blocked::Both(four, six) => (Some(four.to_string()), Some(six.to_string())),
    };
    let empty = String::from("an empty answer, which is NOERROR and no records");
    match qtype {
        RecordType::A => four.map_or(empty, |four| format!("the address {four}")),
        RecordType::AAAA => six.map_or(empty, |six| format!("the address {six}")),
        RecordType::ANY => match (four, six) {
            (Some(four), Some(six)) => format!("the addresses {four} and {six}"),
            (Some(four), None) => format!("the address {four}"),
            (None, Some(six)) => format!("the address {six}"),
            (None, None) => empty,
        },
        // Every other type gets an empty answer, whatever addresses the mode carries.
        _ => empty,
    }
}

/// One name as the matcher reads it: parsed, then escaped.
///
/// The escaped form rather than the text somebody typed, because that is what a pattern is
/// tested against. A caller cannot pass the other one, because the escaping is a type
/// (`blocklist::EscapedText`).
fn escaped_name(name: &str) -> Result<blocklist::EscapedText, String> {
    let held = blocklist::Name::new(name.as_bytes())
        .map_err(|problem| format!("{name} is not a name: {problem}"))?;
    Ok(blocklist::escaped_text_of(held.encoded()))
}

/// One query type, by word or by number.
fn qtype_of(word: &str) -> Result<blocklist::RecordType, String> {
    blocklist::RecordType::parse(word).ok_or_else(|| {
        format!(
            "{word} is not a query type this build names. Write a type such as A or AAAA, or the \
             number form such as TYPE18"
        )
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
#[path = "tests/regex_test.rs"]
mod tests;
