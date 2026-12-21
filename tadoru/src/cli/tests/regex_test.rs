//! Tests of `tadoru regex-test`.
#![cfg_attr(not(debug_assertions), allow(dead_code, unused_imports))]

use super::*;
use crate::cli::tests::{adopted, submitted, words};
use crate::cli::*;
use config::{Decided, Source};

/// A pattern on the command line says which of the names it blocks.
#[test]
fn a_pattern_says_which_names_it_blocks() {
    let words = words(&[
        r"^ad[sx]?[0-9]*\.",
        "ads.example.com",
        "adx3.example.com",
        "img.example.com",
    ]);
    let report = one_pattern(&words, "A", false).unwrap();
    assert!(
        report.contains("as a block rule for query type A"),
        "{report}"
    );
    assert!(report.contains("  ads.example.com: blocked\n"), "{report}");
    assert!(report.contains("  adx3.example.com: blocked\n"), "{report}");
    assert!(
        report.contains("  img.example.com: not blocked\n"),
        "{report}"
    );
}

/// An inverted rule blocks the names the pattern misses, which is the hazard this command
/// exists to show.
#[test]
fn an_inverted_pattern_blocks_what_it_does_not_match() {
    let words = words(&[r"^school\.", "school.example.com", "ads.example.com"]);
    let report = one_pattern(&words, "A", true).unwrap();
    assert!(report.contains("an inverted block rule"), "{report}");
    assert!(
        report.contains("  school.example.com: not blocked\n"),
        "{report}"
    );
    assert!(report.contains("  ads.example.com: blocked\n"), "{report}");
}

/// A pattern the engine cannot read is refused with the pattern in the message.
#[test]
fn a_pattern_that_does_not_compile_is_refused() {
    let words = words(&[r"^ad[sx", "ads.example.com"]);
    let said = one_pattern(&words, "A", false).expect_err("an unclosed class");
    assert!(said.contains("^ad[sx"), "{said}");
}

/// A pattern with no name after it says what to write rather than printing nothing.
#[test]
fn a_pattern_with_no_name_says_what_to_write() {
    let words = words(&[r"^ads\."]);
    let said = one_pattern(&words, "A", false).expect_err("no name to test");
    assert!(said.contains("--running"), "{said}");
}

/// A query type is read by word or by number, and an unknown word names the number form.
#[test]
fn a_query_type_is_read_by_word_or_by_number() {
    let words = words(&[r"^ads\.", "ads.example.com"]);
    let report = one_pattern(&words, "type257", false).unwrap();
    assert!(report.contains("query type CAA"), "{report}");

    let said = one_pattern(&words, "AFSDB", false).expect_err("a word this build lacks");
    assert!(said.contains("TYPE18"), "{said}");
}

/// The running form names the rule, the group and what the answer becomes.
#[test]
fn the_running_form_names_the_rule_the_group_and_the_answer() {
    let (_dir, roots) = adopted();
    submitted(
        &roots,
        settings::clients::FILE,
        "[[group]]\nname = \"kids\"\nsources = \"all\"\n",
    );
    submitted(
        &roots,
        settings::blocking::FILE,
        "[[regex]]\npattern = \"^ads\\\\.\"\ngroups = [\"kids\"]\nmode = \
         \"nxdomain\"\n\n[[regex]]\npattern = \"^track\\\\.\"\n",
    );

    let report = running_patterns(&roots, &words(&["ads.example.com"]), "A").unwrap();
    assert!(report.contains("pattern rules only"), "{report}");
    assert!(
        report.contains("  kids: block rule ^ads\\. matches, and its answer is NXDOMAIN\n"),
        "{report}"
    );
    // The rule named one group, so the other group holds it and no other rule matches.
    assert!(
        report.contains("  default: no pattern rule matches\n"),
        "{report}"
    );

    // The rule for every group, and the answer the group decides. `zero` is the default, so
    // an A question answers the null address.
    let report = running_patterns(&roots, &words(&["track.example.com"]), "A").unwrap();
    assert!(
        report.contains(
            "  default: block rule ^track\\. matches, and its answer is the address 0.0.0.0\n"
        ),
        "{report}"
    );
}

/// The whole report of the running form, byte for byte, because that is what an operator reads.
///
/// The other tests here read one line each, which passes a report whose shape nobody would
/// accept. Review asked for one exact read per form.
///
/// Two groups, so the order is pinned as well as the lines. `default` comes first because the
/// report walks the group list, which is the order the ids number them. Reading the compiled
/// map instead would sort the groups by name.
#[test]
fn the_running_report_reads_as_a_whole() {
    let (_dir, roots) = adopted();
    submitted(
        &roots,
        settings::clients::FILE,
        "[[group]]\nname = \"aaa\"\nsources = \"all\"\n",
    );
    submitted(
        &roots,
        settings::blocking::FILE,
        "[[regex]]\npattern = \"^ads\\\\.\"\nmode = \"address\"\nblock_v4 = \"10.0.0.1\"\n",
    );
    let revision = config::Generations::new(&roots.state.path)
        .current()
        .unwrap()
        .unwrap();

    let report =
        running_patterns(&roots, &words(&["ads.example.com", "img.example.com"]), "A").unwrap();
    assert_eq!(
        report,
        format!(
            "revision {revision}, query type A\nthis reads the pattern rules only, and a name \
             list can block or allow a name on its own\nads.example.com\n  default: block \
             rule ^ads\\. matches, and its answer is the address 10.0.0.1\n  aaa: block rule \
             ^ads\\. matches, and its answer is the address 10.0.0.1\nimg.example.com\n  \
             default: no pattern rule matches\n  aaa: no pattern rule matches\n"
        )
    );
}

/// The whole report of the first form, byte for byte.
#[test]
fn the_pattern_report_reads_as_a_whole() {
    let words = words(&[r"^ads\.", "ads.example.com", "img.example.com"]);
    assert_eq!(
        one_pattern(&words, "A", false).unwrap(),
        "^ads\\. as a block rule for query type A\n  ads.example.com: blocked\n  \
         img.example.com: not blocked\n"
    );
}

/// A report exits zero and a refusal exits non-zero, which is what a script reads.
#[test]
fn a_report_and_a_refusal_exit_differently() {
    assert_eq!(
        format!("{:?}", reported(Ok(String::from("a report\n")))),
        format!("{:?}", std::process::ExitCode::SUCCESS)
    );
    assert_eq!(
        format!("{:?}", reported(Err(String::from("a refusal")))),
        format!("{:?}", std::process::ExitCode::FAILURE)
    );
}

/// A rule with one address answers the other family with an empty answer, and the report says
/// so rather than naming that address for every type.
#[test]
fn the_answer_depends_on_the_query_type() {
    let (_dir, roots) = adopted();
    submitted(
        &roots,
        settings::blocking::FILE,
        "block_report = true\n\n[[regex]]\npattern = \"^ads\\\\.\"\nmode = \
         \"address\"\nblock_v4 = \"10.0.0.1\"\n",
    );
    let asked = |qtype: &str| {
        running_patterns(&roots, &words(&["ads.example.com"]), qtype).expect("a report")
    };

    assert!(
        asked("A").contains("the address 10.0.0.1\n"),
        "{}",
        asked("A")
    );
    // The rule carries no IPv6 address, so an AAAA question gets NOERROR and no records.
    assert!(
        asked("AAAA").contains("an empty answer"),
        "{}",
        asked("AAAA")
    );
    assert!(asked("MX").contains("an empty answer"), "{}", asked("MX"));
    // A transfer is decided before the rules, whatever the mode says, and `block_report`
    // answers TXT ahead of the mode.
    assert!(
        asked("AXFR").contains("the decision of a zone transfer, which comes before"),
        "{}",
        asked("AXFR")
    );
    assert!(asked("TXT").contains("a TXT record"), "{}", asked("TXT"));
}

/// A group that turns blocking off tests nothing, so the report names no rule for it.
#[test]
fn a_group_that_tests_nothing_says_so() {
    let (_dir, roots) = adopted();
    submitted(
        &roots,
        settings::clients::FILE,
        "[[group]]\nname = \"open\"\nsources = \"all\"\nblocking = false\n",
    );
    submitted(
        &roots,
        settings::blocking::FILE,
        "[[regex]]\npattern = \"^ads\\\\.\"\n",
    );

    let report = running_patterns(&roots, &words(&["ads.example.com"]), "A").unwrap();
    assert!(
        report.contains("  open: nothing is tested, because the group sets blocking = false\n"),
        "{report}"
    );
    assert!(
        report.contains("  default: block rule ^ads\\. matches"),
        "{report}"
    );
}

/// An allow rule wins, because the query path asks the allow half first.
#[test]
fn an_allow_rule_beats_a_block_rule_in_the_report() {
    let (_dir, roots) = adopted();
    submitted(
        &roots,
        settings::blocking::FILE,
        "[[regex]]\npattern = \"^ads\\\\.\"\n\n[[regex]]\npattern = \
         \"^ads\\\\.example\\\\.com\"\naction = \"allow\"\n",
    );

    let report = running_patterns(&roots, &words(&["ads.example.com"]), "A").unwrap();
    assert!(
        report.contains("  default: allow rule ^ads\\.example\\.com matches\n"),
        "{report}"
    );
}

/// A rule that names query types answers about those types and no other.
#[test]
fn the_running_form_asks_as_the_type_it_was_given() {
    let (_dir, roots) = adopted();
    submitted(
        &roots,
        settings::blocking::FILE,
        "[[regex]]\npattern = \"^ads\\\\.\"\nqtype = [\"AAAA\"]\n",
    );

    let report = running_patterns(&roots, &words(&["ads.example.com"]), "AAAA").unwrap();
    assert!(
        report.contains("  default: block rule ^ads\\. matches"),
        "{report}"
    );
    let report = running_patterns(&roots, &words(&["ads.example.com"]), "A").unwrap();
    assert!(
        report.contains("  default: no pattern rule matches\n"),
        "{report}"
    );
}

/// A state root nothing was adopted in says so rather than answering about no rules.
#[test]
fn the_running_form_without_a_configuration_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| Decided {
        path: dir.path().join(name),
        source: Source::Flag,
    };
    let roots = Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();

    let said = running_patterns(&roots, &words(&["ads.example.com"]), "A")
        .expect_err("nothing is running");
    assert!(said.contains("no configuration yet"), "{said}");
}
