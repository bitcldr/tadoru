//! The place of a refusal of a source: `source[2].url`, and `source[1]` for the source as a whole.

use super::*;

fn checked(text: &str) -> Result<Blocking, ConfigError> {
    let raw: raw::Blocking = toml::from_str(text).expect("valid TOML");
    Blocking::validate(raw, Path::new("/etc/tadoru/blocking.toml"))
}
/// The setting of a refusal of a source is the place of that source in the file, with its index
/// from 0: a member as `source[2].url`, and a refusal of the source as a whole as `source[1]`.
/// Breaks: `in_source` leaving the index out (`source.url`); the first source counted for the
/// third.
#[test]
fn a_refusal_of_a_source_names_its_place() {
    let setting = |text: &str| checked(text).unwrap_err().setting;
    let source = |id: &str, rest: &str| format!("[[source]]\nid = \"{id}\"\n{rest}\n");
    let good = "url = \"https://lists.example/a.txt\"";

    let third_url = [
        source("one", good),
        source("two", good),
        source("three", "url = \"ftp://lists.example/a.txt\""),
    ]
    .concat();
    assert_eq!(setting(&third_url).as_deref(), Some("source[2].url"));

    // A source with both keys, and one with neither, are refused as wholes.
    let both = [
        source("one", good),
        source("two", &format!("{good}\npath = \"a.txt\"")),
    ]
    .concat();
    assert_eq!(setting(&both).as_deref(), Some("source[1]"));
    let neither = [source("one", good), source("two", "")].concat();
    assert_eq!(setting(&neither).as_deref(), Some("source[1]"));

    // A member that is not a url: the name of the member follows the place.
    let bad_format = source("one", &format!("{good}\nformat = \"hosts\""));
    assert_eq!(setting(&bad_format).as_deref(), Some("source[0].format"));
    let id = "[[source]]\nid = \"Not An Id\"\nurl = \"https://lists.example/a.txt\"\n";
    assert_eq!(setting(id).as_deref(), Some("source[0].id"));
}

/// `min_rules` of a source and `min_rules` of the file are two settings, so a console shows each
/// under its own field. The file keeps the bare key. Breaks: the file key taking the place of a
/// source; `source[0].` left off the key of a source.
#[test]
fn a_threshold_of_a_source_and_of_the_file_are_two_settings() {
    let good = "url = \"https://lists.example/a.txt\"";
    let own = format!("[[source]]\nid = \"one\"\n{good}\nmin_rules = 0\n");
    let error = checked(&own).unwrap_err();
    assert_eq!(error.setting.as_deref(), Some("source[0].min_rules"));
    let file = checked("min_rules = 0\n").unwrap_err();
    assert_eq!(file.setting.as_deref(), Some("min_rules"));
    // The words are the same but for the id of the source, which the words keep.
    assert!(error.problem.starts_with("one: "), "{}", error.problem);
}

/// An id given twice names the second source, the one that repeats it. Breaks: the first
/// source named; `source` with no index.
#[test]
fn an_id_given_twice_names_the_second_source() {
    let text = "[[source]]\nid = \"one\"\nurl = \"https://lists.example/a.txt\"\n\
                [[source]]\nid = \"two\"\nurl = \"https://lists.example/b.txt\"\n\
                [[source]]\nid = \"two\"\nurl = \"https://lists.example/c.txt\"\n";
    let error = checked(text).unwrap_err();
    assert_eq!(error.setting.as_deref(), Some("source[2].id"), "{error}");
    assert!(error.problem.contains("two"), "{}", error.problem);
}
