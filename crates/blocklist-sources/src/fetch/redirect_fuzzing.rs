//! The checks of the fuzz target `redirect_beside`: `Address::beside`, which turns the `Location`
//! header of a redirect into the URL that the fetch goes to next.
//!
//! The input is the address that was asked, a line feed, and the value of the header. An address
//! that `Address::of` refuses is none to resolve against, and a header value that a header map
//! cannot show as text (anything but visible ASCII and a tab) never reaches this code. What the
//! target holds `beside` to, against a second reader of RFC 3986 section 5 written here:
//!
//! - It never panics.
//! - A location with a scheme of its own is taken as it is, once trimmed, and the next read of the
//!   address checks the scheme. A location that starts with `//` takes the scheme `https`.
//! - Any other location stays on the host and the port that were asked. However it is spelled, with
//!   an `@`, a colon, a backslash, a bracket or a second `https://` in it, the URL that comes out
//!   reads back to the same host and port. A redirect that is no absolute URL never moves the
//!   fetch to another host.
//! - The path of that URL is the one that the rules of section 5.3 give: the location itself for
//!   an absolute path, the path asked with the location as its query for `?`, the target asked
//!   for `#`, and else the directory of the path asked with the location behind it.

use super::Address;

/// The rule of RFC 3986 section 3.1, read by the colon: the text before the first colon is a
/// scheme if it is a letter and then letters, digits, `+`, `-` or `.`.
fn scheme_of(reference: &str) -> bool {
    let Some(colon) = reference.find(':') else {
        return false;
    };
    let scheme = &reference[..colon];
    let mut characters = scheme.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && characters.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// The path of a target: what comes before its first `?` or `#`.
fn path_of(target: &str) -> &str {
    target.find(['?', '#']).map_or(target, |at| &target[..at])
}

/// The directory of a path: everything up to and including its last slash, or `/` where it has
/// none.
fn directory_of(path: &str) -> &str {
    path.rfind('/').map_or("/", |at| &path[..=at])
}

/// The checks over `data`, for the target and the tests: the rule that failed, if one did.
pub fn redirect_for_fuzzing(data: &[u8]) -> Result<(), String> {
    let Ok(text) = std::str::from_utf8(data) else {
        return Ok(());
    };
    let Some((asked, location)) = text.split_once('\n') else {
        return Ok(());
    };
    // What `to_str` of a header value gives: visible ASCII and the tab.
    if location
        .bytes()
        .any(|byte| !(byte == b'\t' || (0x20..0x7f).contains(&byte)))
    {
        return Ok(());
    }
    let Ok(base) = Address::of(asked) else {
        return Ok(());
    };
    // A refusal is an answer, and holds no check here.
    let Ok(next) = base.beside(location) else {
        return Ok(());
    };
    let wanted = location.trim_matches([' ', '\t']);
    let shown = base.shown();

    if scheme_of(wanted) {
        return match next == wanted {
            true => Ok(()),
            false => Err(format!(
                "a location with a scheme was changed, base {shown}"
            )),
        };
    }
    if wanted.starts_with("//") {
        return match next == format!("https:{wanted}") {
            true => Ok(()),
            false => Err(format!(
                "a location of a network path took no `https:`, base {shown}"
            )),
        };
    }

    // Every other location stays on the host and port asked.
    if !next.starts_with("https://") {
        return Err(format!("a relative location left https, base {shown}"));
    }
    let Ok(to) = Address::of(&next) else {
        return Err(format!(
            "a relative location gave a URL that does not read, base {shown}"
        ));
    };
    if to.host != base.host || to.port != base.port {
        return Err(format!(
            "a relative location moved the fetch from {shown} to {}",
            to.shown()
        ));
    }
    let path = path_of(&base.target);
    let target = if wanted.starts_with('/') {
        wanted.to_owned()
    } else if wanted.starts_with('?') {
        format!("{path}{wanted}")
    } else if wanted.starts_with('#') {
        base.target.clone()
    } else {
        format!("{}{wanted}", directory_of(path))
    };
    // A target that is empty is the root, as the request line writes it.
    let target = if target.is_empty() {
        String::from("/")
    } else {
        target
    };
    if to.target != target {
        return Err(format!(
            "the path of a relative location is {:?}, and the rules give {target:?}, base {shown}",
            to.target
        ));
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// Each seed: the name, the address asked, the location, and the URL that must come out, or
    /// `None` for a location that no rule changes into one.
    fn seeds() -> Vec<(
        &'static str,
        &'static str,
        &'static str,
        Option<&'static str>,
    )> {
        let site = "https://lists.example/a/b/list.txt?x=1#top";
        vec![
            (
                "absolute",
                site,
                "https://cdn.example/l.txt",
                Some("https://cdn.example/l.txt"),
            ),
            (
                "absolute-http",
                site,
                "http://cdn.example/l.txt",
                Some("http://cdn.example/l.txt"),
            ),
            (
                "other-scheme",
                site,
                "ftp://cdn.example/l.txt",
                Some("ftp://cdn.example/l.txt"),
            ),
            (
                "network-path",
                site,
                "//cdn.example/l.txt",
                Some("https://cdn.example/l.txt"),
            ),
            (
                "absolute-path",
                site,
                "/z/l.txt",
                Some("https://lists.example/z/l.txt"),
            ),
            (
                "sibling",
                site,
                "other.txt",
                Some("https://lists.example/a/b/other.txt"),
            ),
            (
                "parent",
                site,
                "../other.txt",
                Some("https://lists.example/a/b/../other.txt"),
            ),
            (
                "query-only",
                site,
                "?v=2",
                Some("https://lists.example/a/b/list.txt?v=2"),
            ),
            (
                "fragment-only",
                site,
                "#x",
                Some("https://lists.example/a/b/list.txt?x=1#top"),
            ),
            ("empty", site, "", Some("https://lists.example/a/b/")),
            (
                "blanks",
                site,
                "  \tl2.txt \t",
                Some("https://lists.example/a/b/l2.txt"),
            ),
            (
                "scheme-in-query",
                site,
                "?next=https://elsewhere.example/",
                Some("https://lists.example/a/b/list.txt?next=https://elsewhere.example/"),
            ),
            (
                "scheme-in-path",
                site,
                "x/https://elsewhere.example/",
                Some("https://lists.example/a/b/x/https://elsewhere.example/"),
            ),
            (
                "credential",
                site,
                "@elsewhere.example/",
                Some("https://lists.example/a/b/@elsewhere.example/"),
            ),
            (
                "colon-after-slash",
                site,
                "./a:b",
                Some("https://lists.example/a/b/./a:b"),
            ),
            (
                "digit-first",
                site,
                "1a:b",
                Some("https://lists.example/a/b/1a:b"),
            ),
            (
                "backslashes",
                site,
                "\\\\elsewhere.example",
                Some("https://lists.example/a/b/\\\\elsewhere.example"),
            ),
            (
                "port-kept",
                "https://lists.example:8443/p",
                "/q",
                Some("https://lists.example:8443/q"),
            ),
            (
                "v6-kept",
                "https://[2001:db8::1]:8443/p/q",
                "r",
                Some("https://[2001:db8::1]:8443/p/r"),
            ),
            (
                "v6-default-port",
                "https://[2001:db8::1]/p",
                "/q",
                Some("https://[2001:db8::1]/q"),
            ),
            (
                "no-path",
                "https://lists.example",
                "l.txt",
                Some("https://lists.example/l.txt"),
            ),
            (
                "query-as-path",
                "https://lists.example?x=1",
                "y",
                Some("https://lists.example/y"),
            ),
            (
                "fragment-as-path",
                "https://lists.example#f",
                "#g",
                Some("https://lists.example#f"),
            ),
        ]
    }

    #[test]
    fn the_seeds_are_written_and_hold() {
        let dir =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/seeds/redirect_beside");
        for (name, asked, location, result) in seeds() {
            let data = format!("{asked}\n{location}");
            assert_eq!(redirect_for_fuzzing(data.as_bytes()), Ok(()), "{name}");
            let next = Address::of(asked).unwrap().beside(location).unwrap();
            assert_eq!(Some(next.as_str()), result, "{name}");
            let path = dir.join(name);
            if std::env::var_os("TADORU_WRITE_FUZZ_SEEDS").is_some() {
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(&path, &data).unwrap();
            }
            assert_eq!(
                std::fs::read(&path).ok().as_deref(),
                Some(data.as_bytes()),
                "{name} is stale: TADORU_WRITE_FUZZ_SEEDS=1 cargo test -p blocklist-sources seeds"
            );
        }
    }

    /// The second reader of a scheme takes the first colon, as RFC 3986 section 3.1 says, where a
    /// slash, a query or a fragment before it makes the colon part of a path.
    #[test]
    fn the_second_reader_reads_a_scheme_by_the_first_colon() {
        for yes in ["https://a", "a:b", "a+b-c.d:e", "A1:"] {
            assert!(scheme_of(yes), "{yes}");
        }
        for no in [
            "", ":a", "1a:b", "a/b:c", "a?b:c", "a#b:c", "a b:c", "/a:b", "a_b:c", "no",
        ] {
            assert!(!scheme_of(no), "{no}");
        }
    }

    /// The pieces of the path rules: the path before a query or a fragment, and its directory.
    #[test]
    fn the_path_pieces_follow_the_rules_of_section_5() {
        assert_eq!(path_of("/a/b?x#y"), "/a/b");
        assert_eq!(path_of("?x"), "");
        assert_eq!(path_of("#y"), "");
        assert_eq!(path_of("/a/b"), "/a/b");
        assert_eq!(directory_of("/a/b"), "/a/");
        assert_eq!(directory_of("/a/b/"), "/a/b/");
        assert_eq!(directory_of(""), "/");
    }

    /// Every file under `regressions/redirect_beside/` holds the checks. The target has found no
    /// crash, so the directory holds no input, and this says so rather than passing on nothing.
    #[test]
    fn every_regression_holds() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("fuzz/regressions/redirect_beside");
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
        for (name, data) in found {
            assert_eq!(redirect_for_fuzzing(&data), Ok(()), "{name}");
        }
    }
}
