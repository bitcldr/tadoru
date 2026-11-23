//! The checks of the fuzz target `redirect_beside`: `Address::beside`, which turns the `Location`
//! header of a redirect into the URL that the fetch goes to next.
//!
//! The input is the address that was asked, a line feed, and the value of the header. An address
//! that `Address::of` refuses is none to resolve against, and a header value that a header map
//! cannot show as text (anything but visible ASCII and a tab) never reaches this code.
//!
//! What the target holds `beside` to is a second reader, written here apart from `beside`, of the
//! strict transform of RFC 3986 sections 5.2.2 to 5.2.4. It takes dot segments out with a stack of
//! segments, where `beside` runs the steps of the RFC on a buffer, and it shares no helper with
//! `beside`. The two must give the same URL for any reference. The table test below holds both to
//! the examples of sections 5.4.1 and 5.4.2, so the reader written here is no copy of the code it
//! checks. Besides, in every case:
//!
//! - It never panics.
//! - A reference with no scheme and no `//` stays on the host and the port that were asked, and
//!   the URL that comes out reads back to that host and port.
//! - Every target that `Address::of` reads, the one of the base and the one that the result gives,
//!   starts with a slash, as a request target in origin-form does, and builds a request.

use super::Address;

/// The scheme of a reference (RFC 3986 section 3.1): the text before its first colon, if that
/// text is a letter and then letters, digits, `+`, `-` or `.`.
fn scheme_of(reference: &str) -> Option<&str> {
    let colon = reference.find(':')?;
    let scheme = &reference[..colon];
    let mut characters = scheme.chars();
    let shaped = characters
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && characters.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    shaped.then_some(scheme)
}

/// A reference in its five parts, by the first marker of each kind: the fragment is what follows
/// the first `#`, the query what follows the first `?` before it, then the scheme, then the
/// authority after `//`, up to the next slash.
struct Parts {
    scheme: Option<String>,
    authority: Option<String>,
    path: String,
    query: Option<String>,
    fragment: Option<String>,
}

fn parts(text: &str) -> Parts {
    let hash = text.find('#');
    let fragment = hash.map(|at| text[at + 1..].to_owned());
    let rest = &text[..hash.unwrap_or(text.len())];
    let mark = rest.find('?');
    let query = mark.map(|at| rest[at + 1..].to_owned());
    let mut rest = &rest[..mark.unwrap_or(rest.len())];
    let scheme = scheme_of(rest).map(str::to_owned);
    if let Some(scheme) = &scheme {
        rest = &rest[scheme.len() + 1..];
    }
    let mut authority = None;
    if let Some(after) = rest.strip_prefix("//") {
        let end = after.find('/').unwrap_or(after.len());
        authority = Some(after[..end].to_owned());
        rest = &after[end..];
    }
    Parts {
        scheme,
        authority,
        path: rest.to_owned(),
        query,
        fragment,
    }
}

/// RFC 3986 section 5.2.4 with a stack: each segment is pushed, `.` is dropped and `..` pops one,
/// and a `.` or `..` that ends the path leaves a slash behind. A `..` above the root pops nothing.
///
/// A path with no root has two more rules in the steps of the RFC. The `.` and `..` segments in
/// front of it go. Its first segment has no slash in front of it, until a `..` pops it: what
/// follows then starts with a slash, so `a/../b` is `/b`.
fn flatten(path: &str) -> String {
    let rooted = path.starts_with('/');
    let pieces: Vec<&str> = path.split('/').collect();
    let mut at = usize::from(rooted);
    if !rooted {
        while at < pieces.len() && matches!(pieces[at], "." | "..") {
            at += 1;
        }
        if at == pieces.len() {
            return String::new();
        }
    }
    let mut first_stays = !rooted;
    let mut kept: Vec<&str> = Vec::new();
    for (index, piece) in pieces.iter().enumerate().skip(at) {
        let last = index + 1 == pieces.len();
        match *piece {
            "." => {
                if last {
                    kept.push("");
                }
            }
            ".." => {
                if kept.len() == 1 {
                    first_stays = false;
                }
                kept.pop();
                if last {
                    kept.push("");
                }
            }
            other => kept.push(other),
        }
    }
    match first_stays {
        true => kept.join("/"),
        false => format!("/{}", kept.join("/")),
    }
}

/// RFC 3986 section 5.3, the URL of five parts.
fn joined(
    scheme: &str,
    authority: Option<&str>,
    path: &str,
    query: Option<&str>,
    fragment: Option<&str>,
) -> String {
    let mut url = format!("{scheme}:");
    if let Some(authority) = authority {
        url.push_str(&format!("//{authority}"));
    }
    url.push_str(path);
    if let Some(query) = query {
        url.push_str(&format!("?{query}"));
    }
    if let Some(fragment) = fragment {
        url.push_str(&format!("#{fragment}"));
    }
    url
}

/// The URL that the strict transform of RFC 3986 section 5.2.2 gives for `reference` against a
/// base of the scheme `https`, the authority `authority` and the target `target`, which holds a
/// path and perhaps a query.
pub fn resolved(authority: &str, target: &str, reference: &str) -> String {
    let r = parts(reference);
    if let Some(scheme) = &r.scheme {
        return joined(
            scheme,
            r.authority.as_deref(),
            &flatten(&r.path),
            r.query.as_deref(),
            r.fragment.as_deref(),
        );
    }
    if let Some(own) = &r.authority {
        return joined(
            "https",
            Some(own),
            &flatten(&r.path),
            r.query.as_deref(),
            r.fragment.as_deref(),
        );
    }
    let document = target.split('#').next().unwrap_or(target);
    let (base_path, base_query) = match document.find('?') {
        Some(at) => (&document[..at], Some(&document[at + 1..])),
        None => (document, None),
    };
    let (path, query) = if r.path.is_empty() {
        (base_path.to_owned(), r.query.as_deref().or(base_query))
    } else if r.path.starts_with('/') {
        (flatten(&r.path), r.query.as_deref())
    } else {
        // Section 5.2.3: the base path up to its last slash, then the reference path.
        let cut = base_path.rfind('/').map_or(0, |at| at + 1);
        (
            flatten(&format!("{}{}", &base_path[..cut], r.path)),
            r.query.as_deref(),
        )
    };
    joined(
        "https",
        Some(authority),
        &path,
        query,
        r.fragment.as_deref(),
    )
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
    let shown = base.shown();
    if !base.target.starts_with('/') {
        return Err(format!("the target of {shown} does not start with a slash"));
    }
    builds(&base)?;
    // A refusal is an answer, and holds no check here.
    let Ok(next) = base.beside(location) else {
        return Ok(());
    };
    let wanted = resolved(
        &base.authority(),
        &base.target,
        location.trim_matches([' ', '\t']),
    );
    if next != wanted {
        return Err(format!(
            "the location {location:?} against {shown}{} gave {next:?}, and RFC 3986 gives {wanted:?}",
            base.target
        ));
    }
    let own = parts(location.trim_matches([' ', '\t']));
    if own.scheme.is_some() || own.authority.is_some() {
        return Address::of(&next).map_or(Ok(()), |to| builds(&to));
    }
    // A reference that names no host stays on the host and port asked.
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
    if !to.target.starts_with('/') {
        return Err(format!(
            "the target of {} does not start with a slash",
            to.shown()
        ));
    }
    builds(&to)
}

/// The target of an address builds a request, as the fetch builds it: no byte that the request
/// line refuses is left in it.
fn builds(address: &Address) -> Result<(), String> {
    match address.target.parse::<hyper::Uri>() {
        Ok(_) => Ok(()),
        Err(error) => Err(format!(
            "the target {:?} of {} is no request target: {error}",
            address.target,
            address.shown()
        )),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// The seeds: the name, the address asked, the location, and the URL that must come out.
    type Seed = (&'static str, &'static str, &'static str, &'static str);

    fn seeds() -> Vec<Seed> {
        let site = "https://lists.example/a/b/list.txt?x=1#top";
        vec![
            (
                "absolute",
                site,
                "https://cdn.example/l.txt",
                "https://cdn.example/l.txt",
            ),
            (
                "absolute-http",
                site,
                "http://cdn.example/l.txt",
                "http://cdn.example/l.txt",
            ),
            (
                "other-scheme",
                site,
                "ftp://cdn.example/l.txt",
                "ftp://cdn.example/l.txt",
            ),
            (
                "absolute-dots",
                site,
                "https://cdn.example/a/../l.txt",
                "https://cdn.example/l.txt",
            ),
            (
                "network-path",
                site,
                "//cdn.example/l.txt",
                "https://cdn.example/l.txt",
            ),
            (
                "absolute-path",
                site,
                "/z/l.txt",
                "https://lists.example/z/l.txt",
            ),
            (
                "sibling",
                site,
                "other.txt",
                "https://lists.example/a/b/other.txt",
            ),
            (
                "parent",
                site,
                "../other.txt",
                "https://lists.example/a/other.txt",
            ),
            (
                "above-the-root",
                site,
                "../../../../z",
                "https://lists.example/z",
            ),
            ("this-directory", site, ".", "https://lists.example/a/b/"),
            (
                "query-only",
                site,
                "?v=2",
                "https://lists.example/a/b/list.txt?v=2",
            ),
            (
                "fragment-only",
                site,
                "#x",
                "https://lists.example/a/b/list.txt?x=1#x",
            ),
            ("empty", site, "", "https://lists.example/a/b/list.txt?x=1"),
            (
                "blanks",
                site,
                "  \tl2.txt \t",
                "https://lists.example/a/b/l2.txt",
            ),
            (
                "scheme-in-query",
                site,
                "?next=https://elsewhere.example/",
                "https://lists.example/a/b/list.txt?next=https://elsewhere.example/",
            ),
            (
                "scheme-in-path",
                site,
                "x/https://elsewhere.example/",
                "https://lists.example/a/b/x/https://elsewhere.example/",
            ),
            (
                "credential",
                site,
                "@elsewhere.example/",
                "https://lists.example/a/b/@elsewhere.example/",
            ),
            (
                "colon-after-dot",
                site,
                "./a:b",
                "https://lists.example/a/b/a:b",
            ),
            (
                "digit-first",
                site,
                "1a:b",
                "https://lists.example/a/b/1a:b",
            ),
            (
                "backslashes",
                site,
                "\\\\elsewhere.example",
                "https://lists.example/a/b/\\\\elsewhere.example",
            ),
            (
                "port-kept",
                "https://lists.example:8443/p",
                "/q",
                "https://lists.example:8443/q",
            ),
            (
                "v6-kept",
                "https://[2001:db8::1]:8443/p/q",
                "r",
                "https://[2001:db8::1]:8443/p/r",
            ),
            (
                "v6-default-port",
                "https://[2001:db8::1]/p",
                "/q",
                "https://[2001:db8::1]/q",
            ),
            (
                "no-path",
                "https://lists.example",
                "l.txt",
                "https://lists.example/l.txt",
            ),
            (
                "space-in-path",
                "https://lists.example/a b/l.txt",
                "c d",
                "https://lists.example/a%20b/c d",
            ),
            (
                "no-path-empty",
                "https://lists.example?x=1",
                "",
                "https://lists.example/?x=1",
            ),
            (
                "query-as-path",
                "https://lists.example?x=1",
                "y",
                "https://lists.example/y",
            ),
            (
                "fragment-as-path",
                "https://lists.example#f",
                "#g",
                "https://lists.example/#g",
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
            assert_eq!(next, result, "{name}");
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

    /// The examples of RFC 3986 sections 5.4.1 (normal) and 5.4.2 (abnormal), against the base
    /// `http://a/b/c/d;p?q`, with the scheme of the base `https`. Both the code and the reader
    /// written here must give each result. Break: let `remove_dot_segments` keep a `..` at the
    /// root, or let an empty reference give the directory.
    #[test]
    fn the_examples_of_the_rfc_hold() {
        let base = Address::of("https://a/b/c/d;p?q").unwrap();
        let table: [(&str, &str); 49] = [
            ("g:h", "g:h"),
            ("g", "https://a/b/c/g"),
            ("./g", "https://a/b/c/g"),
            ("g/", "https://a/b/c/g/"),
            ("/g", "https://a/g"),
            ("//g", "https://g"),
            ("?y", "https://a/b/c/d;p?y"),
            ("g?y", "https://a/b/c/g?y"),
            ("#s", "https://a/b/c/d;p?q#s"),
            ("g#s", "https://a/b/c/g#s"),
            ("g?y#s", "https://a/b/c/g?y#s"),
            (";x", "https://a/b/c/;x"),
            ("g;x", "https://a/b/c/g;x"),
            ("g;x?y#s", "https://a/b/c/g;x?y#s"),
            ("", "https://a/b/c/d;p?q"),
            (".", "https://a/b/c/"),
            ("./", "https://a/b/c/"),
            ("..", "https://a/b/"),
            ("../", "https://a/b/"),
            ("../g", "https://a/b/g"),
            ("../..", "https://a/"),
            ("../../", "https://a/"),
            ("../../g", "https://a/g"),
            ("../../../g", "https://a/g"),
            ("../../../../g", "https://a/g"),
            ("/./g", "https://a/g"),
            ("/../g", "https://a/g"),
            ("g.", "https://a/b/c/g."),
            (".g", "https://a/b/c/.g"),
            ("g..", "https://a/b/c/g.."),
            ("..g", "https://a/b/c/..g"),
            ("./../g", "https://a/b/g"),
            ("./g/.", "https://a/b/c/g/"),
            ("g/./h", "https://a/b/c/g/h"),
            ("g/../h", "https://a/b/c/h"),
            ("g;x=1/./y", "https://a/b/c/g;x=1/y"),
            ("g;x=1/../y", "https://a/b/c/y"),
            ("g?y/./x", "https://a/b/c/g?y/./x"),
            ("g?y/../x", "https://a/b/c/g?y/../x"),
            ("g#s/./x", "https://a/b/c/g#s/./x"),
            ("g#s/../x", "https://a/b/c/g#s/../x"),
            ("http:g", "http:g"),
            ("g:h/./i", "g:h/i"),
            ("//g/../h", "https://g/h"),
            ("?", "https://a/b/c/d;p?"),
            ("#", "https://a/b/c/d;p?q#"),
            ("g?", "https://a/b/c/g?"),
            ("../../../..", "https://a/"),
            ("/..", "https://a/"),
        ];
        for (reference, result) in table {
            assert_eq!(
                base.beside(reference).unwrap(),
                result,
                "{reference:?}: the code"
            );
            assert_eq!(
                resolved(&base.authority(), &base.target, reference),
                result,
                "{reference:?}: the reader written here"
            );
        }
    }

    /// The reader written here reads a scheme by the first colon, as RFC 3986 section 3.1 says,
    /// where a slash, a query or a fragment before it makes the colon part of a path.
    #[test]
    fn the_second_reader_reads_a_scheme_by_the_first_colon() {
        for yes in ["https://a", "a:b", "a+b-c.d:e", "A1:"] {
            assert!(scheme_of(yes).is_some(), "{yes}");
        }
        for no in ["", ":a", "1a:b", "a/b:c", "a b:c", "/a:b", "a_b:c", "no"] {
            assert!(scheme_of(no).is_none(), "{no}");
        }
    }

    /// Dot segments, by the stack and by the steps of the RFC, agree on paths of every shape that
    /// two characters and a slash make.
    #[test]
    fn the_stack_and_the_steps_take_the_same_dots_out() {
        let pieces = ["", "a", ".", ".."];
        let mut paths = vec![String::new()];
        for _ in 0..5 {
            let longer: Vec<String> = paths
                .iter()
                .flat_map(|path| pieces.iter().map(move |piece| format!("{path}/{piece}")))
                .collect();
            paths.extend(longer);
            paths.truncate(3000);
        }
        // The same paths with no root: the first segment has no slash in front of it.
        let rootless: Vec<String> = paths
            .iter()
            .filter(|path| !path.is_empty())
            .map(|path| path[1..].to_owned())
            .collect();
        paths.extend(rootless);
        for path in paths.iter().filter(|path| !path.is_empty()) {
            assert_eq!(
                super::super::remove_dot_segments(path),
                flatten(path),
                "{path:?}"
            );
        }
    }

    /// A URL with a query and no path asks for the root, and so does one with a fragment, and a
    /// URL with no path at all.
    #[test]
    fn a_target_in_origin_form_starts_with_a_slash() {
        for (url, target) in [
            ("https://h?x=1", "/?x=1"),
            ("https://h#f", "/#f"),
            ("https://h", "/"),
            ("https://h/", "/"),
            ("https://h/p?x", "/p?x"),
        ] {
            assert_eq!(Address::of(url).unwrap().target, target, "{url}");
        }
    }

    /// The first crash of the target was in the second reader and not in `beside`: a reference
    /// with a scheme and a path with no root, `o:a/../b`. The steps of RFC 3986 section 5.2.4 pop
    /// the first segment, which has no slash in front of it, and what follows then starts with
    /// one, so the result is `o:/b`. The stack gave `o:b`.
    #[test]
    fn a_path_with_no_root_that_pops_its_first_segment_gets_a_slash() {
        let base = Address::of("https://a/b/c").unwrap();
        for (reference, result) in [
            ("o:a/../b", "o:/b"),
            ("o:a/b/../c", "o:a/c"),
            ("o:a/..", "o:/"),
            ("o:../a/b", "o:a/b"),
            ("o:./../a/../b", "o:/b"),
            ("o:..", "o:"),
        ] {
            assert_eq!(
                base.beside(reference).unwrap(),
                result,
                "{reference}: the code"
            );
            assert_eq!(
                resolved(&base.authority(), &base.target, reference),
                result,
                "{reference}: the reader written here"
            );
        }
        let input = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("fuzz/regressions/redirect_beside/rootless-pop-first-segment"),
        )
        .unwrap();
        assert_eq!(redirect_for_fuzzing(&input), Ok(()));
    }

    /// The second crash was in `Address::of`: an address with a name in brackets, which it read and
    /// could not write back. It is refused, so no redirect is resolved against it.
    #[test]
    fn an_address_with_a_name_in_brackets_is_none_to_resolve_against() {
        let input = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("fuzz/regressions/redirect_beside/bracketed-name-host"),
        )
        .unwrap();
        let text = String::from_utf8(input).unwrap();
        let (asked, _) = text.split_once('\n').unwrap();
        assert!(Address::of(asked).is_err());
        assert_eq!(redirect_for_fuzzing(text.as_bytes()), Ok(()));
    }

    /// Every file under `regressions/redirect_beside/` holds the checks.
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
        assert!(!found.is_empty(), "the directory holds the first crash");
        for (name, data) in found {
            assert_eq!(redirect_for_fuzzing(&data), Ok(()), "{name}");
        }
    }
}
