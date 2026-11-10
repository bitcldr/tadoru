//! The table of console files, and what a path of a request names in it
//! (`docs/10-web-console/01-console-listener.md`, "Serving a console file").

use std::borrow::Cow;

/// One file of the console, as the build embedded it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct File {
    pub path: &'static str,
    pub body: &'static [u8],
    pub content_type: &'static str,
    /// The value of `ETag`, in its double quotes.
    pub etag: &'static str,
}

/// The body shows as its length, so a failed test does not print a whole script.
impl std::fmt::Debug for File {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("File")
            .field("path", &self.path)
            .field("body", &format_args!("{} bytes", self.body.len()))
            .field("content_type", &self.content_type)
            .field("etag", &self.etag)
            .finish()
    }
}

/// What a path of a request names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup<'a> {
    /// A file, as it is.
    Found(&'a File),
    /// A directory whose `index.html` exists, written without its last `/`.
    AddSlash,
    /// A path with a file extension and no file. The body is `404.html`.
    Missing(&'a File),
    /// Any other path. The body is `index.html`.
    Page(&'a File),
    /// A path that does not decode, or that holds what no name of the table can hold.
    Refused,
}

/// The files of one console, sorted by path, with the policy that goes out with each of them.
#[derive(Debug)]
pub struct Files {
    files: &'static [File],
    policy: &'static str,
    index: &'static File,
    missing: &'static File,
}

impl Files {
    /// The table of `files`, which must be sorted by path with no path twice, and hold
    /// `index.html` and `404.html`. Any other table is `None`, so `lookup` can search it by halves
    /// and always has its two fallback files. It is `const`, so the embedded table is checked as
    /// the crate compiles.
    pub const fn new(files: &'static [File], policy: &'static str) -> Option<Files> {
        let mut index = None;
        let mut missing = None;
        let mut at = 0;
        while at < files.len() {
            let file = &files[at];
            if at > 0 && !before(files[at - 1].path, file.path) {
                return None;
            }
            if same(file.path, "index.html") {
                index = Some(file);
            } else if same(file.path, "404.html") {
                missing = Some(file);
            }
            at += 1;
        }
        match (index, missing) {
            (Some(index), Some(missing)) => Some(Files {
                files,
                policy,
                index,
                missing,
            }),
            _ => None,
        }
    }

    /// Every file of the console that the build embedded. A table that `Files::new` refuses fails
    /// the build.
    #[cfg(feature = "embed")]
    pub fn embedded() -> &'static Files {
        // The check runs as the crate compiles. At the bounds of the build, 4096 names of 512
        // bytes that share a long prefix, it takes some seconds and passes the step count of the
        // lint, which would stop the build. 4096 names that share 64 bytes stay under it.
        #[allow(long_running_const_eval)]
        static EMBEDDED: Files = match Files::new(crate::embedded::FILES, crate::embedded::POLICY) {
            Some(files) => files,
            None => panic!("files.rs is out of order, or lacks index.html or 404.html"),
        };
        &EMBEDDED
    }

    /// The digest of the embedded set, in 64 lower case hexadecimal digits
    /// (`check::Checked::digest`). The build prints its first 16. No code of the server reads it
    /// yet, so a binary need not hold it (ADR-351).
    #[cfg(feature = "embed")]
    pub fn embedded_digest() -> &'static str {
        crate::embedded::DIGEST
    }

    /// Every file of the table, sorted by path.
    pub fn files(&self) -> &'static [File] {
        self.files
    }

    /// The value of `Content-Security-Policy` for a console file.
    pub fn policy(&self) -> &'static str {
        self.policy
    }

    /// What `path` names. `path` is the path of the request target, with no query. Each `%`
    /// escape decodes once, to UTF-8, and a `%2F` is refused. Four kinds of path are refused:
    ///
    /// - one that does not start with `/`;
    /// - one that holds `\`, `%`, `?`, `#` or a control character, as it is or as an escape;
    /// - one with an empty segment, other than after its last `/`;
    /// - one with a `.` or `..` segment.
    ///
    /// No name of the table can hold one of them. A refusal is safer than a guess at what a client
    /// meant.
    pub fn lookup(&self, path: &str) -> Lookup<'_> {
        let Some(rest) = path.strip_prefix('/').and_then(decode) else {
            return Lookup::Refused;
        };
        if rest.contains(|c: char| c.is_control() || matches!(c, '\\' | '%' | '?' | '#')) {
            return Lookup::Refused;
        }
        if rest.is_empty() {
            return Lookup::Found(self.index);
        }
        let (stem, slash) = match rest.strip_suffix('/') {
            Some(stem) => (stem, true),
            None => (&*rest, false),
        };
        if stem
            .split('/')
            .any(|segment| matches!(segment, "" | "." | ".."))
        {
            return Lookup::Refused;
        }
        if !slash && let Some(file) = self.get(stem) {
            return Lookup::Found(file);
        }
        match (slash, self.get(&format!("{stem}/index.html"))) {
            (true, Some(file)) => return Lookup::Found(file),
            (false, Some(_)) => return Lookup::AddSlash,
            (_, None) => {}
        }
        let last = stem.rsplit_once('/').map_or(stem, |(_, last)| last);
        match !slash && last.contains('.') {
            true => Lookup::Missing(self.missing),
            false => Lookup::Page(self.index),
        }
    }

    fn get(&self, path: &str) -> Option<&File> {
        self.files
            .binary_search_by(|file| file.path.cmp(path))
            .ok()
            .and_then(|at| self.files.get(at))
    }
}

/// Whether `a` sorts before `b` by bytes, as `str::cmp` does.
const fn before(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut at = 0;
    while at < a.len() && at < b.len() {
        if a[at] != b[at] {
            return a[at] < b[at];
        }
        at += 1;
    }
    a.len() < b.len()
}

/// Whether `a` and `b` hold the same bytes. Neither sorts before the other.
const fn same(a: &str, b: &str) -> bool {
    !before(a, b) && !before(b, a)
}

/// Decodes each `%` escape of `path` once: two hexadecimal digits, and a result that is UTF-8.
/// An escape of `/` is `None`, because it would join two segments into one name.
fn decode(path: &str) -> Option<Cow<'_, str>> {
    if !path.contains('%') {
        return Some(Cow::Borrowed(path));
    }
    let mut bytes = path.bytes();
    let mut out = Vec::with_capacity(path.len());
    while let Some(byte) = bytes.next() {
        if byte != b'%' {
            out.push(byte);
            continue;
        }
        let high = bytes.next().and_then(nibble)?;
        let low = bytes.next().and_then(nibble)?;
        match (high << 4) | low {
            b'/' => return None,
            decoded => out.push(decoded),
        }
    }
    String::from_utf8(out).ok().map(Cow::Owned)
}

fn nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    const fn file(path: &'static str) -> File {
        File {
            path,
            body: path.as_bytes(),
            content_type: "text/plain; charset=utf-8",
            etag: "\"0\"",
        }
    }

    /// Sorted by bytes, as `build.rs` writes it.
    static TABLE: [File; 8] = [
        file("404.html"),
        file("_next/static/chunks/app/(dashboard)/page-1a2b.js"),
        file("a b.css"),
        file("e.e"),
        file("e/e"),
        file("index.html"),
        file("ja/ページ/index.html"),
        file("settings/dns/index.html"),
    ];

    fn files() -> Files {
        Files::new(&TABLE, "default-src 'self'").expect("a sorted table")
    }

    fn found(files: &Files, path: &str) -> Option<&'static str> {
        match files.lookup(path) {
            Lookup::Found(file) => Some(file.path),
            _ => None,
        }
    }

    #[test]
    fn each_row_of_the_serving_table_gets_its_answer() {
        let files = files();
        let found = |path, name| assert_eq!(found(&files, path), Some(name), "{path}");
        found("/", "index.html");
        found("/index.html", "index.html");
        found("/e.e", "e.e");
        found("/settings/dns/", "settings/dns/index.html");
        found("/ja/ページ/", "ja/ページ/index.html");
        assert_eq!(files.lookup("/settings/dns"), Lookup::AddSlash);
        assert_eq!(files.lookup("/ja/ページ"), Lookup::AddSlash);
        assert_eq!(files.lookup("/x.js"), Lookup::Missing(&TABLE[0]));
        assert_eq!(files.lookup("/settings/x.js"), Lookup::Missing(&TABLE[0]));
        assert_eq!(files.lookup("/deep/route"), Lookup::Page(&TABLE[5]));
        // A `.` before the last segment, or a last `/`, is no file extension.
        assert_eq!(files.lookup("/v1.2/route"), Lookup::Page(&TABLE[5]));
        assert_eq!(files.lookup("/x.js/"), Lookup::Page(&TABLE[5]));
        // Never `AddSlash` for a path that already ends in `/`: `settings/` holds no index.html.
        assert_eq!(files.lookup("/settings/"), Lookup::Page(&TABLE[5]));
        assert_eq!(files.policy(), "default-src 'self'");
    }

    /// A name of the length of `404.html` or `index.html` that sorts after it is neither fallback.
    /// The console holds `theme.js`, which once took the place of `404.html`.
    #[test]
    fn only_the_two_names_are_the_fallbacks() {
        static LATER: [File; 4] = [
            file("404.html"),
            file("index.html"),
            file("theme.js"),
            file("zzzzz.html"),
        ];
        let files = Files::new(&LATER, "default-src 'self'").expect("a sorted table");
        assert_eq!(files.lookup("/x.js"), Lookup::Missing(&LATER[0]));
        assert_eq!(files.lookup("/route"), Lookup::Page(&LATER[1]));
        assert!(same("404.html", "404.html"));
        assert!(!same("theme.js", "404.html"));
        assert!(!same("404.html", "theme.js"));
        assert!(!same("404.htm", "404.html"));
    }

    /// A table that lacks `404.html` or `index.html` has no fallback, whatever name of the same
    /// length sorts after it.
    #[test]
    fn a_table_without_a_fallback_is_refused() {
        static NO_MISSING_LATER: [File; 2] = [file("index.html"), file("theme.js")];
        static NO_INDEX_LATER: [File; 2] = [file("404.html"), file("robots.txt")];
        assert!(Files::new(&NO_MISSING_LATER, "default-src 'self'").is_none());
        assert!(Files::new(&NO_INDEX_LATER, "default-src 'self'").is_none());
    }

    #[test]
    fn an_escape_reaches_the_file_that_it_spells() {
        let files = files();
        let page = "_next/static/chunks/app/(dashboard)/page-1a2b.js";
        for path in [
            "/_next/static/chunks/app/(dashboard)/page-1a2b.js",
            "/_next/static/chunks/app/%28dashboard%29/page-1a2b.js",
            "/_next/static/chunks/app/%28dashboard)/page-1a2%62.js",
        ] {
            assert_eq!(found(&files, path), Some(page), "{path}");
        }
        assert_eq!(found(&files, "/a%20b.css"), Some("a b.css"));
        assert_eq!(found(&files, "/%69ndex.html"), Some("index.html"));
        assert_eq!(
            found(&files, "/ja/%E3%83%9A%E3%83%BC%E3%82%B8/"),
            Some("ja/ページ/index.html")
        );
        // An escape decodes once: `%2569` is `%69`, which holds a `%`.
        assert_eq!(files.lookup("/%2569ndex.html"), Lookup::Refused);
    }

    #[test]
    fn a_path_that_no_name_can_hold_is_refused() {
        let files = files();
        for path in [
            "/settings%2Fdns/",
            "/settings%2fdns/",
            "/a%5Cb",
            "/a%25b",
            "/a%00b",
            "/a%7Fb",
            "/a%C2%80b",
            "/a%3Fb",
            "/a%23b",
            "/a%zz",
            "/a%4",
            "/a%",
            "/a%C3",
            "/a%FF",
            "/a\\b",
            "/a\u{7}b",
            "/a?b",
            "/a#b",
            "",
            "index.html",
            "//",
            "//index.html",
            "/settings//dns/",
            "/./index.html",
            "/settings/../index.html",
            "/settings/%2E%2E/index.html",
            "/settings/dns/./",
            "/..",
            "/settings/..",
            "/settings/.",
        ] {
            assert_eq!(files.lookup(path), Lookup::Refused, "{path:?}");
        }
        // The controls: the same paths, with a byte that a name can hold.
        assert_eq!(
            found(&files, "/settings/dns/"),
            Some("settings/dns/index.html")
        );
        assert_eq!(files.lookup("/a%41b"), Lookup::Page(&TABLE[5]));
        assert_eq!(files.lookup("/a..b"), Lookup::Missing(&TABLE[0]));
    }

    #[test]
    fn a_table_out_of_order_or_without_a_fallback_is_refused() {
        static UNSORTED: [File; 3] = [file("index.html"), file("404.html"), file("a.js")];
        static TWICE: [File; 3] = [file("404.html"), file("index.html"), file("index.html")];
        static NO_INDEX: [File; 2] = [file("404.html"), file("a.js")];
        static NO_MISSING: [File; 2] = [file("a.js"), file("index.html")];
        static GOOD: [File; 3] = [file("404.html"), file("a.js"), file("index.html")];
        for table in [&UNSORTED[..], &TWICE, &NO_INDEX, &NO_MISSING] {
            assert!(Files::new(table, "").is_none(), "{table:?}");
        }
        let good = Files::new(&GOOD, "").expect("a sorted table");
        assert_eq!(good.lookup("/a.js"), Lookup::Found(&GOOD[1]));
        assert_eq!(good.lookup("/"), Lookup::Found(&GOOD[2]));
        assert_eq!(good.lookup("/b.js"), Lookup::Missing(&GOOD[0]));
    }

    /// A decoder with no rules, to say which name a path spells.
    fn spelled(path: &str) -> Vec<u8> {
        let bytes = path.as_bytes();
        let mut out = Vec::new();
        let mut at = 0;
        while at < bytes.len() {
            let hex = bytes
                .get(at + 1..at + 3)
                .and_then(|pair| std::str::from_utf8(pair).ok())
                .and_then(|pair| u8::from_str_radix(pair, 16).ok());
            match (bytes[at], hex) {
                (b'%', Some(byte)) => {
                    out.push(byte);
                    at += 3;
                }
                (byte, _) => {
                    out.push(byte);
                    at += 1;
                }
            }
        }
        out
    }

    fn holds(files: &Files, path: &str) {
        let answer = files.lookup(path);
        let decoded = spelled(path);
        // A file is named by its own path, or by the directory that holds it as `index.html`.
        let named = |name: &str| {
            let full = format!("/{name}");
            decoded == full.as_bytes()
                || (decoded.ends_with(b"/")
                    && [&decoded, &b"index.html"[..]].concat() == full.as_bytes())
        };
        if path.contains("%2F") || path.contains("%2f") {
            assert!(
                !matches!(answer, Lookup::Found(_) | Lookup::AddSlash),
                "{path:?}"
            );
        }
        match answer {
            Lookup::Found(file) => {
                assert!(TABLE.iter().any(|row| std::ptr::eq(row, file)), "{path:?}");
                assert!(named(file.path), "{path:?} reached {}", file.path);
            }
            Lookup::Missing(file) => assert_eq!(file.path, "404.html", "{path:?}"),
            Lookup::Page(file) => assert_eq!(file.path, "index.html", "{path:?}"),
            Lookup::AddSlash => {
                assert!(!path.ends_with('/'), "{path:?}");
                let page = [&decoded, &b"/index.html"[..]].concat();
                assert!(
                    TABLE
                        .iter()
                        .any(|row| format!("/{}", row.path).as_bytes() == page)
                );
            }
            Lookup::Refused => {}
        }
    }

    #[test]
    fn every_short_path_gets_an_answer_from_the_table() {
        let files = files();
        let alphabet = ['/', '.', '%', '2', '5', 'F', 'e', 'z', 'é', '\\', '?'];
        let mut paths = vec![String::new()];
        for _ in 0..5 {
            paths = paths
                .iter()
                .flat_map(|path| alphabet.iter().map(move |c| format!("{path}{c}")))
                .collect();
            paths.iter().for_each(|path| holds(&files, path));
        }
    }

    #[test]
    fn every_long_path_of_the_sweep_gets_an_answer_from_the_table() {
        let files = files();
        let pieces = [
            "/",
            "/",
            "/",
            ".",
            "..",
            "%",
            "%2F",
            "%2f",
            "%25",
            "%252F",
            "e%2Fe",
            "%2e",
            "%28",
            "%29",
            "%C3",
            "%A9",
            "%E3%83%9A",
            "%zz",
            "e",
            "e.e",
            "(dashboard)",
            "index.html",
            "settings",
            "dns",
            "ja",
            "ページ",
            "_next",
            "\\",
            "?",
            "%00",
            "a b",
        ];
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        for _ in 0..200_000 {
            let mut path = String::new();
            for _ in 0..next() % 12 {
                let at = usize::try_from(next()).unwrap_or(0) % pieces.len();
                path.push_str(pieces[at]);
            }
            holds(&files, &path);
        }
    }

    #[cfg(feature = "embed")]
    #[test]
    fn the_embedded_table_holds_both_fallbacks_and_the_policy() {
        let files = Files::embedded();
        assert!(matches!(files.lookup("/"), Lookup::Found(file) if file.path == "index.html"));
        assert!(matches!(files.lookup("/x.js"), Lookup::Missing(file) if file.path == "404.html"));
        assert!(
            files
                .policy()
                .starts_with("default-src 'self'; script-src 'self'; style-src 'self'")
        );
        // The digest of the set, computed again from the embedded table: for each file in the
        // order of its path, the path, one `0x00` and the SHA-256 of the body.
        use sha2::{Digest, Sha256};
        let mut all = Sha256::new();
        for file in files.files() {
            all.update(file.path.as_bytes());
            all.update([0]);
            all.update(Sha256::digest(file.body));
        }
        let hex: String = all.finalize().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(Files::embedded_digest(), hex);
    }
}
