//! The checks of the console files: the rules of a name, the bounds, the table of types, the
//! files that every console has, the digest of the set and the content security policy
//! (`docs/10-web-console/01-console-listener.md`).
//!
//! Pure: the caller hands over each file with its bytes. `build.rs` walks the directory that
//! `just build-console` built and calls these, so nothing here may panic, whatever that directory holds.
//! A refusal prints each value from the directory with `{:?}`, so a message is one line with its
//! control characters escaped.
//!
//! These checks keep the build machine, the binary and the policy safe from a bad directory. They
//! do not prove that the directory is the build of this tree (ADR-351).
//!
//! The rules of a name are for a build on Linux or macOS. A build on Windows would also need to
//! refuse, among others, a drive prefix, the characters `:`, `"`, `<`, `>`, `|` and `*`, a segment
//! that ends in `.` or a space, and the reserved names of devices.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

/// More files than this in the directory fails the build.
pub const MAX_FILES: usize = 4096;
/// More bytes than this, all files together, fails the build.
pub const MAX_BYTES: usize = 64 * 1024 * 1024;
/// The longest name, in bytes.
pub const MAX_NAME: usize = 512;
/// A policy longer than this fills the 4 KiB buffer of a proxy, such as nginx, so the build warns.
const POLICY_WARN: usize = 4 * 1024;
/// A policy longer than this fails the build.
const POLICY_MAX: usize = 16 * 1024;
/// The file that holds the hashes of the policy.
const HASHES: &str = "csp-hashes.json";
/// The files that every console build writes.
const REQUIRED: [&str; 3] = ["index.html", "404.html", HASHES];

/// Why the console files cannot go into the build. Each one names the file it is about.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("{path:?}: the name {rule}")]
    Name { path: String, rule: &'static str },
    #[error("{path:?} comes twice")]
    Twice { path: String },
    #[error(
        "the console lacks {path:?}, which each console build writes. Build it again with \
         `just build-console`"
    )]
    Required { path: String },
    #[error("{count} files, and a console holds at most 4096")]
    TooMany { count: usize },
    #[error("{bytes} bytes, and a console holds at most 64 MiB")]
    TooLarge { bytes: usize },
    #[error(
        "{path:?} has no type: the table takes html, js, mjs, css, json, txt, svg, ico, png, \
         webp, woff2, woff and webmanifest"
    )]
    Type { path: String },
    #[error("csp-hashes.json does not read: {0:?}")]
    HashesSyntax(String),
    #[error("csp-hashes.json: {0}")]
    HashesShape(String),
    #[error(
        "the content security policy reaches {bytes} bytes at item {at} of \"style-src\", and it \
         may be 16 KiB at most"
    )]
    PolicyTooLong { at: usize, bytes: usize },
    #[error(
        "{path:?} holds no console. Build it with `just build-console`, or name a built console in \
         TADORU_CONSOLE_DIR"
    )]
    NoDirectory { path: String },
    #[error("TADORU_CONSOLE_DIR is {named:?}, and it takes an absolute directory")]
    Relative { named: String },
    #[error("{path:?} does not read: {error}")]
    Read { path: String, error: String },
    #[error("{path:?} does not write: {error}")]
    Write { path: String, error: String },
    #[error("{path:?} is a link, and the build follows no link")]
    Link { path: String },
    #[error("{path:?} is neither a regular file nor a directory")]
    Special { path: String },
    #[error("{path:?} changed while the build read it")]
    Unstable { path: String },
    #[error("{path:?} is an empty directory, and no console build writes one")]
    Empty { path: String },
    #[error("the directory holds more than 4096 files and directories")]
    Entries,
}

/// The rules of a name: UTF-8 with no control character and no format character, no `\`, `%`,
/// `?` or `#`, no empty segment, no `.` or `..` segment, and at most 512 bytes. So no leading `/`
/// either. A control character is one of Unicode category Cc: C0, DEL and C1. A format character
/// is one of category Cf, such as U+200B, U+202E and U+FEFF, which hide what a name says.
/// Parentheses are allowed, for the route groups of the console, such as `(dashboard)`.
pub fn name(path: &[u8]) -> Result<&str, Refusal> {
    let refuse = |rule| Refusal::Name {
        path: String::from_utf8_lossy(path).into_owned(),
        rule,
    };
    if path.len() > MAX_NAME {
        return Err(refuse("is longer than 512 bytes"));
    }
    let text = std::str::from_utf8(path).map_err(|_| refuse("is not UTF-8"))?;
    if text.chars().any(|c| c.is_control() || format_character(c)) {
        return Err(refuse("holds a control character or a format character"));
    }
    if text.chars().any(|c| matches!(c, '\\' | '%' | '?' | '#')) {
        return Err(refuse("holds `\\`, `%`, `?` or `#`"));
    }
    for segment in text.split('/') {
        match segment {
            "" => return Err(refuse("has an empty segment")),
            "." | ".." => return Err(refuse("has a `.` or `..` segment")),
            _ => {}
        }
    }
    Ok(text)
}

/// Unicode category Cf, as of Unicode 16. `std` has no test for it.
fn format_character(c: char) -> bool {
    matches!(
        u32::from(c),
        0xAD | 0x600..=0x605
            | 0x61C
            | 0x6DD
            | 0x70F
            | 0x890..=0x891
            | 0x8E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

/// The closed table of types, by the extension of the last segment. Text types carry
/// `charset=utf-8`. With `nosniff`, a wrong type stops a script in the browser.
pub fn content_type(path: &str) -> Option<&'static str> {
    let last = path.rsplit('/').next().unwrap_or(path);
    let (_, extension) = last.rsplit_once('.')?;
    Some(match extension {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "txt" => "text/plain; charset=utf-8",
        "json" => "application/json",
        "webmanifest" => "application/manifest+json",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "png" => "image/png",
        "webp" => "image/webp",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        _ => return None,
    })
}

/// One file that the checks passed.
#[derive(Debug)]
pub struct File<'a> {
    pub path: &'a str,
    pub body: &'a [u8],
    pub content_type: &'static str,
    pub sha256: [u8; 32],
}

/// The files that the checks passed, sorted by path, the policy, and the digest of the set.
#[derive(Debug)]
pub struct Checked<'a> {
    pub files: Vec<File<'a>>,
    pub policy: Policy,
    /// The SHA-256 of the set: for each file in the order of its path, the bytes of the path, one
    /// `0x00` and the 32 bytes of the SHA-256 of the body. A name holds no control character, so
    /// the bytes have one reading. The digest names the bytes. It does not say where they came from.
    pub digest: [u8; 32],
}

/// Checks the files of a directory. Each file must have a name that the rules take and a type of
/// the table, and the files that every console build writes must be there. It takes bodies
/// already read, so the walk of `build.rs` must stop at 4097 entries, and at 64 MiB by the sizes
/// of the metadata, before it reads a body.
pub fn check<'a>(files: &[(&'a [u8], &'a [u8])]) -> Result<Checked<'a>, Refusal> {
    if files.len() > MAX_FILES {
        return Err(Refusal::TooMany { count: files.len() });
    }
    let bytes = files
        .iter()
        .fold(0usize, |sum, (_, body)| sum.saturating_add(body.len()));
    if bytes > MAX_BYTES {
        return Err(Refusal::TooLarge { bytes });
    }
    let mut seen = BTreeMap::new();
    for &(path, body) in files {
        let path = name(path)?;
        let content_type = content_type(path).ok_or_else(|| Refusal::Type {
            path: path.to_owned(),
        })?;
        let sha256: [u8; 32] = Sha256::digest(body).into();
        let file = File {
            path,
            body,
            content_type,
            sha256,
        };
        // A walk gives each path once. Without this, `Files::new` refuses the table as the crate
        // compiles, with a message that names no path.
        if seen.insert(path, file).is_some() {
            return Err(Refusal::Twice {
                path: path.to_owned(),
            });
        }
    }
    let lacks = |path: &str| Refusal::Required {
        path: path.to_owned(),
    };
    if let Some(path) = REQUIRED.iter().find(|path| !seen.contains_key(**path)) {
        return Err(lacks(path));
    }
    // The loop above requires the file, so this arm is a defensive copy of that rule.
    let Some(hashes) = seen.get(HASHES) else {
        return Err(lacks(HASHES));
    };
    let policy = Policy::write(&Hashes::read(hashes.body)?)?;
    let files: Vec<File<'a>> = seen.into_values().collect();
    let digest = digest(&files);
    Ok(Checked {
        files,
        policy,
        digest,
    })
}

/// The digest of `Checked::digest`, over files sorted by path.
fn digest(files: &[File<'_>]) -> [u8; 32] {
    let mut all = Sha256::new();
    for file in files {
        all.update(file.path.as_bytes());
        all.update([0]);
        all.update(file.sha256);
    }
    all.finalize().into()
}

/// `csp-hashes.json`: the hashes of the inline styles of the console. It names no script, because
/// the console runs no inline script (console ADR-045, ADR-351).
#[derive(Debug)]
pub struct Hashes {
    style: Vec<String>,
}

/// The file as it is written. A derived reader, so a duplicate key, an unknown key, a missing
/// key and a value of another type are each refused. A map of JSON keeps the last of two equal
/// keys, which let a first `script-src` hide.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHashes {
    #[serde(rename = "script-src")]
    script: Vec<String>,
    #[serde(rename = "style-src")]
    style: Vec<String>,
}

impl Hashes {
    /// One JSON object with exactly the keys `script-src` and `style-src`. `script-src` is an empty
    /// list, and `style-src` a list of `'sha256-<43 characters of base64>='`, the canonical base64
    /// of 32 bytes. So no file can put a script hash, `'unsafe-inline'`, a host or another keyword
    /// into the policy.
    pub fn read(bytes: &[u8]) -> Result<Hashes, Refusal> {
        // A derived reader also takes a list of the two values in order, which is no object.
        if bytes.trim_ascii_start().first() != Some(&b'{') {
            return Err(Refusal::HashesShape("is not one JSON object".to_owned()));
        }
        let raw: RawHashes =
            serde_json::from_slice(bytes).map_err(|e| Refusal::HashesSyntax(e.to_string()))?;
        if !raw.script.is_empty() {
            return Err(Refusal::HashesShape(
                "\"script-src\" is not empty, and the console runs no inline script".to_owned(),
            ));
        }
        check_hashes(&raw.style, "style-src")?;
        Ok(Hashes { style: raw.style })
    }
}

fn check_hashes(items: &[String], key: &str) -> Result<(), Refusal> {
    // 32 bytes are 43 characters of base64 and one `=`. The 43rd character carries two bits that
    // no byte uses, and canonical base64 writes them as zero.
    let hash = |text: &str| {
        text.strip_prefix("'sha256-")
            .and_then(|rest| rest.strip_suffix("='"))
            .is_some_and(|b64| {
                b64.len() == 43
                    && b64
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
                    && b64.ends_with(|c| "AEIMQUYcgkosw048".contains(c))
            })
    };
    match items.iter().position(|item| !hash(item)) {
        Some(at) => Err(Refusal::HashesShape(format!(
            "item {} of {key:?} is not 'sha256-<base64>'",
            at + 1
        ))),
        None => Ok(()),
    }
}

/// What comes before the style hashes, and what comes after them.
const POLICY_START: &str = "default-src 'self'; script-src 'self'; style-src 'self'";
const POLICY_END: &str =
    "; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

/// Past 16 KiB, a policy fails the build.
fn fits(bytes: usize, at: usize) -> Result<(), Refusal> {
    match bytes > POLICY_MAX {
        true => Err(Refusal::PolicyTooLong { at, bytes }),
        false => Ok(()),
    }
}

/// The value of `Content-Security-Policy` for every console file, on one line.
#[derive(Debug, PartialEq, Eq)]
pub struct Policy(String);

impl Policy {
    /// Writes the policy with the style hashes, in the order of the file. After each hash it
    /// measures the policy as it will end, so a long list stops at the first hash past 16 KiB and
    /// builds no long string.
    pub fn write(hashes: &Hashes) -> Result<Policy, Refusal> {
        let mut text = String::from(POLICY_START);
        for (at, hash) in hashes.style.iter().enumerate() {
            text.push(' ');
            text.push_str(hash);
            fits(text.len() + POLICY_END.len(), at + 1)?;
        }
        // With no hash, the policy is 135 bytes, so only a hash can pass the bound.
        text.push_str(POLICY_END);
        Ok(Policy(text))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether the policy is past 4 KiB, where `build.rs` prints a warning.
    pub fn warns(&self) -> bool {
        self.0.len() > POLICY_WARN
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    const STYLE: &str = "'sha256-abc+/0123456789abcdefghijABCDEFGHIJ01234568='";
    const CHUNK: &str = "_next/static/chunks/app/(dashboard)/page-1a2b.js";

    fn hashes_json(style: &str) -> String {
        format!(r#"{{"script-src": [], "style-src": [{style}]}}"#)
    }

    fn console() -> Vec<(String, Vec<u8>)> {
        vec![
            ("index.html".to_owned(), b"<html>home</html>".to_vec()),
            ("404.html".to_owned(), b"<html>missing</html>".to_vec()),
            (
                HASHES.to_owned(),
                hashes_json(&format!("\"{STYLE}\"")).into_bytes(),
            ),
            (CHUNK.to_owned(), b"console.log(1)".to_vec()),
            (
                "ja/ページ/index.html".to_owned(),
                b"<html>ja</html>".to_vec(),
            ),
        ]
    }

    fn checked(files: &[(String, Vec<u8>)]) -> Result<Checked<'_>, Refusal> {
        let files: Vec<(&[u8], &[u8])> = files
            .iter()
            .map(|(path, body)| (path.as_bytes(), body.as_slice()))
            .collect();
        // The paths and the bodies borrow from `files` of the caller, not from this list.
        check(&files)
    }

    fn rows(files: &[(String, Vec<u8>)]) -> Result<Vec<String>, Refusal> {
        Ok(checked(files)?
            .files
            .iter()
            .map(|file| format!("{} {}", file.path, file.content_type))
            .collect())
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn a_console_passes_sorted_and_typed() {
        let files = console();
        let checked = checked(&files).expect("the console passes");
        let rows: Vec<String> = checked
            .files
            .iter()
            .map(|file| format!("{} {}", file.path, file.content_type))
            .collect();
        assert_eq!(
            rows,
            [
                "404.html text/html; charset=utf-8",
                "_next/static/chunks/app/(dashboard)/page-1a2b.js text/javascript; charset=utf-8",
                "csp-hashes.json application/json",
                "index.html text/html; charset=utf-8",
                "ja/ページ/index.html text/html; charset=utf-8",
            ]
        );
        assert_eq!(checked.files[3].body, b"<html>home</html>");
        // `printf '%s' '<html>home</html>' | shasum -a 256`
        assert_eq!(hex(&checked.files[3].sha256[..8]), "9688652bae9c8806");
        assert_eq!(
            checked.policy.as_str(),
            "default-src 'self'; script-src 'self'; \
             style-src 'self' 'sha256-abc+/0123456789abcdefghijABCDEFGHIJ01234568='; object-src 'none'; \
             base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        );
        assert!(!checked.policy.warns());
    }

    /// No list decides any more: each file of the directory passes, if its name and its type do.
    #[test]
    fn the_walk_decides_which_files_pass() {
        let mut extra = console();
        extra.push(("more.js".to_owned(), b"more()".to_vec()));
        let passed = rows(&extra).expect("each file of the directory passes");
        assert_eq!(passed.len(), 6);
        assert!(passed.contains(&"more.js text/javascript; charset=utf-8".to_owned()));

        let mut twice = console();
        twice.push(twice[0].clone());
        assert_eq!(
            rows(&twice),
            Err(Refusal::Twice {
                path: "index.html".to_owned()
            })
        );

        let mut climbs = console();
        climbs.push(("a/../index.html".to_owned(), b"x".to_vec()));
        assert!(matches!(
            rows(&climbs),
            Err(Refusal::Name {
                rule: "has a `.` or `..` segment",
                ..
            })
        ));

        let mut untyped = console();
        untyped.push(("app.js.map".to_owned(), b"{}".to_vec()));
        assert_eq!(
            rows(&untyped),
            Err(Refusal::Type {
                path: "app.js.map".to_owned()
            })
        );
    }

    #[test]
    fn each_required_file_is_needed() {
        assert!(rows(&console()).is_ok());
        for required in ["index.html", "404.html", HASHES] {
            let mut short = console();
            short.retain(|(path, _)| path != required);
            assert_eq!(
                rows(&short),
                Err(Refusal::Required {
                    path: required.to_owned()
                }),
                "{required}"
            );
        }
        let text = Refusal::Required {
            path: HASHES.to_owned(),
        }
        .to_string();
        assert_eq!(
            text,
            "the console lacks \"csp-hashes.json\", which each console build writes. Build it \
             again with `just build-console`"
        );
    }

    /// The set of the literal: `404.html` `lost`, `a.js` `js`, `csp-hashes.json` with two empty
    /// lists, and `index.html` `home`. The literals come from the shell: for each file in order,
    /// `printf '%s\0' PATH`, then `printf '%s' BODY | sha256sum | xxd -r -p`, all through
    /// `sha256sum`.
    #[test]
    fn the_digest_names_the_set() {
        let hashes = r#"{"script-src": [], "style-src": []}"#;
        let set = |js: &str, body: &str| {
            vec![
                ("index.html".to_owned(), b"home".to_vec()),
                (js.to_owned(), body.as_bytes().to_vec()),
                (HASHES.to_owned(), hashes.as_bytes().to_vec()),
                ("404.html".to_owned(), b"lost".to_vec()),
            ]
        };
        let digest =
            |files: &[(String, Vec<u8>)]| checked(files).map(|checked| hex(&checked.digest));
        let base = set("a.js", "js");
        assert_eq!(
            digest(&base),
            Ok("f50cddd7aad7fd3de10c8ce42a917b9f860c9186a1c393be7170bf356bacebf4".to_owned())
        );
        assert_eq!(
            digest(&set("b.js", "js")),
            Ok("329e5d57b48ed131d45d896045cb80da34ad66617af7d617e4995b3acf3ecc17".to_owned())
        );
        let mut reversed = base.clone();
        reversed.reverse();
        assert_eq!(digest(&reversed), digest(&base));
        assert_ne!(digest(&set("a.js", "jS")), digest(&base));
        let mut more = base.clone();
        more.push(("b.js".to_owned(), Vec::new()));
        assert_ne!(digest(&more), digest(&base));
    }

    #[test]
    fn a_refusal_is_one_line() {
        for json in ["a\nb", "a\rb", "a\u{1b}b"] {
            let hashes = serde_json::json!({ "script-src": [], "style-src": [], json: [] });
            let refused = Hashes::read(hashes.to_string().as_bytes()).map(|_| ());
            let text = refused.map_err(|refusal| refusal.to_string());
            assert!(
                text.as_ref().is_err_and(|text| text.contains(r"a\")),
                "{text:?}"
            );
            assert!(text.is_err_and(|text| !text.contains(['\n', '\r', '\u{1b}'])));
        }
        let refusal = name(b"a\nb.js").map(|_| ());
        let text = refusal.map_err(|refusal| refusal.to_string());
        assert_eq!(
            text,
            Err(
                r#""a\nb.js": the name holds a control character or a format character"#.to_owned()
            )
        );
    }

    #[test]
    fn names_follow_the_rules() {
        let long = "a".repeat(509) + ".js";
        let refused: [(&[u8], &str); 19] = [
            (b"..", "has a `.` or `..` segment"),
            (b"a/../b.js", "has a `.` or `..` segment"),
            (b"./b.js", "has a `.` or `..` segment"),
            (
                b"a\x01b.js",
                "holds a control character or a format character",
            ),
            (
                b"a\x7fb.js",
                "holds a control character or a format character",
            ),
            (
                "a\u{85}b.js".as_bytes(),
                "holds a control character or a format character",
            ),
            (
                "a\u{200b}b.js".as_bytes(),
                "holds a control character or a format character",
            ),
            (
                "a\u{202e}b.js".as_bytes(),
                "holds a control character or a format character",
            ),
            (
                "\u{feff}a.js".as_bytes(),
                "holds a control character or a format character",
            ),
            (
                "a\u{e0041}.js".as_bytes(),
                "holds a control character or a format character",
            ),
            (b"a%2e.js", "holds `\\`, `%`, `?` or `#`"),
            (b"a\\b.js", "holds `\\`, `%`, `?` or `#`"),
            (b"a?b.js", "holds `\\`, `%`, `?` or `#`"),
            (b"a#b.js", "holds `\\`, `%`, `?` or `#`"),
            (b"/index.html", "has an empty segment"),
            (b"a//b.js", "has an empty segment"),
            (b"a/", "has an empty segment"),
            (b"\xffa.js", "is not UTF-8"),
            (b"", "has an empty segment"),
        ];
        for (path, rule) in refused {
            assert!(
                matches!(name(path), Err(Refusal::Name { rule: got, .. }) if got == rule),
                "{path:?}: {:?}",
                name(path)
            );
        }
        let longer = format!("a{long}");
        assert!(matches!(
            name(longer.as_bytes()),
            Err(Refusal::Name {
                rule: "is longer than 512 bytes",
                ..
            })
        ));
        for path in [
            long.as_str(),
            "ja/ページ.html",
            CHUNK,
            "a..b/.well.js",
            "a b/c.js",
            "e\u{301}.js",
        ] {
            assert_eq!(name(path.as_bytes()), Ok(path));
        }
    }

    /// For every string of up to five characters over an alphabet that holds each rule, a name
    /// that the rules take never has a `.`, `..` or empty segment, a control character, `%`, `?`
    /// or `#`. A space and a combining accent, as in the NFD form of `é`, are taken.
    #[test]
    fn a_taken_name_never_climbs_escapes_or_holds_a_control_character() {
        let alphabet = [
            'a', '.', '/', '%', '\u{1}', '(', 'é', '\\', '?', '#', ' ', '\u{301}',
        ];
        let mut names = vec![String::new()];
        let (mut taken, mut all, mut spaced, mut combined) = (0, 0, 0, 0);
        for _ in 0..5 {
            names = names
                .iter()
                .flat_map(|prefix| alphabet.iter().map(move |c| format!("{prefix}{c}")))
                .collect();
            for candidate in &names {
                all += 1;
                if let Ok(text) = name(candidate.as_bytes()) {
                    taken += 1;
                    spaced += usize::from(text.contains(' '));
                    combined += usize::from(text.contains('\u{301}'));
                    assert!(
                        text.split('/').all(|s| !matches!(s, "" | "." | "..")),
                        "{text:?}"
                    );
                    assert!(!text.contains(['%', '\\', '?', '#']), "{text:?}");
                    assert!(!text.chars().any(char::is_control), "{text:?}");
                }
            }
        }
        assert!(taken > 0 && taken < all, "{taken} of {all}");
        assert!(spaced > 0 && combined > 0, "{spaced} {combined}");
    }

    #[test]
    fn the_table_of_types_is_closed() {
        let table = [
            ("a/b.html", "text/html; charset=utf-8"),
            ("b.js", "text/javascript; charset=utf-8"),
            ("b.mjs", "text/javascript; charset=utf-8"),
            ("b.css", "text/css; charset=utf-8"),
            ("b.txt", "text/plain; charset=utf-8"),
            ("b.json", "application/json"),
            ("b.webmanifest", "application/manifest+json"),
            ("b.svg", "image/svg+xml"),
            ("b.ico", "image/x-icon"),
            ("b.png", "image/png"),
            ("b.webp", "image/webp"),
            ("b.woff2", "font/woff2"),
            ("b.woff", "font/woff"),
        ];
        for (path, want) in table {
            assert_eq!(content_type(path), Some(want), "{path}");
        }
        for path in ["LICENSE", "a.HTML", "a.htm", "a.js/b", "a.map", "a.wasm"] {
            assert_eq!(content_type(path), None, "{path}");
        }
    }

    #[test]
    fn the_hashes_hold_hashes_alone() {
        let body = |middle: &str| format!("'sha256-{}{middle}{}='", "A".repeat(20), "A".repeat(22));
        let lists = |style: Vec<String>| {
            serde_json::json!({ "script-src": [], "style-src": style }).to_string()
        };
        let read = |text: &str| Hashes::read(text.as_bytes()).map(|h| h.style);
        let last_w = format!("'sha256-{}w='", "A".repeat(42));
        assert_eq!(
            read(&lists(vec![STYLE.to_owned(), last_w.clone()])),
            Ok(vec![STYLE.to_owned(), last_w])
        );

        // A second item breaks the rule of a hash, so the first item, a good one, is no reason.
        let broken = [
            "'unsafe-inline'".to_owned(),
            "'unsafe-eval'".to_owned(),
            "https://cdn.example".to_owned(),
            format!("'sha256-{}='", "A".repeat(42)),
            format!("'sha256-{}='", "A".repeat(44)),
            body(""),
            body("-"),
            body("'"),
            body(";"),
            format!("'sha256-{}B='", "A".repeat(42)),
            format!("'sha256-{}+='", "A".repeat(42)),
            format!("'sha256-{}/='", "A".repeat(42)),
            format!("'sha384-{}='", "A".repeat(43)),
            format!("sha256-{}=", "A".repeat(43)),
        ];
        for hash in broken {
            let text = lists(vec![STYLE.to_owned(), hash.clone()]);
            let want = Refusal::HashesShape(
                r#"item 2 of "style-src" is not 'sha256-<base64>'"#.to_owned(),
            );
            assert_eq!(read(&text), Err(want), "{hash}");
        }
        assert_eq!(read(&lists(vec![])), Ok(vec![]));
        let spaced = format!(" \n\t\r{}", lists(vec![STYLE.to_owned()]));
        assert_eq!(read(&spaced), Ok(vec![STYLE.to_owned()]));

        // The shape of the file, and the start of what the reader says.
        let shapes = [
            (
                r#"{"script-src": ["'unsafe-inline'"], "script-src": [], "style-src": []}"#,
                "duplicate field `script-src`",
            ),
            (
                r#"{"script-src": [], "style-src": ["'unsafe-inline'"], "style-src": []}"#,
                "duplicate field `style-src`",
            ),
            (
                r#"{"script\u002dsrc": ["'unsafe-inline'"], "script-src": [], "style-src": []}"#,
                "duplicate field `script-src`",
            ),
            (
                r#"{"script-src": [], "style-src": [], "img-src": []}"#,
                "unknown field `img-src`",
            ),
            (r#"{"script-src": []}"#, "missing field `style-src`"),
            (r#"{"style-src": []}"#, "missing field `script-src`"),
            (
                r#"{"script-src": "x", "style-src": []}"#,
                "invalid type: string \"x\"",
            ),
            (
                r#"{"script-src": [1], "style-src": []}"#,
                "invalid type: integer `1`",
            ),
            (
                r#"[[], ["'sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='"]]"#,
                "is not one JSON object",
            ),
            (
                "\u{feff}{\"script-src\": [], \"style-src\": []}",
                "is not one JSON object",
            ),
            (
                r#"{"script-src\u0000": [], "script-src": [], "style-src": []}"#,
                "unknown field `script-src\u{0}`",
            ),
            (
                r#"{"script-src": [], "style-src": []} {}"#,
                "trailing characters",
            ),
        ];
        for (text, want) in shapes {
            let got = read(text);
            assert!(
                matches!(&got, Err(Refusal::HashesSyntax(message) | Refusal::HashesShape(message))
                    if message.starts_with(want)),
                "{text}: {got:?}"
            );
        }
    }

    /// The console runs no inline script, so `script-src` stays empty, whatever its items are.
    /// An edited page with an inline script and the hash of that script fails the build.
    #[test]
    fn the_hashes_name_no_script() {
        let script = "'sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='";
        let no_script = Err(Refusal::HashesShape(
            "\"script-src\" is not empty, and the console runs no inline script".to_owned(),
        ));
        for items in [
            serde_json::json!([script]),
            serde_json::json!(["'unsafe-inline'"]),
            serde_json::json!([script, script]),
        ] {
            let text = serde_json::json!({ "script-src": items, "style-src": [] }).to_string();
            assert_eq!(
                Hashes::read(text.as_bytes()).map(|h| h.style),
                no_script,
                "{text}"
            );
        }
        let control = serde_json::json!({ "script-src": [], "style-src": [STYLE] }).to_string();
        assert_eq!(
            Hashes::read(control.as_bytes()).map(|h| h.style),
            Ok(vec![STYLE.to_owned()])
        );

        // `printf '%s' 'go()' | openssl dgst -sha256 -binary | base64`
        let inline = "'sha256-5KYv+PUboo5h+0+YAtGRPbwv5d/QxzHslP4YGnUaxRw='";
        let mut edited = console();
        edited[0].1 = b"<html><script>go()</script></html>".to_vec();
        edited[2].1 = serde_json::json!({ "script-src": [inline], "style-src": [STYLE] })
            .to_string()
            .into();
        assert_eq!(rows(&edited), no_script);
    }

    #[test]
    fn the_policy_warns_past_4_kib_and_fails_past_16_kib() {
        assert!(!Policy("x".repeat(4096)).warns());
        assert!(Policy("x".repeat(4097)).warns());
        assert_eq!(fits(16384, 1), Ok(()));
        let past = |at, bytes| Err(Refusal::PolicyTooLong { at, bytes });
        assert_eq!(fits(16385, 1), past(1, 16385));

        // The fixed text is 135 bytes, and each hash adds 54.
        let policy = |style: usize| {
            Policy::write(&Hashes {
                style: vec![STYLE.to_owned(); style],
            })
        };
        let at = |n| policy(n).map(|p| (p.as_str().len(), p.warns()));
        assert_eq!(at(0), Ok((135, false)));
        assert_eq!(at(73), Ok((4077, false)));
        assert_eq!(at(74), Ok((4131, true)));
        assert_eq!(at(300), Ok((16335, true)));
        assert_eq!(at(301).map(|_| ()), past(301, 16389));
        // A long list stops at the first hash past the bound, not at the end of the list.
        assert_eq!(at(10_000).map(|_| ()), past(301, 16389));
    }

    #[test]
    fn the_bounds_hold_the_directory() {
        let names: Vec<String> = (0..=MAX_FILES).map(|n| format!("f{n}.js")).collect();
        let files: Vec<(&[u8], &[u8])> = names
            .iter()
            .map(|path| (path.as_bytes(), &b""[..]))
            .collect();
        assert_eq!(
            check(&files).map(|_| ()),
            Err(Refusal::TooMany { count: 4097 })
        );
        // At the bound the count passes, and the next check speaks.
        assert_eq!(
            check(&files[1..]).map(|_| ()),
            Err(Refusal::Required {
                path: "index.html".to_owned()
            })
        );

        let big = vec![0u8; MAX_BYTES];
        let one: [(&[u8], &[u8]); 2] = [(b"big.js", &big), (b"x.js", b"!")];
        assert_eq!(
            check(&one).map(|_| ()),
            Err(Refusal::TooLarge {
                bytes: 64 * 1024 * 1024 + 1
            })
        );
        assert_eq!(
            check(&one[..1]).map(|_| ()),
            Err(Refusal::Required {
                path: "index.html".to_owned()
            })
        );
    }

    /// The hashes come from the directory, so no cut of them may panic.
    #[test]
    fn no_cut_of_the_hashes_panics() {
        let hashes = hashes_json(&format!("\"{STYLE}\""));
        for end in 0..hashes.len() {
            assert!(Hashes::read(&hashes.as_bytes()[..end]).is_err(), "{end}");
        }
        assert!(Hashes::read(hashes.as_bytes()).is_ok());
    }
}
