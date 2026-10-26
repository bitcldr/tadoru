//! The checks of the console files: the pin, the rules of a name, the list, the bounds, the table
//! of types and the content security policy (`docs/10-web-console/01-console-listener.md`).
//!
//! Pure: the caller hands over the text of the pin and each file with its bytes. `build.rs` walks the directory and calls
//! these, so nothing here may panic, whatever a release download holds. A refusal prints each
//! value from the download with `{:?}`, so a message is one line with its control characters
//! escaped.
//!
//! The rules of a name are for a build on Linux or macOS. A build on Windows would also need to
//! refuse, among others, a drive prefix, the characters `:`, `"`, `<`, `>`, `|` and `*`, a segment
//! that ends in `.` or a space, and the reserved names of devices.

use std::collections::BTreeMap;

use sha2::{Digest, Sha256};

/// More files than this, in the pin or in the directory, fails the build.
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
/// The files that every console has.
const REQUIRED: [&str; 3] = ["index.html", "404.html", HASHES];

/// Why the console files cannot go into the build. Each one names the file it is about.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("console.toml does not read: {0:?}")]
    PinSyntax(String),
    #[error("console.toml: {0}")]
    PinShape(String),
    #[error("console.toml names the release {version:?} at {url:?}, and {rule}")]
    PinUrl {
        url: String,
        version: String,
        rule: &'static str,
    },
    #[error("{path:?}: the name {rule}")]
    Name { path: String, rule: &'static str },
    #[error("{path:?} comes twice")]
    Twice { path: String },
    #[error("{path:?} and {other:?} are one name where case does not count, as on macOS")]
    Case { path: String, other: String },
    #[error("{path:?} is a file, and {under:?} needs it to be a directory")]
    FileAndDirectory { path: String, under: String },
    #[error("console.toml does not list {path:?}, which every console has")]
    Required { path: String },
    #[error("{path:?} is not in the list of console.toml")]
    Unlisted { path: String },
    #[error("{path:?} is in the list of console.toml and not in the directory")]
    Missing { path: String },
    #[error("{path:?} does not have the SHA-256 that console.toml lists")]
    Changed { path: String },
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
        "the content security policy reaches {bytes} bytes at item {at} of {key:?}, and it may \
         be 16 KiB at most"
    )]
    PolicyTooLong {
        key: &'static str,
        at: usize,
        bytes: usize,
    },
    #[error(
        "{path:?} does not read: {error}. Write it with `scripts/fetch-console.sh --pin VERSION`"
    )]
    NoPin { path: String, error: String },
    #[error(
        "{path:?} holds no console. Run `scripts/fetch-console.sh`, or name an unpacked console \
         in TADORU_CONSOLE_DIR"
    )]
    NoDirectory { path: String },
    #[error("{path:?} is more than 8 MiB, the most that a pin holds")]
    PinTooLarge { path: String },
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
    #[error("the directory holds more than 4096 files and directories")]
    Entries,
}

/// `console.toml`: one release of the console, and every file of it with its SHA-256.
#[derive(Debug)]
pub struct Pin {
    version: String,
    url: String,
    files: BTreeMap<String, [u8; 32]>,
}

impl Pin {
    /// Reads the text of `console.toml`, and checks it as it reads it.
    pub fn read(text: &str) -> Result<Pin, Refusal> {
        let top: toml::Table =
            toml::from_str(text).map_err(|e| Refusal::PinSyntax(e.to_string()))?;
        only(&top, &["version", "url", "sha256", "file"], "the top")?;
        let version = string(&top, "version", "the top")?;
        let url = string(&top, "url", "the top")?;
        sha256(string(&top, "sha256", "the top")?, "the top")?;
        release(version, url).map_err(|rule| Refusal::PinUrl {
            url: url.to_owned(),
            version: version.to_owned(),
            rule,
        })?;

        let Some(list) = top.get("file").and_then(toml::Value::as_array) else {
            return Err(Refusal::PinShape(
                "the top needs `file` as a list".to_owned(),
            ));
        };
        if list.len() > MAX_FILES {
            return Err(Refusal::TooMany { count: list.len() });
        }
        let mut files = BTreeMap::new();
        // Each file and each directory by its folded form, with its first spelling, so two names
        // of one file on a file system that ignores case meet. A directory keeps a path under it.
        let mut folded: BTreeMap<String, &str> = BTreeMap::new();
        let mut directories: BTreeMap<String, (&str, &str)> = BTreeMap::new();
        for (at, entry) in list.iter().enumerate() {
            let at = format!("file {}", at + 1);
            let Some(entry) = entry.as_table() else {
                return Err(Refusal::PinShape(format!("{at} is not a table")));
            };
            only(entry, &["path", "sha256"], &at)?;
            let path = name(string(entry, "path", &at)?.as_bytes())?;
            content_type(path).ok_or_else(|| Refusal::Type {
                path: path.to_owned(),
            })?;
            let digest = sha256(string(entry, "sha256", &at)?, &at)?;
            if files.insert(path.to_owned(), digest).is_some() {
                return Err(Refusal::Twice {
                    path: path.to_owned(),
                });
            }
            if let Some(other) = folded.insert(fold(path), path) {
                return Err(Refusal::Case {
                    path: path.to_owned(),
                    other: other.to_owned(),
                });
            }
            for (end, _) in path.match_indices('/') {
                let directory = &path[..end];
                let (first, _) = *directories
                    .entry(fold(directory))
                    .or_insert((directory, path));
                if first != directory {
                    return Err(Refusal::Case {
                        path: directory.to_owned(),
                        other: first.to_owned(),
                    });
                }
            }
        }
        let both = folded
            .iter()
            .find_map(|(key, path)| directories.get(key).map(|(_, under)| (path, under)));
        if let Some((path, under)) = both {
            return Err(Refusal::FileAndDirectory {
                path: (*path).to_owned(),
                under: (*under).to_owned(),
            });
        }
        if let Some(path) = REQUIRED.iter().find(|path| !files.contains_key(**path)) {
            return Err(Refusal::Required {
                path: (*path).to_owned(),
            });
        }
        Ok(Pin {
            version: version.to_owned(),
            url: url.to_owned(),
            files,
        })
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn url(&self) -> &str {
        &self.url
    }
}

/// The version and the URL of the release, in the shape of a release of the console:
/// `https://<host>/<owner>/<repo>/releases/download/v<version>/tadoru-console-<version>.zip`.
fn release(version: &str, url: &str) -> Result<(), &'static str> {
    let version_ok = version.len() <= 64
        && version.starts_with(|c: char| c.is_ascii_digit())
        && !version.contains("..")
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-');
    if !version_ok {
        return Err(
            "the version is not up to 64 letters, digits, `.` and `-` from a digit, with no `..`",
        );
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err("the URL does not start with `https://`");
    };
    if url.contains(['?', '#']) {
        return Err("the URL holds a query or a fragment");
    }
    let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    // One dot at the end names the root of the DNS, and a downloader takes it.
    let host = host.strip_suffix('.').unwrap_or(host);
    let (host, port) = host
        .rsplit_once(':')
        .map_or((host, None), |(host, port)| (host, Some(port)));
    let label = |label: &str| {
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    // A number from 1 to 65535, which leading zeros do not change, as a downloader reads it.
    let port_ok = port.is_none_or(|port| {
        port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u16>().is_ok_and(|port| port != 0)
    });
    if !host.split('.').all(label) || !port_ok {
        return Err("the host of the URL is not labels of letters, digits and `-`, and a port");
    }
    let segment = |segment: &str| {
        !matches!(segment, "" | "." | "..")
            && segment
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    let (tag, file) = (
        format!("v{version}"),
        format!("tadoru-console-{version}.zip"),
    );
    let path_ok = matches!(
        path.split('/').collect::<Vec<_>>()[..],
        ["", owner, repo, "releases", "download", at, named]
            if segment(owner) && segment(repo) && at == tag && named == file
    );
    if !path_ok {
        return Err("the path of the URL is not \
             `/<owner>/<repo>/releases/download/v<version>/tadoru-console-<version>.zip`");
    }
    Ok(())
}

fn only(table: &toml::Table, keys: &[&str], at: &str) -> Result<(), Refusal> {
    match table.keys().find(|key| !keys.contains(&key.as_str())) {
        Some(key) => Err(Refusal::PinShape(format!(
            "{at} has the unknown key {key:?}"
        ))),
        None => Ok(()),
    }
}

fn string<'t>(table: &'t toml::Table, key: &str, at: &str) -> Result<&'t str, Refusal> {
    table
        .get(key)
        .and_then(toml::Value::as_str)
        .ok_or_else(|| Refusal::PinShape(format!("{at} needs `{key}` as a string")))
}

/// 64 lower case hexadecimal digits, as `sha256sum` writes them.
fn sha256(hex: &str, at: &str) -> Result<[u8; 32], Refusal> {
    let refuse = || Refusal::PinShape(format!("{at} needs `sha256` as 64 lower case hex digits"));
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    if hex.len() != 64 {
        return Err(refuse());
    }
    let mut out = [0u8; 32];
    let (pairs, _) = hex.as_bytes().as_chunks::<2>();
    for (byte, &[high, low]) in out.iter_mut().zip(pairs) {
        *byte = (nibble(high).ok_or_else(refuse)? << 4) | nibble(low).ok_or_else(refuse)?;
    }
    Ok(out)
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

/// Approximates the case folding of a file system that ignores case, such as APFS on macOS:
/// lower case, upper case, then lower case, so `ſ` meets `s` and `ς` meets `σ`. It does no NFC.
fn fold(text: &str) -> String {
    text.to_lowercase().to_uppercase().to_lowercase()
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

/// The files that the checks passed, sorted by path, and the policy.
#[derive(Debug)]
pub struct Checked<'a> {
    pub files: Vec<File<'a>>,
    pub policy: Policy,
}

/// Matches the files of a directory with the list of the pin. The list decides: a file that the
/// pin lacks, a listed file that is missing and a digest that differs each fail. It takes bodies
/// already read, so the walk of `build.rs` must stop at 4097 entries, and at 64 MiB by the sizes
/// of the metadata, before it reads a body.
pub fn check<'a>(pin: &Pin, files: &[(&'a [u8], &'a [u8])]) -> Result<Checked<'a>, Refusal> {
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
        match pin.files.get(path) {
            None => {
                return Err(Refusal::Unlisted {
                    path: path.to_owned(),
                });
            }
            Some(listed) if *listed != sha256 => {
                return Err(Refusal::Changed {
                    path: path.to_owned(),
                });
            }
            Some(_) => {}
        }
        if seen
            .insert(
                path,
                File {
                    path,
                    body,
                    content_type,
                    sha256,
                },
            )
            .is_some()
        {
            return Err(Refusal::Twice {
                path: path.to_owned(),
            });
        }
    }
    if let Some(path) = pin
        .files
        .keys()
        .find(|path| !seen.contains_key(path.as_str()))
    {
        return Err(Refusal::Missing { path: path.clone() });
    }
    // `Pin::read` already requires the file and the loop above requires each listed file, so this
    // arm is a defensive copy of that rule rather than a case of its own.
    let Some(hashes) = seen.get(HASHES) else {
        return Err(Refusal::Missing {
            path: HASHES.to_owned(),
        });
    };
    let policy = Policy::write(&Hashes::read(hashes.body)?)?;
    Ok(Checked {
        files: seen.into_values().collect(),
        policy,
    })
}

/// `csp-hashes.json`: the hashes of the inline scripts and styles of the console.
#[derive(Debug)]
pub struct Hashes {
    script: Vec<String>,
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
    /// One JSON object with exactly the keys `script-src` and `style-src`, each a list of
    /// `'sha256-<43 characters of base64>='`, the canonical base64 of 32 bytes. So no release can
    /// put `'unsafe-inline'`, a host or another keyword into the policy.
    pub fn read(bytes: &[u8]) -> Result<Hashes, Refusal> {
        // A derived reader also takes a list of the two values in order, which is no object.
        if bytes.trim_ascii_start().first() != Some(&b'{') {
            return Err(Refusal::HashesShape("is not one JSON object".to_owned()));
        }
        let raw: RawHashes =
            serde_json::from_slice(bytes).map_err(|e| Refusal::HashesSyntax(e.to_string()))?;
        check_hashes(&raw.script, "script-src")?;
        check_hashes(&raw.style, "style-src")?;
        Ok(Hashes {
            script: raw.script,
            style: raw.style,
        })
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

/// What comes after the script hashes, and what comes after the style hashes.
const STYLE_START: &str = "; style-src 'self'";
const POLICY_END: &str =
    "; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

/// Adds each hash of one list. After each one it measures the policy as it will end, with `rest`
/// bytes still to come, so a long list stops at the first hash past the bound and builds no long
/// string.
fn push_hashes(
    text: &mut String,
    hashes: &[String],
    key: &'static str,
    rest: usize,
) -> Result<(), Refusal> {
    for (at, hash) in hashes.iter().enumerate() {
        text.push(' ');
        text.push_str(hash);
        fits(text.len() + rest, key, at + 1)?;
    }
    Ok(())
}

/// Past 16 KiB, a policy fails the build.
fn fits(bytes: usize, key: &'static str, at: usize) -> Result<(), Refusal> {
    match bytes > POLICY_MAX {
        true => Err(Refusal::PolicyTooLong { key, at, bytes }),
        false => Ok(()),
    }
}

/// The value of `Content-Security-Policy` for every console file, on one line.
#[derive(Debug, PartialEq, Eq)]
pub struct Policy(String);

impl Policy {
    /// Writes the policy with the two lists of the hashes, in the order of the file. Past 16 KiB it
    /// fails.
    pub fn write(hashes: &Hashes) -> Result<Policy, Refusal> {
        let mut text = String::from("default-src 'self'; script-src 'self'");
        let rest = STYLE_START.len() + POLICY_END.len();
        push_hashes(&mut text, &hashes.script, "script-src", rest)?;
        text.push_str(STYLE_START);
        push_hashes(&mut text, &hashes.style, "style-src", POLICY_END.len())?;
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

    const SCRIPT: &str = "'sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='";
    const STYLE: &str = "'sha256-abc+/0123456789abcdefghijABCDEFGHIJ01234568='";
    const CHUNK: &str = "_next/static/chunks/app/(dashboard)/page-1a2b.js";
    const URL: &str = "https://github.com/TadoruDNS/tadoru-console/releases/download/v0.1.0/tadoru-console-0.1.0.zip";

    fn hashes_json(script: &str, style: &str) -> String {
        format!(r#"{{"script-src": [{script}], "style-src": [{style}]}}"#)
    }

    fn console() -> Vec<(String, Vec<u8>)> {
        vec![
            ("index.html".to_owned(), b"<html>home</html>".to_vec()),
            ("404.html".to_owned(), b"<html>missing</html>".to_vec()),
            (
                HASHES.to_owned(),
                hashes_json(&format!("\"{SCRIPT}\""), &format!("\"{STYLE}\"")).into_bytes(),
            ),
            (CHUNK.to_owned(), b"console.log(1)".to_vec()),
            (
                "ja/ページ/index.html".to_owned(),
                b"<html>ja</html>".to_vec(),
            ),
        ]
    }

    fn pin_text(files: &[(String, Vec<u8>)]) -> String {
        let zip = "0f".repeat(32);
        let mut text = format!("version = \"0.1.0\"\nurl = \"{URL}\"\nsha256 = \"{zip}\"\n");
        for (path, body) in files {
            let hex: String = Sha256::digest(body)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            text.push_str(&format!(
                "\n[[file]]\npath = \"{path}\"\nsha256 = \"{hex}\"\n"
            ));
        }
        text
    }

    fn with(extra: &[&str]) -> String {
        let mut files = console();
        files.extend(extra.iter().map(|path| ((*path).to_owned(), b"x".to_vec())));
        pin_text(&files)
    }

    fn run(pin: &[(String, Vec<u8>)], files: &[(String, Vec<u8>)]) -> Result<Vec<String>, Refusal> {
        let pin = Pin::read(&pin_text(pin))?;
        let files: Vec<(&[u8], &[u8])> = files
            .iter()
            .map(|(path, body)| (path.as_bytes(), body.as_slice()))
            .collect();
        let checked = check(&pin, &files)?;
        Ok(checked
            .files
            .iter()
            .map(|file| format!("{} {}", file.path, file.content_type))
            .collect())
    }

    #[test]
    fn a_pinned_console_passes_sorted_and_typed() {
        let files = console();
        let pin = Pin::read(&pin_text(&files)).expect("the pin reads");
        assert_eq!(pin.version(), "0.1.0");
        assert!(pin.url().ends_with("/v0.1.0/tadoru-console-0.1.0.zip"));
        let list: Vec<(&[u8], &[u8])> = files
            .iter()
            .map(|(path, body)| (path.as_bytes(), body.as_slice()))
            .collect();
        let checked = check(&pin, &list).expect("the console passes");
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
        let tag: String = checked.files[3].sha256[..8]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(tag, "9688652bae9c8806");
        assert_eq!(
            checked.policy.as_str(),
            "default-src 'self'; script-src 'self' 'sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='; \
             style-src 'self' 'sha256-abc+/0123456789abcdefghijABCDEFGHIJ01234568='; object-src 'none'; \
             base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
        );
        assert!(!checked.policy.warns());
    }

    #[test]
    fn a_pin_reads_with_its_release_and_its_files() {
        let pin = Pin::read(&pin_text(&console())).expect("the pin reads");
        assert_eq!(pin.version(), "0.1.0");
        assert_eq!(pin.url(), URL);
        let paths: Vec<&str> = pin.files.keys().map(String::as_str).collect();
        let listed = [
            "404.html",
            CHUNK,
            HASHES,
            "index.html",
            "ja/ページ/index.html",
        ];
        assert_eq!(paths, listed);
        // `printf '%s' '<html>home</html>' | shasum -a 256`
        let index = [
            0x96, 0x88, 0x65, 0x2b, 0xae, 0x9c, 0x88, 0x06, 0xe4, 0xe0, 0xed, 0x85, 0x97, 0xb6,
            0xa7, 0xd8, 0x25, 0xee, 0x36, 0x14, 0x31, 0x16, 0xa3, 0xe0, 0x38, 0xaf, 0x2c, 0xc6,
            0x63, 0x41, 0x1f, 0x77,
        ];
        assert_eq!(pin.files.get("index.html"), Some(&index));
    }

    #[test]
    fn the_list_decides_which_files_pass() {
        let pinned = console();
        let mut extra = console();
        extra.push(("stray.js".to_owned(), b"evil()".to_vec()));
        assert_eq!(
            run(&pinned, &extra),
            Err(Refusal::Unlisted {
                path: "stray.js".to_owned()
            })
        );

        let mut short = console();
        short.retain(|(path, _)| path != CHUNK);
        assert_eq!(
            run(&pinned, &short),
            Err(Refusal::Missing {
                path: CHUNK.to_owned()
            })
        );

        let mut changed = console();
        changed[3].1 = b"console.log(2)".to_vec();
        assert_eq!(
            run(&pinned, &changed),
            Err(Refusal::Changed {
                path: CHUNK.to_owned()
            })
        );

        let mut twice = console();
        twice.push(twice[0].clone());
        assert_eq!(
            run(&pinned, &twice),
            Err(Refusal::Twice {
                path: "index.html".to_owned()
            })
        );

        let mut climbs = console();
        climbs.push(("a/../index.html".to_owned(), b"x".to_vec()));
        assert!(matches!(
            run(&pinned, &climbs),
            Err(Refusal::Name {
                rule: "has a `.` or `..` segment",
                ..
            })
        ));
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

    #[test]
    fn a_refusal_is_one_line() {
        let good = pin_text(&console());
        for (json, toml) in [
            ("a\nb", r"a\nb"),
            ("a\rb", r"a\rb"),
            ("a\u{1b}b", r"a\u001Bb"),
        ] {
            let hashes = serde_json::json!({ "script-src": [], "style-src": [], json: [] });
            let refused = Hashes::read(hashes.to_string().as_bytes()).map(|_| ());
            let pin = Pin::read(&format!("\"{toml}\" = 1\n{good}")).map(|_| ());
            for refusal in [refused, pin] {
                let text = refusal.map_err(|refusal| refusal.to_string());
                assert!(
                    text.as_ref().is_err_and(|text| text.contains(r"a\")),
                    "{text:?}"
                );
                assert!(text.is_err_and(|text| !text.contains(['\n', '\r', '\u{1b}'])));
            }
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
    fn the_url_names_one_release() {
        // The version, the URL and the rule that refuses them. `~` is `/o/r/releases/download`.
        let cases = [
            "0.1.0|https://example.test/other.zip#~/v0.1.0/tadoru-console-0.1.0.zip|query",
            "0.1.0|https://example.test/other.zip?~/v0.1.0/tadoru-console-0.1.0.zip|query",
            "0.1.0|https://~/v0.1.0/tadoru-console-0.1.0.zip|host",
            "0.1.0|https://github.com@evil.example~/v0.1.0/tadoru-console-0.1.0.zip|host",
            "0.1.0|https://:~/v0.1.0/tadoru-console-0.1.0.zip|host",
            "0.1.0|https://...~/v0.1.0/tadoru-console-0.1.0.zip|host",
            "0.1.0|https://h:abc~/v0.1.0/tadoru-console-0.1.0.zip|host",
            "0.1.0|https://h:a:b~/v0.1.0/tadoru-console-0.1.0.zip|host",
            "0.1.0|https://h:123456~/v0.1.0/tadoru-console-0.1.0.zip|host",
            "0.1.0|https://h:0~/v0.1.0/tadoru-console-0.1.0.zip|host",
            "0.1.0|https://h:65536~/v0.1.0/tadoru-console-0.1.0.zip|host",
            "0.1.0|https://h:+1~/v0.1.0/tadoru-console-0.1.0.zip|host",
            "0.1.0|https://h..~/v0.1.0/tadoru-console-0.1.0.zip|host",
            "0.1.0|https://a..b~/v0.1.0/tadoru-console-0.1.0.zip|host",
            "0.1.0|https://[::1]~/v0.1.0/tadoru-console-0.1.0.zip|host",
            "0.1.0|https://h~/other/v0.1.0/tadoru-console-0.1.0.zip|path",
            "0.1.0|https://h~/v0.2.0/tadoru-console-0.1.0.zip|path",
            "0.1.0|https://h/o/releases/download/v0.1.0/tadoru-console-0.1.0.zip|path",
            "0.1.0|https://h/../r/releases/download/v0.1.0/tadoru-console-0.1.0.zip|path",
            "0.1.0|https://h/o/./releases/download/v0.1.0/tadoru-console-0.1.0.zip|path",
            "0.1.0|https://h/o/a b/releases/download/v0.1.0/tadoru-console-0.1.0.zip|path",
            "0.1.0|https://h~/v0.1.0/tadoru-console-0.1.0.zip.txt|path",
            "0.1.0|https://h~/v0.1.0/tadoru-console-0.1.0.zip/|path",
            "0.1.0|http://h~/v0.1.0/tadoru-console-0.1.0.zip|scheme",
            "..|https://h~/v../tadoru-console-...zip|version",
            "-1|https://h~/v-1/tadoru-console--1.zip|version",
            "--pin|https://h~/v--pin/tadoru-console---pin.zip|version",
            "|https://h~/v/tadoru-console-.zip|version",
            "1..2|https://h~/v1..2/tadoru-console-1..2.zip|version",
            "0.1.0/x|https://h~/v0.1.0/x/tadoru-console-0.1.0/x.zip|version",
        ];
        let rule = |r: &str| match r {
            "query" => "the URL holds a query or a fragment",
            "host" => "the host of the URL is not labels of letters, digits and `-`, and a port",
            "path" => {
                "the path of the URL is not \
                 `/<owner>/<repo>/releases/download/v<version>/tadoru-console-<version>.zip`"
            }
            "scheme" => "the URL does not start with `https://`",
            _ => {
                "the version is not up to 64 letters, digits, `.` and `-` from a digit, with no `..`"
            }
        };
        for case in cases {
            let case = case.replace('~', "/o/r/releases/download");
            let [version, url, want] = case.splitn(3, '|').collect::<Vec<_>>()[..] else {
                panic!("{case}");
            };
            assert_eq!(release(version, url), Err(rule(want)), "{url}");
        }
        let at = |version: &str, host: &str| {
            let file = format!("v{version}/tadoru-console-{version}.zip");
            release(
                version,
                &format!("https://{host}/o/r/releases/download/{file}"),
            )
        };
        let long = format!("1{}", "0".repeat(63));
        assert_eq!(at(&long, "h"), Ok(()));
        assert_eq!(at(&format!("1{long}"), "h"), Err(rule("version")));
        assert_eq!(at("1.0.0-rc.1", "h-1.example:443"), Ok(()));
        assert_eq!(at("0.1.0", "h:1"), Ok(()));
        assert_eq!(at("0.1.0", "h:65535"), Ok(()));
        assert_eq!(at("0.1.0", "h:000443"), Ok(()));
        assert_eq!(at("0.1.0", "github.com."), Ok(()));
        assert_eq!(release("0.1.0", URL), Ok(()));
        let named =
            "https://h/Tadoru-DNS/tadoru_console.v2/releases/download/v1/tadoru-console-1.zip";
        assert_eq!(release("1", named), Ok(()));

        let good = pin_text(&console());
        let moved = good.replace("download/v0.1.0", "download/other/v0.1.0");
        let want = Refusal::PinUrl {
            url: URL.replace("download/v0.1.0", "download/other/v0.1.0"),
            version: "0.1.0".to_owned(),
            rule: rule("path"),
        };
        assert_eq!(Pin::read(&moved).map(|_| ()), Err(want));
    }

    #[test]
    fn the_pin_is_checked_as_it_is_read() {
        let good = pin_text(&console());
        let digest = Sha256::digest(b"<html>home</html>")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let shape = |text: String| match Pin::read(&text) {
            Err(Refusal::PinShape(message)) => message,
            other => panic!("{other:?} for {text}"),
        };
        assert_eq!(
            shape(good.replacen("0f0f", "0F0F", 1)),
            "the top needs `sha256` as 64 lower case hex digits"
        );
        assert_eq!(
            shape(good.replace(&digest, &digest[1..])),
            "file 1 needs `sha256` as 64 lower case hex digits"
        );
        assert_eq!(
            shape(good.replace(&digest, &format!("g{}", &digest[1..]))),
            "file 1 needs `sha256` as 64 lower case hex digits"
        );
        assert_eq!(
            shape(good.replacen("[[file]]\n", "[[file]]\nmode = \"x\"\n", 1)),
            "file 1 has the unknown key \"mode\""
        );
        assert_eq!(
            shape(format!("mode = 1\n{good}")),
            "the top has the unknown key \"mode\""
        );
        assert_eq!(
            shape(good.replace("[[file]]", "[[files]]")),
            "the top has the unknown key \"files\""
        );
        let head = &good[..good.find("\n[[file]]").unwrap_or(0)];
        assert_eq!(shape(head.to_owned()), "the top needs `file` as a list");
        assert_eq!(
            shape(format!("{head}\nfile = 1")),
            "the top needs `file` as a list"
        );
        assert_eq!(
            shape(format!("{head}\nfile = [1]")),
            "file 1 is not a table"
        );
        assert_eq!(
            shape(good.replace("version = \"0.1.0\"", "version = 1")),
            "the top needs `version` as a string"
        );

        let refuse = |text: &str, want: &str| {
            let got = Pin::read(text)
                .map(|_| ())
                .map_err(|refusal| refusal.to_string());
            assert!(
                got.as_ref().is_err_and(|got| got.starts_with(want)),
                "{got:?}, not {want}"
            );
        };
        refuse(
            &good.replacen("\"index.html\"", "\"index.htm\"", 1),
            r#""index.htm" has no type"#,
        );
        refuse(
            &good.replacen("\"404.html\"", "\"index.html\"", 1),
            r#""index.html" comes twice"#,
        );
        // The paths added to the console, and the start of the refusal.
        let refused: [(&[&str], &str); 15] = [
            (
                &["../x.js"],
                r#""../x.js": the name has a `.` or `..` segment"#,
            ),
            (
                &["/index.html"],
                r#""/index.html": the name has an empty segment"#,
            ),
            (
                &["App.js", "app.js"],
                r#""app.js" and "App.js" are one name"#,
            ),
            (
                &["app.js", "App.js"],
                r#""App.js" and "app.js" are one name"#,
            ),
            (&["s.js", "ſ.js"], r#""ſ.js" and "s.js" are one name"#),
            (
                &["aΣ/b.js", "aσ/b.js"],
                r#""aσ/b.js" and "aΣ/b.js" are one name"#,
            ),
            (
                &["aσ/b.js", "aς/b.js"],
                r#""aς/b.js" and "aσ/b.js" are one name"#,
            ),
            (&["A/b.js", "a/c.js"], r#""a" and "A" are one name"#),
            (&["x/A/b.js", "x/a/c.js"], r#""x/a" and "x/A" are one name"#),
            (
                &["a.js", "a.js/b.js"],
                r#""a.js" is a file, and "a.js/b.js""#,
            ),
            (
                &["a.js/b.js", "a.js"],
                r#""a.js" is a file, and "a.js/b.js""#,
            ),
            (
                &["A.js", "a.js/b.js"],
                r#""A.js" is a file, and "a.js/b.js""#,
            ),
            (
                &["s.js", "ſ.js/b.js"],
                r#""s.js" is a file, and "ſ.js/b.js""#,
            ),
            (
                &["ſ.js/b.js", "S.js"],
                r#""S.js" is a file, and "ſ.js/b.js""#,
            ),
            (
                &["a/b.js", "a/c.js/d.js", "a/c.js"],
                r#""a/c.js" is a file, and "a/c.js/d.js""#,
            ),
        ];
        for (paths, want) in refused {
            refuse(&with(paths), want);
        }
        assert!(Pin::read(&with(&["a.js", "a.jsx/b.js", "a.js-b/c.js"])).is_ok());
        let syntax = Pin::read("[x")
            .map(|_| ())
            .map_err(|refusal| refusal.to_string());
        assert!(
            syntax
                .as_ref()
                .is_err_and(|text| text.starts_with("console.toml does not read: \""))
        );
        assert!(syntax.is_err_and(|text| !text.contains('\n')));
        let mut no_404 = console();
        no_404.remove(1);
        assert_eq!(
            Pin::read(&pin_text(&no_404)).map(|_| ()),
            Err(Refusal::Required {
                path: "404.html".to_owned()
            })
        );
    }

    #[test]
    fn the_hashes_hold_hashes_alone() {
        let body = |middle: &str| format!("'sha256-{}{middle}{}='", "A".repeat(20), "A".repeat(22));
        let lists = |script: Vec<String>, style: Vec<String>| {
            serde_json::json!({ "script-src": script, "style-src": style }).to_string()
        };
        let read = |text: &str| Hashes::read(text.as_bytes()).map(|h| (h.script, h.style));
        let last_w = format!("'sha256-{}w='", "A".repeat(42));
        assert_eq!(
            read(&lists(
                vec![SCRIPT.to_owned(), last_w.clone()],
                vec![STYLE.to_owned()]
            )),
            Ok((vec![SCRIPT.to_owned(), last_w], vec![STYLE.to_owned()]))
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
            let text = lists(vec![SCRIPT.to_owned(), hash.clone()], vec![]);
            let want = Refusal::HashesShape(
                r#"item 2 of "script-src" is not 'sha256-<base64>'"#.to_owned(),
            );
            assert_eq!(read(&text), Err(want), "{hash}");
            let text = lists(vec![], vec![hash.clone()]);
            let want = Refusal::HashesShape(
                r#"item 1 of "style-src" is not 'sha256-<base64>'"#.to_owned(),
            );
            assert_eq!(read(&text), Err(want), "{hash}");
        }
        assert_eq!(read(&lists(vec![], vec![])), Ok((vec![], vec![])));
        let spaced = format!(" \n\t\r{}", lists(vec![SCRIPT.to_owned()], vec![]));
        assert_eq!(read(&spaced), Ok((vec![SCRIPT.to_owned()], vec![])));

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
            (
                r#"{"script-src": "x", "style-src": []}"#,
                "invalid type: string \"x\"",
            ),
            (
                r#"{"script-src": [1], "style-src": []}"#,
                "invalid type: integer `1`",
            ),
            (
                r#"[["'sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='"], []]"#,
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

    #[test]
    fn the_policy_warns_past_4_kib_and_fails_past_16_kib() {
        assert!(!Policy("x".repeat(4096)).warns());
        assert!(Policy("x".repeat(4097)).warns());
        assert_eq!(fits(16384, "script-src", 1), Ok(()));
        let past = |key, at, bytes| Err(Refusal::PolicyTooLong { key, at, bytes });
        assert_eq!(fits(16385, "script-src", 1), past("script-src", 1, 16385));

        // The fixed text is 135 bytes, and each hash adds 54.
        let policy = |script: usize, style: usize| {
            Policy::write(&Hashes {
                script: vec![SCRIPT.to_owned(); script],
                style: vec![STYLE.to_owned(); style],
            })
        };
        let at = |n| policy(n, 0).map(|p| (p.as_str().len(), p.warns()));
        assert_eq!(at(73), Ok((4077, false)));
        assert_eq!(at(74), Ok((4131, true)));
        assert_eq!(at(300), Ok((16335, true)));
        assert_eq!(at(301).map(|_| ()), past("script-src", 301, 16389));
        // A long list stops at the first hash past the bound, not at the end of the list.
        assert_eq!(at(10_000).map(|_| ()), past("script-src", 301, 16389));
        assert_eq!(policy(0, 10_000).map(|_| ()), past("style-src", 301, 16389));
        assert_eq!(
            policy(200, 10_000).map(|_| ()),
            past("style-src", 101, 16389)
        );
        assert_eq!(policy(200, 100).map(|p| p.as_str().len()), Ok(16335));
    }

    #[test]
    fn the_bounds_hold_the_directory() {
        let pin = Pin::read(&pin_text(&console())).expect("the pin reads");
        let names: Vec<String> = (0..=MAX_FILES).map(|n| format!("f{n}.js")).collect();
        let files: Vec<(&[u8], &[u8])> = names
            .iter()
            .map(|path| (path.as_bytes(), &b""[..]))
            .collect();
        assert_eq!(
            check(&pin, &files).map(|_| ()),
            Err(Refusal::TooMany { count: 4097 })
        );
        assert_eq!(
            check(&pin, &files[1..]).map(|_| ()),
            Err(Refusal::Unlisted {
                path: "f1.js".to_owned()
            })
        );

        let big = vec![0u8; MAX_BYTES];
        let one: [(&[u8], &[u8]); 2] = [(b"big.js", &big), (b"x.js", b"!")];
        assert_eq!(
            check(&pin, &one).map(|_| ()),
            Err(Refusal::TooLarge {
                bytes: 64 * 1024 * 1024 + 1
            })
        );
        assert_eq!(
            check(&pin, &one[..1]).map(|_| ()),
            Err(Refusal::Unlisted {
                path: "big.js".to_owned()
            })
        );
    }

    #[test]
    fn a_pin_lists_4096_files_at_most() {
        let listed = |count: usize| {
            let mut files = console();
            files.extend((files.len()..count).map(|n| (format!("f{n}.js"), Vec::new())));
            Pin::read(&pin_text(&files)).map(|pin| pin.files.len())
        };
        assert_eq!(listed(4096), Ok(4096));
        assert_eq!(listed(4097), Err(Refusal::TooMany { count: 4097 }));
    }

    /// The pin at this path, or `None` where no file is there. Any other error of the read, such
    /// as bytes that are not UTF-8, is a failure, like a refusal of the reader.
    fn committed(path: &std::path::Path) -> Result<Option<Pin>, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => Pin::read(&text)
                .map(Some)
                .map_err(|refusal| format!("{}: {refusal}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("{}: {e}", path.display())),
        }
    }

    /// The pin in the repository, once there is one, is a pin that the reader takes, so no change
    /// of it can wait for the build with the feature to fail.
    #[test]
    fn the_committed_pin_reads() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("console.toml");
        if let Err(message) = committed(&path) {
            panic!("{message}");
        }
    }

    /// `scripts/pin-local-console.sh` marks the pin it writes with `# A LOCAL PIN` on the first
    /// line. A pin that git tracks must not carry the mark. The test is skipped where git is not
    /// there, or where the pin is not tracked.
    #[test]
    fn a_tracked_pin_is_not_a_local_pin() {
        let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let tracked = std::process::Command::new("git")
            .args(["ls-files", "--error-unmatch", "console.toml"])
            .current_dir(directory)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        if !tracked.is_ok_and(|status| status.success()) {
            return;
        }
        let text = std::fs::read_to_string(directory.join("console.toml")).expect("the pin");
        assert!(
            !text.starts_with("# A LOCAL PIN"),
            "console.toml is tracked and holds a local pin. Put the real one back with \
             `git checkout crates/console-files/console.toml`"
        );
    }

    #[test]
    fn only_a_missing_pin_is_no_pin() {
        let directory = tempfile::tempdir().expect("a temporary directory");
        let path = directory.path().join("console.toml");
        assert!(matches!(committed(&path), Ok(None)));
        std::fs::write(&path, b"version = \"0.1.0\xff\"\n").expect("the pin");
        assert!(committed(&path).is_err(), "bytes that are not UTF-8 fail");
        std::fs::write(&path, pin_text(&console())).expect("the pin");
        assert!(matches!(committed(&path), Ok(Some(_))));
    }

    /// The pin and the hashes come from a release download, so no cut of them may panic. A cut of
    /// the pin that reads is one that ends between two whole entries, after the three that every
    /// console has, so it holds three or four of the five files.
    #[test]
    fn no_cut_of_the_pin_or_the_hashes_panics() {
        let pin = pin_text(&console());
        for end in (0..pin.trim_end().len()).filter(|end| pin.is_char_boundary(*end)) {
            if let Ok(read) = Pin::read(&pin[..end]) {
                assert!(matches!(read.files.len(), 3 | 4), "{end}");
            }
        }
        let hashes = hashes_json(&format!("\"{SCRIPT}\""), &format!("\"{STYLE}\""));
        for end in 0..hashes.len() {
            assert!(Hashes::read(&hashes.as_bytes()[..end]).is_err(), "{end}");
        }
    }
}
