//! A smoke check that the content security policy of the embedded console names each inline script
//! and style of its pages (`docs/10-web-console/01-console-listener.md`, "The content security
//! policy").
//!
//! The policy comes from `csp-hashes.json` of the console release, and the pages come from the same
//! release. A hash that the console build forgot blocks a script in the browser, and the page stays
//! blank. So the test of a build with the feature `console` reads every `.html` file of
//! `Files::embedded()`, hashes each inline script and style, and looks for the hash in the policy.
//!
//! This is a smoke check of the real export, not an HTML parser. It takes each `<script>` with no
//! `src` and with no `type`, an empty one, a JavaScript type or `module`, and its text up to the
//! next `</script`. It does the same for `<style>`. It can miss a script that a browser runs in
//! unusual markup, such as a script inside a comment that does not end where it looks to. The live
//! check in a browser, the last task of the feature file, is the guard against that.

#![allow(clippy::expect_used, clippy::unwrap_used)]

/// One inline element of a page: a script or a style, and its text.
#[derive(Debug, PartialEq, Eq)]
enum Inline {
    Script(String),
    Style(String),
}

/// The inline scripts and styles of `html`, in their order, with CR LF and a lone CR read as LF,
/// as the HTML parser reads them. An element with no text is left out.
fn inline_elements(html: &str) -> Vec<Inline> {
    let html = html.replace("\r\n", "\n").replace('\r', "\n");
    // ASCII lower case keeps every byte where it is, so an offset in one is an offset in the other.
    let lower = html.to_ascii_lowercase();
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(start) = lower[at..].find('<').map(|found| at + found) {
        at = start + 1;
        let Some(name) = ["script", "style"].into_iter().find(|name| {
            lower[at..].starts_with(name)
                && lower[at + name.len()..]
                    .starts_with(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
        }) else {
            continue;
        };
        let Some(close) = lower[at..].find('>').map(|found| at + found) else {
            break;
        };
        let attributes = &html[at + name.len()..close];
        let body = close + 1;
        let end = lower[body..]
            .find(&format!("</{name}"))
            .map_or(lower.len(), |found| body + found);
        let text = &html[body..end];
        at = end;
        match name {
            _ if text.is_empty() => {}
            "style" => found.push(Inline::Style(text.to_owned())),
            _ if runs(attributes) => found.push(Inline::Script(text.to_owned())),
            _ => {}
        }
    }
    found
}

/// Whether a `<script>` with the text of `attributes` runs its own text: no `src`, and no `type`
/// or an empty one, a JavaScript type or `module`. Any other type, such as `application/json`, is a
/// data block, which the browser never runs.
fn runs(attributes: &str) -> bool {
    let value = |name: &str| attribute(attributes, name);
    if value("src").is_some() {
        return false;
    }
    let Some(kind) = value("type") else {
        return true;
    };
    let kind = kind.trim().to_ascii_lowercase();
    kind.is_empty()
        || kind == "module"
        || [
            "application/javascript",
            "text/javascript",
            "application/ecmascript",
            "text/ecmascript",
        ]
        .contains(&kind.as_str())
}

/// The attributes of each `<script>` start tag of `html`, as the text between the name and the
/// `>`.
fn script_tags(html: &str) -> Vec<String> {
    let lower = html.to_ascii_lowercase();
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(start) = lower[at..]
        .find("<script")
        .map(|found| at + found + "<script".len())
    {
        at = start;
        if !lower[start..].starts_with(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/') {
            continue;
        }
        let Some(close) = lower[start..].find('>').map(|found| start + found) else {
            break;
        };
        found.push(html[start..close].to_owned());
        at = close;
    }
    found
}

/// The value of the attribute `name` among `attributes`, quoted or bare, or `None` where it is
/// not there.
fn attribute<'a>(attributes: &'a str, name: &str) -> Option<&'a str> {
    let mut rest = attributes;
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '/');
        if rest.is_empty() {
            return None;
        }
        let key_end = rest
            .find(|c: char| c.is_ascii_whitespace() || c == '=' || c == '/')
            .unwrap_or(rest.len());
        let key = &rest[..key_end];
        rest = rest[key_end..].trim_start();
        let mut value = "";
        if let Some(after) = rest.strip_prefix('=') {
            rest = after.trim_start();
            let (read, after) = match rest.chars().next() {
                Some(quote @ ('"' | '\'')) => {
                    let inner = &rest[1..];
                    let end = inner.find(quote).unwrap_or(inner.len());
                    (&inner[..end], inner.get(end + 1..).unwrap_or(""))
                }
                _ => {
                    let end = rest
                        .find(|c: char| c.is_ascii_whitespace())
                        .unwrap_or(rest.len());
                    (&rest[..end], &rest[end..])
                }
            };
            value = read;
            rest = after;
        }
        if key.eq_ignore_ascii_case(name) {
            return Some(value);
        }
    }
}

/// The sources of `directive` in `policy`, or none where the policy lacks it.
fn sources<'a>(policy: &'a str, directive: &str) -> Vec<&'a str> {
    policy
        .split(';')
        .map(|part| part.split_ascii_whitespace())
        .find_map(|mut words| {
            words
                .next()
                .filter(|name| name.eq_ignore_ascii_case(directive))
                .map(|_| words.collect())
        })
        .unwrap_or_default()
}

/// The source of a policy that lets `text` run inline.
fn hash_source(text: &str) -> String {
    use base64::Engine as _;
    use sha2::Digest as _;

    let digest = sha2::Sha256::digest(text.as_bytes());
    format!(
        "'sha256-{}'",
        base64::engine::general_purpose::STANDARD.encode(digest)
    )
}

/// What `policy` leaves out of `pages`, a path and a body each: one line per inline script or
/// style whose hash is not in `script-src` or `style-src`. And the count of inline scripts.
fn unlisted<'a>(
    policy: &str,
    pages: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> (usize, Vec<String>) {
    let (scripts, styles) = (sources(policy, "script-src"), sources(policy, "style-src"));
    let mut missing = Vec::new();
    let mut counted = 0;
    for (path, body) in pages {
        let html = std::str::from_utf8(body).expect("a page of the console is UTF-8");
        for element in inline_elements(html) {
            let (text, allowed, directive) = match &element {
                Inline::Script(text) => {
                    counted += 1;
                    (text, &scripts, "script-src")
                }
                Inline::Style(text) => (text, &styles, "style-src"),
            };
            let source = hash_source(text);
            if !allowed.contains(&source.as_str()) {
                missing.push(format!("{directive} lacks {source} for {path}"));
            }
        }
    }
    (counted, missing)
}

/// Every inline script and style of every page of the embedded console has its hash in the
/// policy, in `script-src` or in `style-src`, and the policy holds no `'unsafe-` keyword.
#[cfg(feature = "console")]
#[test]
fn the_policy_holds_the_hash_of_each_inline_script_and_style() {
    let files = api::console::Files::embedded();
    let pages: Vec<(&str, &[u8])> = files
        .files()
        .iter()
        .filter(|file| file.path.ends_with(".html"))
        .map(|file| (file.path, file.body))
        .collect();
    assert!(
        !files.policy().contains("'unsafe-"),
        "the policy lets a script run that it does not name: {}",
        files.policy()
    );
    // Each page of the console loads its code from a `<script>` element. The pinned release loads
    // every script from a file and carries no inline one, so the count of inline scripts can be
    // zero. A page with no `<script>` at all is a check that read nothing, and a `<script src>`
    // that the check took as inline is a check that reads the markup wrong.
    for (path, body) in &pages {
        let html = std::str::from_utf8(body).expect("a page of the console is UTF-8");
        let tags = script_tags(html);
        assert!(!tags.is_empty(), "no script element in {path}");
        for attributes in tags {
            if attribute(&attributes, "src").is_some() {
                assert!(
                    !runs(&attributes),
                    "{path}: <script{attributes}> is not inline"
                );
            }
        }
    }
    let (_, missing) = unlisted(files.policy(), pages);
    assert!(missing.is_empty(), "{}", missing.join("\n"));
}

/// A script or a style whose hash the policy lacks is named with its page and its directive, and
/// one that the policy holds is not.
#[test]
fn a_hash_that_the_policy_lacks_is_named() {
    let policy = format!(
        "default-src 'self'; script-src 'self' {}; style-src 'self' {}",
        hash_source("a()"),
        hash_source("b()"),
    );
    let page = "<script>a()</script><script>b()</script><style>p{}</style>";
    let (counted, missing) = unlisted(&policy, [("index.html", page.as_bytes())]);
    assert_eq!(counted, 2);
    assert_eq!(
        missing,
        [
            format!("script-src lacks {} for index.html", hash_source("b()")),
            format!("style-src lacks {} for index.html", hash_source("p{}")),
        ]
    );
}

/// The check takes an inline script and a style with their exact text, and leaves out a script
/// with `src`, a data block and an empty script.
#[test]
fn the_check_takes_the_inline_scripts() {
    let html = "<SCRIPT id=\"_R_\">a()</SCRIPT>\
        <script src=\"/x.js\" async=\"\"></script>\
        <script type=\"application/json\">{\"a\":1}</script>\
        <script></script>\
        <script type=module>m()</script>\
        <style>p{}</style>\
        <script>line\r\nbreak\rend</script>";
    assert_eq!(
        inline_elements(html),
        [
            Inline::Script("a()".to_owned()),
            Inline::Script("m()".to_owned()),
            Inline::Style("p{}".to_owned()),
            Inline::Script("line\nbreak\nend".to_owned()),
        ]
    );
}

/// Each script start tag is found with its attributes, and a `<script src>` never runs its text.
#[test]
fn each_script_tag_is_found_and_one_with_src_is_not_inline() {
    let html = "<script src=\"/theme.js\"></script>\
        <SCRIPT type=\"module\" crossorigin src=\"/assets/a.js\"></SCRIPT>\
        <scripts></scripts><script>a()</script>";
    let tags = script_tags(html);
    assert_eq!(
        tags,
        [
            " src=\"/theme.js\"",
            " type=\"module\" crossorigin src=\"/assets/a.js\"",
            "",
        ]
    );
    assert!(!runs(&tags[0]));
    assert!(!runs(&tags[1]));
    assert!(runs(&tags[2]));
}

/// A cut of a page anywhere reads without a panic.
#[test]
fn no_cut_of_a_page_panics() {
    let html = "<script a=\"1\" b='2' c=3 é=\"é\">x()</script><style>p{}</style>é<script";
    for (at, _) in html.char_indices() {
        let _ = inline_elements(&html[..at]);
    }
}

/// The hash is the base64 of SHA-256 of the text, with the quotes of a source of the policy.
#[test]
fn a_hash_source_is_the_digest_in_base64() {
    // printf '%s' 'alert(1)' | openssl dgst -sha256 -binary | openssl base64
    assert_eq!(
        hash_source("alert(1)"),
        "'sha256-bhHHL3z2vDgxUt0W3dWQOrprscmda2Y5pLsLg4GF+pI='"
    );
}
