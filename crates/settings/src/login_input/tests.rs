use super::*;
use crate::edit::{Edit, edit_text};

const PASTED: &str = "hunter2-pasted";

/// Each spelling of the key is the key, and a value that brings the key along is one too. Breaks: compare
/// the text of the key; look at the setting alone.
#[test]
fn each_spelling_of_the_console_url_is_found() {
    for setting in [
        "console_url",
        "\"console_url\"",
        " 'console_url' ",
        "\"console\\u005furl\"",
        "console_url.x",
        "console_url = \"x\"",
        "\"console\\u005furl\" = 1",
    ] {
        assert!(
            names_console_url(Path::new("node.toml"), setting, None),
            "{setting}"
        );
    }
    assert!(names_console_url(
        Path::new("node.toml"),
        "name",
        Some("\"a\"\nconsole_url = \"b\"")
    ));
    assert!(names_console_url(
        Path::new("node.toml"),
        "name",
        Some("\"a\"\n\"console\\u005furl\" = \"b\"")
    ));
    for (setting, value) in [
        ("name", "\"console_url\""),
        ("name", "\"a\\tb\""),
        ("x.console_url", "1"),
    ] {
        assert!(
            !names_console_url(Path::new("node.toml"), setting, Some(value)),
            "{setting}"
        );
    }
    let zone = Path::new("zones/corp/zone.toml");
    assert!(names_console_url(zone, "console_url", Some("x")));
    assert!(!names_console_url(zone, "name", Some("\\x")));
}

/// No refusal of an edit repeats what was sent, in its words or in its place. A change of another setting
/// keeps the words of the editor. Breaks: the literal in the refusal of a value; the setting as it was sent;
/// the line of the file.
#[test]
fn no_refusal_of_an_edit_repeats_it() {
    let node = Path::new("node.toml");
    let file = Path::new("sign-in.toml");
    let long = format!("a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p.{PASTED}");
    let broken = format!("[oidc]\nclient_id = {PASTED}\n");
    let console = format!("console_url = {PASTED}\n");
    let two = format!("1\nx = \"{PASTED}\"");
    let brought = format!("\"a\"\nconsole_url = \"{PASTED}\"");
    for (path, text, setting, value) in [
        (file, "", "oidc.client_id", Some(PASTED)),
        (file, "", "outside_login_days", Some(two.as_str())),
        (file, "", long.as_str(), Some("1")),
        (file, "", PASTED, None),
        (file, "", "= hunter2-pasted", Some("1")),
        (file, broken.as_str(), "outside_login_days", Some("7")),
        (file, broken.as_str(), "outside_login_days", None),
        (node, "", "console_url", Some(PASTED)),
        (node, "", "'console_url'", Some(PASTED)),
        (node, "", "console_url", Some(two.as_str())),
        (node, "", "console_url = hunter2-pasted", Some("1")),
        (node, "", "name", Some(brought.as_str())),
        (node, console.as_str(), "name", Some("\"a\"")),
    ] {
        let edit = match value {
            Some(value) => Edit::Set {
                path,
                setting,
                value,
            },
            None => Edit::Unset { path, setting },
        };
        let error = edit_text(path, text, &edit).unwrap_err();
        let shown = format!("{error} {error:?} {}", error.logged());
        assert!(!shown.contains(PASTED), "{setting}: {shown}");
    }
    let edit = Edit::Set {
        path: node,
        setting: "name",
        value: PASTED,
    };
    let error = edit_text(node, "", &edit).unwrap_err();
    assert!(error.to_string().contains(PASTED), "{error}");
}

/// The address of the console has the one spelling of a browser, and a refusal repeats no part of the
/// text. Break: the spelling of the standard library, which writes a mapped address with dots.
#[test]
fn the_console_url_is_written_as_a_browser_writes_it() {
    let node = |url: &str| {
        crate::check_file(
            Path::new("node.toml"),
            &format!("console_url = \"{url}\"\n"),
        )
    };
    for url in [
        "https://dns1.lan",
        "https://dns1.lan:5343",
        "https://192.0.2.1:5343",
        "https://[2001:db8::1]:5343",
        "https://[::ffff:c000:201]",
        "https://[::ffff:0:1]:5343",
    ] {
        assert!(node(url).is_ok(), "{url}: {:?}", node(url));
    }
    for (url, part) in [
        ("https://dns1-pasted.lan/", "pasted"),
        ("https://DNS1.lan", "DNS1"),
        ("https://pasted.lan:443", "pasted"),
        ("https://[2001:db8:0::1]", "db8"),
        ("https://[2001:DB8::1]", "DB8"),
        ("https://[::ffff:192.0.2.1]", "192"),
        ("https://[::ffff:C000:201]:5343", "C000"),
        ("https://pasted.lan/?a", "pasted"),
        ("http://pasted.lan", "pasted"),
    ] {
        let error = node(url).unwrap_err();
        assert_eq!(error.setting.as_deref(), Some("console_url"), "{url}");
        assert!(!format!("{error:?}").contains(part), "{url}: {error}");
    }
}

/// An old build let a list have its source under the name of the sign-in file. This one refuses it at the
/// start, where the file is there and where it is not, and says which source to change.
#[test]
fn an_old_list_under_the_name_is_named_at_the_start() {
    let blocking = Path::new("blocking.toml");
    let list = "[[source]]\nid = \"own\"\npath = \"Sign-In.toml\"\n";
    let error = crate::check_file_of_running(blocking, list).unwrap_err();
    let said = error.to_string();
    for part in ["own", "Sign-In.toml", "how people sign in", "Move the list"] {
        assert!(said.contains(part), "{said}");
    }
}
