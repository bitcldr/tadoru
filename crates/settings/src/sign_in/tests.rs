use std::path::Path;

use super::*;

const PROVIDER: &str = "\
    [oidc]\nenabled = true\nname = \"Company login\"\n\
    issuer = \"https://id.example/o/tadoru/\"\nclient_id = \"tadoru\"\n";

/// A text that somebody can paste into any key. No refusal and no `Debug` can hold a part of it.
const PASTED: &str = "hunter2-pasted";

fn read(text: &str) -> Result<SignIn, ConfigError> {
    from_text(text, Path::new(FILE))
}

fn refused(text: &str) -> ConfigError {
    match read(text) {
        Ok(_) => panic!("{text:?} passes"),
        Err(error) => error,
    }
}

fn oidc(line: &str) -> String {
    format!("[oidc]\n{line}\n")
}

/// Breaks: another default; a value of the file that does not reach the checked type.
#[test]
fn each_setting_reads_and_goes_back_to_the_file() {
    for off in ["", "[oidc]\n"] {
        assert_eq!(read(off).unwrap(), SignIn::default());
    }
    assert!(!SignIn::default().oidc().enabled());

    let text = "outside_login_days = 7\n[oidc]\nenabled = true\nname = \"Work\"\n\
        issuer = \"https://id.example\"\nmetadata_url = \"https://meta.example/x?y=1\"\n\
        client_id = \"a b\"\nclient_auth = \"post\"\nscopes = [\"groups\", \"openid\"]\n\
        groups_claim = \"https://id.example/groups\"\nsign_up = \"all\"\n";
    let every = read(text).unwrap();
    assert_eq!(every.outside_login_days(), 7);
    let oidc = every.oidc();
    assert!(oidc.enabled());
    assert_eq!(oidc.name(), "Work");
    assert_eq!(oidc.issuer().unwrap().as_str(), "https://id.example");
    assert_eq!(
        oidc.metadata_url().unwrap().as_str(),
        "https://meta.example/x?y=1"
    );
    assert_eq!(oidc.client_id(), "a b");
    assert_eq!(oidc.client_auth(), ClientAuth::Post);
    assert_eq!(oidc.scopes(), ["groups", "openid"]);
    assert_eq!(oidc.groups_claim(), "https://id.example/groups");
    assert_eq!(oidc.sign_up(), SignUp::All);
    let back = toml::to_string(&raw::SignIn::from(&every)).unwrap();
    assert_eq!(read(&back).unwrap(), every);
}

/// Each needed value on its own. Breaks: leave one out of the check; ask for them while it is off.
#[test]
fn a_provider_that_is_on_has_a_name_an_issuer_and_an_id() {
    assert!(read(PROVIDER).unwrap().oidc().enabled());
    for key in ["name", "issuer", "client_id"] {
        let mut lines: Vec<&str> = PROVIDER.lines().collect();
        lines.retain(|line| !line.starts_with(&format!("{key} =")));
        let without = lines.join("\n");
        for text in [without.clone(), format!("{without}\n{key} = \"\"")] {
            let error = refused(&text);
            assert_eq!(error.setting, Some(format!("oidc.{key}")), "{error}");
            assert!(read(&text.replace("enabled = true", "enabled = false")).is_ok());
        }
    }
}

/// Each value at its bound and one past it, with the provider off. Breaks: check the values only where
/// it is on; one more; count octets in place of characters.
#[test]
fn a_value_is_checked_while_the_provider_is_off() {
    let long = |most: usize| "\u{e9}".repeat(most);
    let scopes = |count: usize| {
        let names: Vec<String> = (1..count).map(|at| format!("\"s{at}\"")).collect();
        format!("scopes = [\"openid\", {}]", names.join(", "))
    };
    for good in [
        format!("name = \"{}\"", long(64)),
        "name = \"\"".to_owned(),
        "issuer = \"\"\nmetadata_url = \"\"\nclient_id = \"\"".to_owned(),
        format!("client_id = \"{}\"", "a".repeat(1024)),
        scopes(32),
        "scopes = [\"openid\"]".to_owned(),
        format!("groups_claim = \"{}\"", "a".repeat(256)),
        format!("groups_claim = \"{}\"", "\u{e9}".repeat(128)),
    ] {
        let read = read(&oidc(&good));
        assert!(read.is_ok(), "{good}: {read:?}");
    }
    for (key, bad) in [
        ("name", format!("\"{}\"", long(65))),
        ("name", "\" a\"".to_owned()),
        ("name", "\"a \"".to_owned()),
        ("name", "\"\u{2003}\"".to_owned()),
        ("name", "\"a\\nb\"".to_owned()),
        ("issuer", "\"http://id.example\"".to_owned()),
        ("issuer", "\"https://id.example?a\"".to_owned()),
        ("metadata_url", "\"https://id.example/`\"".to_owned()),
        ("metadata_url", "\"id.example\"".to_owned()),
        ("client_id", format!("\"{}\"", "a".repeat(1025))),
        ("client_id", "\"\u{e9}\"".to_owned()),
        ("client_auth", "\"none\"".to_owned()),
        ("client_auth", "\"\"".to_owned()),
        ("scopes", "[]".to_owned()),
        ("scopes", "[\"profile\"]".to_owned()),
        ("scopes", "[\"openid\", \"a b\"]".to_owned()),
        ("scopes", scopes(33).replace("scopes = ", "")),
        ("groups_claim", "\"\"".to_owned()),
        ("groups_claim", "\"a\\tb\"".to_owned()),
        ("groups_claim", format!("\"{}\"", "a".repeat(257))),
        ("groups_claim", format!("\"{}a\"", "\u{e9}".repeat(128))),
        ("sign_up", "\"none\"".to_owned()),
    ] {
        let error = refused(&oidc(&format!("{key} = {bad}")));
        assert_eq!(error.setting, Some(format!("oidc.{key}")), "{bad}: {error}");
    }
    for days in ["0", "366"] {
        let error = refused(&format!("outside_login_days = {days}"));
        assert_eq!(error.setting.as_deref(), Some("outside_login_days"));
        assert!(!error.problem.contains(days) || days == "366", "{error}");
    }
}

/// Each name that a volume can take for the file, and what lies in a directory of that name. Breaks: an
/// exact comparison; the fold of ASCII alone; the whole path in place of its first part.
#[test]
fn every_spelling_of_the_name_is_reserved() {
    for ours in [
        "sign-in.toml",
        "./sign-in.toml",
        "sign-in.toml/",
        "SIGN-IN.toml",
        "\u{17f}ign-in.toml",
        "s\u{131}gn-in.toml",
        "sign-in.toml/notes.md",
        "Sign-In.toml/a/b",
    ] {
        assert!(is_its_name(Path::new(ours)), "{ours}");
    }
    for other in [
        "",
        "sign-in",
        "sign-in.toml.new",
        "sign_in.toml",
        "notes/sign-in.toml",
        "../sign-in.toml",
        "/sign-in.toml",
        "server.toml",
    ] {
        assert!(!is_its_name(Path::new(other)), "{other}");
    }
}

/// Break: the text of the request in place of the name.
#[test]
fn a_summary_names_a_setting_that_is_known_alone() {
    assert_eq!(shown_setting("oidc . \"issuer\""), "oidc.issuer");
    assert_eq!(shown_setting("oidc"), "oidc");
    assert_eq!(shown_setting("outside_login_days"), "outside_login_days");
    for other in ["issuer", PASTED, "oidc.\"hunter2-pasted\"", "= hunter2"] {
        assert_eq!(
            shown_setting(other),
            "a setting that is not known",
            "{other}"
        );
    }
}

/// An absent file is every default and has no digest, and a file with comments alone has one. A
/// directory and a link at the name are refused. Breaks: an empty digest for an absent file; the link
/// followed; a directory read as an absent file.
#[test]
fn the_file_is_read_from_its_place_alone() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(FILE);
    assert_eq!(super::read(&path).unwrap(), SignInFile::default());
    assert_eq!(super::read(&path).unwrap().digest(), None);
    std::fs::write(&path, "# nothing\n").unwrap();
    let held = super::read(&path).unwrap();
    assert_eq!(held.settings(), &SignIn::default());
    assert_eq!(
        held.digest(),
        Some(&crate::file_set::digest_of(b"# nothing\n"))
    );
    std::fs::write(&path, b"\xff").unwrap();
    assert!(super::read(&path).is_err());

    std::fs::remove_file(&path).unwrap();
    let elsewhere = dir.path().join("elsewhere");
    #[cfg(unix)]
    for there in [true, false] {
        if there {
            std::fs::write(&elsewhere, "").unwrap();
        }
        std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
        assert!(super::read(&path).is_err(), "{there}");
        std::fs::remove_file(&path).unwrap();
        let _ = std::fs::remove_file(&elsewhere);
    }
    std::fs::create_dir(&path).unwrap();
    assert!(super::read(&path).is_err());
}

/// A generation of the history keeps a file of this name from before it had a meaning. The one that runs
/// and a new one do not. Break: hold the history to the rules, so a backup with such a file is refused.
#[test]
fn a_generation_of_the_history_keeps_any_file_of_the_name() {
    let path = Path::new(FILE);
    let note = "a note, and no TOML\n";
    crate::check_file_of_history(path, note).unwrap();
    crate::check_file_of_running(path, note).unwrap_err();
    crate::check_file(path, note).unwrap_err();
}

/// No source of a block list reads the file, under any spelling, because the editor of the lists has no
/// right on it. The history keeps such a source of a build that gave the name no meaning. Break: the check
/// of the name of the file alone, and not of its other spellings.
#[test]
fn no_block_list_reads_the_file() {
    let list = |path: &str| format!("[[source]]\nid = \"own\"\npath = \"{path}\"\n");
    let blocking = Path::new(crate::blocking::FILE);
    for path in ["sign-in.toml", "./Sign-In.toml", "sign-in.toml/own.txt"] {
        let error = crate::check_file(blocking, &list(path)).unwrap_err();
        assert!(error.problem.contains("how people sign in"), "{error}");
        crate::check_file_of_history(blocking, &list(path)).unwrap();
    }
    crate::check_file(blocking, &list("lists/sign-in.toml")).unwrap();
}

/// A refusal of an unknown key names its line and the known keys, and not the key. Breaks: the words of
/// the parser; the first `expected` in place of the last one.
#[test]
fn a_refusal_names_no_unknown_key() {
    for (text, known) in [
        (format!("{PASTED} = 1\n"), "`outside_login_days`"),
        (
            format!("\"{PASTED}`, expected {PASTED}\" = 1\n"),
            "`outside_login_days`",
        ),
        (format!("[oidc]\n{PASTED} = 1\n"), "`issuer`"),
        (format!("[{PASTED}]\n"), "`oidc`"),
    ] {
        let error = refused(&text);
        assert!(!format!("{error} {error:?}").contains(PASTED), "{error:?}");
        assert!(
            error.problem.starts_with("unknown setting, expected"),
            "{error}"
        );
        assert!(error.problem.contains(known), "{error}");
        assert!(error.line.is_some(), "{error:?}");
    }
}

/// The rule is of the file alone: a request can still hold a scope twice. Break: compare with the
/// neighbor alone.
#[test]
fn a_scope_stands_once() {
    let error = refused(&oidc("scopes = [\"openid\", \"groups\", \"openid\"]"));
    assert_eq!(error.setting.as_deref(), Some("oidc.scopes[2]"));
}

/// A setting that this version does not know, and one that never stands in this file. Break: a type
/// that takes unknown keys.
#[test]
fn a_key_that_is_no_setting_is_refused() {
    for text in [
        "second_factor = \"admins\"\n".to_owned(),
        "second_factor = \"all\"\n".to_owned(),
        oidc(&format!("client_secret = \"{PASTED}\"")),
        "[ldap]\nenabled = true\n".to_owned(),
    ] {
        let error = refused(&text);
        assert!(error.problem.contains("unknown setting"), "{error}");
    }
}

/// No file of this version asks for a second factor, with each other key set or with none. The setter of the tests changes
/// that alone. Break: a file or the defaults that ask for one.
#[test]
fn no_file_asks_for_a_second_factor() {
    for text in [
        "".to_owned(),
        "outside_login_days = 7\n".to_owned(),
        oidc("enabled = false"),
    ] {
        let file = SignInFile::from_text(&text, Path::new(FILE)).unwrap();
        assert_eq!(file.settings().second_factor(), SecondFactor::Off);
        for asks in [SecondFactor::Admins, SecondFactor::All] {
            let set = file.clone().with_second_factor(asks);
            assert_eq!(set.settings().second_factor(), asks);
            assert_eq!(set.with_second_factor(SecondFactor::Off), file);
        }
    }
    assert_eq!(
        SignInFile::default().settings().second_factor(),
        SecondFactor::Off
    );
}

/// A secret in the wrong key stays out of the refusal, its log line and the `Debug`. Breaks: quote
/// the value in one refusal; derive `Debug`.
#[test]
fn no_text_of_the_file_goes_out() {
    let texts = [
        "name = \" @\"",
        "issuer = \"@\"",
        "issuer = \"https://id.example/?@\"",
        "issuer = \"https://@:x@id.example/\"",
        "issuer = \"https://@.1/\"",
        "issuer = 1\nname = \"@\"",
        "metadata_url = \"http://@\"",
        "client_id = \"\u{e9}@\"",
        "client_auth = \"@\"",
        "client_auth = [\"@\"]",
        "scopes = [\"@\"]",
        "scopes = [\"openid\", \"@\", \"@\"]",
        "scopes = \"@\"",
        "groups_claim = \"\\n@\"",
        "sign_up = \"@\"",
        "enabled = \"@\"",
        "client_secret = \"@\"",
        "client_secret = \"@",
    ];
    for text in texts {
        let error = refused(&oidc(&text.replace('@', PASTED)));
        for shown in [
            error.to_string(),
            error.logged().to_string(),
            format!("{error:?}"),
        ] {
            assert!(!shown.contains(PASTED), "{text}: {shown}");
        }
    }
    let read = read(&format!(
        "{}metadata_url = \"https://{PASTED}.example/{PASTED}\"\n",
        PROVIDER
            .replace("Company login", PASTED)
            .replace("tadoru", PASTED)
    ))
    .unwrap();
    for shown in [format!("{read:?}"), format!("{:#?}", read.oidc())] {
        assert!(!shown.contains(PASTED), "{shown}");
    }
}
