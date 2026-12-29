use serde_json::json;

use super::*;

/// The scan of the text finds each word of a setting of transfers over TLS as plain text, in a
/// name and in a value, and spelt with escapes, also in the copy of a member that a parse drops,
/// after a string that does not decode, and in a body that breaks after it. A member name that
/// holds an escape of a key path counts. Controls: settings of other files and a regex with a `\`
/// in a value. Break: no decode of a string (the `\u` cases fail), no rule of a name with `\`
/// (the key path case fails), or a scan of the parsed value (the dropped copy fails).
#[test]
fn the_raw_text_names_xot() {
    for body in [
        r#"{"primary_pins": []}"#,
        r#"{"a": "client_certificate"}"#,
        r#"{"transfer.allow": []}"#,
        r#"{"primary\u005fpins": []}"#,
        r#"{"client_certif\u0069cate": 1}"#,
        r#"{"tr\u0061nsfer": 1}"#,
        r#"{"a": "primary\u005fpins"}"#,
        r#"{"\"primary\\u005fpins\"": 1}"#,
        r#"{"member": {"transfer": {"allow": [{"client_certificate": ["a"], "S": 1, "S": 2}]}}, "member": {}}"#,
        r#"{"a": "\uZZZZ", "primary\u005fpins": 1}"#,
        r#"{"primary_pins": ["a"#,
    ] {
        assert!(raw_names(body.as_bytes()), "{body}");
    }
    for body in [
        r#"{"default_ttl": 3600}"#,
        r#"{"forward": [{"zone": "a."}]}"#,
        r#"{"deny": ["^ads\\.example$"]}"#,
        r#"{"a": "b\u005fc"}"#,
        r#"{"a": "pri"#,
        "",
    ] {
        assert!(!raw_names(body.as_bytes()), "{body}");
    }
}

/// The walk finds each wrong shape at its canonical place, at any depth and through any spelling
/// of the key path of the member, and passes `null` and the right shapes. Break: no walk of a key
/// of the path (the dotted case fails), or `null` refused.
#[test]
fn the_walk_finds_each_wrong_shape_at_its_place() {
    let shape = |name: &str, value: Value| wrong_shape(name, &value);
    for (name, value, place, sentence) in [
        ("primary_pins", json!("S"), "primary_pins", PINS),
        ("primary_pins", json!(["a", 1]), "primary_pins[1]", PINS),
        ("primary_pins", json!(["a", null]), "primary_pins[1]", PINS),
        ("'primary_pins'", json!({"a": 1}), "primary_pins", PINS),
        ("primary_pins.a", json!(1), "primary_pins", PINS),
        (
            "primary_client_certificate",
            json!("S"),
            "primary_client_certificate",
            FLAG,
        ),
        ("transfer", json!("S"), "transfer", TABLE),
        ("transfer.allow", json!("S"), "transfer.allow", RULES),
        ("'transfer'.allow", json!(["S"]), "transfer.allow[0]", RULES),
        (
            "transfer.allow",
            json!([{"client_certificate": "S"}]),
            "transfer.allow[0].client_certificate",
            PINS,
        ),
        (
            "zones.transfer.allow",
            json!([{}, {"client_certificate": [1]}]),
            "zones.transfer.allow[1].client_certificate[0]",
            PINS,
        ),
        ("member", json!({"transfer": "S"}), "member.transfer", TABLE),
        (
            "member",
            json!({"transfer": {"allow": [{"client_certificate": "S"}]}}),
            "member.transfer.allow[0].client_certificate",
            PINS,
        ),
        (
            "group",
            json!([{}, {"transfer": {"allow": "S"}}]),
            "group[1].transfer.allow",
            RULES,
        ),
        (
            "member",
            json!({"a b": {"primary_pins": "S"}}),
            "member",
            PINS,
        ),
    ] {
        assert_eq!(
            shape(name, value.clone()),
            Some((String::from(place), sentence)),
            "{name}: {value}"
        );
    }
    for (name, value) in [
        ("primary_pins", json!(null)),
        ("primary_pins", json!(["a", "b"])),
        ("primary_client_certificate", json!(false)),
        ("transfer.allow", json!(null)),
        (
            "transfer.allow",
            json!([{"client_certificate": null, "from": ["10.0.0.0/8"]}]),
        ),
        ("member", json!({"transfer": null})),
        ("allow", json!(["a"])),
        ("transfer_timeout", json!("S")),
        ("a b", json!({"primary_pins": "S"})),
    ] {
        assert_eq!(shape(name, value.clone()), None, "{name}: {value}");
    }
}

/// A session that has to turn a second factor on first hears so, also where its body names a setting of transfers
/// over TLS. Break: leave these words out of the kept ones, and the person is told to correct the body.
#[test]
fn fixed_words_keep_what_to_do_about_a_second_factor() {
    for setting in [Setting::Field, Setting::Place] {
        let refused = fixed(crate::auth::factor_rule::needed(), setting);
        assert_eq!(
            (refused.status, refused.kind.as_str()),
            (403, "/problems/enrollment-needed")
        );
        assert!(
            refused.detail.contains("turn a second factor on"),
            "{}",
            refused.detail
        );
    }
}

/// The fixed words keep the status, the type, the title and the file, keep a sentence of the walk,
/// and replace every other detail. A place keeps the keys of the files from the start, an index
/// after a list alone, and loses the rest. A field keeps its setting. Breaks: the setting kept
/// whole (the `S` cases fail), or an index kept after any key (the `zones[123]` cases fail).
#[test]
fn fixed_words_keep_the_kind_and_drop_the_rest() {
    let problem = |detail: &str, setting: Option<&str>| Problem {
        setting: setting.map(str::to_owned),
        file: Some(String::from("server.toml")),
        ..Problem::bad_request(detail)
    };
    let refused = fixed(
        problem("the body names S twice", Some("zones.transfer.allow[0].S")),
        Setting::Place,
    );
    assert_eq!(
        (refused.status, refused.kind.as_str()),
        (400, "/problems/bad-request")
    );
    assert_eq!(refused.title, "The request cannot be read");
    assert_eq!(refused.file.as_deref(), Some("server.toml"));
    assert_eq!(refused.detail, RAW_WORDS);
    assert_eq!(refused.setting.as_deref(), Some("zones.transfer.allow[0]"));
    for (setting, kept) in [
        ("member.S.primary_pins", Some("member")),
        ("S", None),
        (
            "group[1].transfer.allow[0].client_certificate[2]",
            Some("group[1].transfer.allow[0].client_certificate[2]"),
        ),
        ("group[S].transfer", None),
        ("'zones'.transfer", None),
        ("zones[123].transfer", None),
        ("member.zones[123].transfer", Some("member")),
        (
            "zones.transfer.allow[0].from[1]",
            Some("zones.transfer.allow[0].from[1]"),
        ),
    ] {
        let refused = fixed(problem(PINS, Some(setting)), Setting::Place);
        assert_eq!(refused.setting.as_deref(), kept, "{setting}");
        assert_eq!(refused.detail, PINS);
    }
    let field = fixed(
        problem("\"S\" is not a domain name", Some("name")),
        Setting::Field,
    );
    assert_eq!(field.setting.as_deref(), Some("name"));
    assert_eq!(field.detail, RAW_WORDS);
    assert!(RAW_WORDS.len() < 512);
}

/// The walk holds one place of [`PLACE_MAX`] bytes at most: a key of 1 MiB, bare, and a body 120
/// levels deep under it, still find the wrong shape at the end, and the place stops before the
/// long key. So does a key path of 30 long keys, which the walk reads in a loop. Controls: the
/// same body with a short key names its place in full. Break: the place grown without its bound.
#[test]
fn the_place_of_the_walk_is_bounded() {
    let long = "k".repeat(1 << 20);
    let deep = |top: &str| {
        let mut value = json!({"transfer": 5});
        for _ in 0..120 {
            value = json!({ "a": value });
        }
        json!({ top: value })
    };
    let (place, sentence) = wrong_shape("zones", &deep(&long)).unwrap();
    assert_eq!(sentence, TABLE);
    assert_eq!(place, "zones");
    let (place, _) = wrong_shape("zones", &deep("short")).unwrap();
    assert!(place.len() <= PLACE_MAX, "{}", place.len());
    assert!(place.starts_with("zones.short.a.a."), "{place}");
    // 120 levels of `.a` past `zones.short` pass the bound, so the place stops there.
    assert!(!place.ends_with("transfer"), "{place}");
    let mut shallow = json!({"transfer": 5});
    for _ in 0..3 {
        shallow = json!({ "a": shallow });
    }
    let (place, _) = wrong_shape("zones", &shallow).unwrap();
    assert_eq!(place, "zones.a.a.a.transfer");
    let path = vec![long.as_str(); 30].join(".") + ".transfer";
    let (place, sentence) = wrong_shape(&path, &json!(5)).unwrap();
    assert_eq!(sentence, TABLE);
    assert_eq!(place, "");
}

/// The index of a refused entry joins the place within [`PLACE_MAX`], as the index of the walk
/// does, and the buffer of the walk takes its bound at the start and keeps it. A place of 256
/// bytes leaves the index out. Control: a shorter place names its index. Break: the index appended
/// with `format!`, which takes the place to 259 bytes.
#[test]
fn the_index_of_a_refusal_stays_inside_the_bound() {
    let at_bound = "k".repeat(PLACE_MAX - "zones.".len() - ".primary_pins".len());
    let shorter = "k".repeat(10);
    let pins = json!(["a", "b", "c", 1]);
    let (place, sentence) = wrong_shape(
        "zones",
        &json!({ at_bound.as_str(): {"primary_pins": pins} }),
    )
    .unwrap();
    assert_eq!(sentence, PINS);
    assert_eq!(place.len(), PLACE_MAX, "{place}");
    assert!(place.ends_with(".primary_pins"), "{place}");
    let (place, _) = wrong_shape(
        "zones",
        &json!({ shorter.as_str(): {"primary_pins": pins} }),
    )
    .unwrap();
    assert_eq!(place, format!("zones.{shorter}.primary_pins[3]"));
    let walk = Walk::new();
    assert_eq!(walk.place.capacity(), PLACE_MAX);
}

/// A refusal that carries `results_owed`, with words past the bound of the documents that the
/// choke point reads, keeps its status, its type, its title and `results_owed`, with the fixed
/// detail: `owing` gives it its fixed words before it is serialized, under the mark of a body
/// that names a setting of transfers over TLS. Control: outside the mark the long words stay.
/// Break: `owing` that serializes the refusal as it is.
#[tokio::test]
async fn a_long_refusal_that_owes_results_keeps_its_kind() {
    let long = "k".repeat(70_000);
    let problem = || {
        Problem::invalid(&settings::ConfigError::invalid(
            std::path::Path::new("server.toml"),
            "max_retries",
            long.clone(),
        ))
    };
    let read = |response: axum::response::Response| async move {
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, serde_json::from_slice::<Value>(&bytes).unwrap())
    };
    let answer = WITHHELD
        .scope(Setting::Place, async { crate::dry_run::owing(problem()) })
        .await;
    let (status, refused) = read(fixed_answer(answer, Setting::Place).await).await;
    assert_eq!(status.as_u16(), 422, "{refused}");
    assert_eq!(refused["status"], json!(422), "{refused}");
    assert_eq!(
        refused["type"],
        json!("/problems/invalid-configuration"),
        "{refused}"
    );
    assert_eq!(refused["title"], json!(problem().title), "{refused}");
    assert_eq!(refused["results_owed"], json!(true), "{refused}");
    assert_eq!(refused["detail"], json!(RAW_WORDS), "{refused}");
    let (_, plain) = read(crate::dry_run::owing(problem())).await;
    assert_eq!(plain["detail"], json!(long), "{plain}");
}
