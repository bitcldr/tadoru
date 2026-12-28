//! What a refusal, a warning and a report say to a caller who can view some parts of the configuration: its
//! words where they come from those parts alone, and else fixed words of the same status and type.

use axum::http::{Method, StatusCode, header};
use config::CommandError;
use serde_json::Value;
use state::Grants;
use tadoru_core::rights::{Level, Section};
use tadoru_core::{Role, UnixSeconds};

use super::zone_tests::{limited_with, send, token_of};
use super::*;
use crate::ApiState;

struct Served {
    _dir: tempfile::TempDir,
    state: ApiState,
    manager: std::sync::Arc<config::ConfigManager>,
    router: axum::Router,
}

fn create(path: &str, content: &str) -> config::Payload {
    config::Payload::CreateFile {
        path: path.into(),
        content: content.into(),
    }
}

fn replace(path: &str, content: &str) -> config::Payload {
    config::Payload::ReplaceFile {
        path: path.into(),
        content: content.into(),
    }
}

fn served() -> Served {
    let (dir, state, manager, _) = crate::testing::served();
    let router = crate::testing::router(state.clone(), Door::Api);
    let served = Served {
        _dir: dir,
        state,
        manager,
        router,
    };
    let records =
        "$TTL 300\n@ IN SOA ns admin ( 1 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n";
    let mut files = Vec::new();
    for (id, more) in [("mine", ""), ("secret", "query_from = [\"127.0.0.0/8\"]\n")] {
        let meta = format!("name = \"{id}.test\"\nkind = \"primary\"\n{more}");
        files.push(create(&format!("zones/{id}/zone.toml"), &meta));
        files.push(create(&format!("zones/{id}/records.zone"), records));
    }
    files.push(create("blocklists/x.txt", "ads.example\n"));
    files.push(config::Payload::ReplaceFile {
        path: "blocking.toml".into(),
        content: "[[source]]\nid = \"secret-list\"\npath = \"blocklists/x.txt\"\n".into(),
    });
    served.submit("start", files).unwrap();
    served
}

fn on_sections(sections: &[(Section, Level)], zones: &[(&str, Level)]) -> Grants {
    let zones = zones
        .iter()
        .map(|(zone, level)| (dns_proto::Name::from_text(zone).unwrap(), *level));
    Grants::new(sections.iter().copied(), zones).unwrap()
}

impl Served {
    /// A change of files by the word of the kernel, as the command `name`.
    fn submit(&self, name: &str, files: Vec<config::Payload>) -> Result<(), CommandError> {
        let command = config::Command {
            id: config::CommandId::new(name).unwrap(),
            origin: config::ChangeOrigin::Api {
                user: String::from("op"),
            },
            authority: config::Authority::Socket,
            acting: tadoru_core::Acting::server(),
            revision: None,
            payload: config::Payload::Batch(files),
        };
        self.manager
            .submit(command, UnixSeconds::new(1000))
            .map(|_| ())
    }

    async fn put(&self, token: &str, path: &str, text: &str) -> (StatusCode, Value) {
        let toml = [(header::CONTENT_TYPE.as_str(), "application/toml")];
        let (status, _, body) = send(&self.router, token, (&Method::PUT, path), &toml, text).await;
        (status, serde_json::from_str(&body).unwrap())
    }

    fn admin(&self) -> String {
        token_of(&self.state, Role::Admin, &Grants::default()).0
    }
}

/// Each error of the write path, to a caller of one zone and to an admin: the same status and type but for
/// the type of a rule, and no word of the hidden zone for the first. Break: any arm of `hears`.
#[tokio::test]
async fn no_error_names_a_hidden_part() {
    let served = served();
    let root = served.state.config.roots().config.path.clone();
    let about = |file: &str| {
        settings::ConfigError::invalid(&root.join(file), "secret-setting", "about secret.test")
    };
    let id = || config::CommandId::new("secret-command").unwrap();
    let hidden = "zones/secret/zone.toml";
    let errors = [
        CommandError::Invalid(about(hidden)),
        CommandError::Invalid(about(hidden).from_its_file()),
        CommandError::Invalid(about(hidden).with_rule(settings::Rule::ExpiryHeld)),
        CommandError::Invalid(about("server.toml").from_its_file()),
        CommandError::Invalid(about("clients.toml").from_the_groups()),
        // The own file, and nobody said what the words come from.
        CommandError::Invalid(about("zones/mine/zone.toml")),
        CommandError::Invalid(about("secret-file")),
        CommandError::Frozen(about(hidden)),
        CommandError::ZoneState(about("zones/secret")),
        CommandError::Exists(about(hidden)),
        CommandError::Missing(about(hidden)),
        CommandError::AlreadyFailed {
            id: id(),
            problem: String::from("about secret.test"),
        },
        CommandError::NotSettled { command: id() },
        CommandError::Storage(state::StoreError::Refused {
            problem: String::from("about secret.test"),
        }),
        // The own zone, and a command of any zone in the words.
        CommandError::ZoneState(about("zones/mine")),
        CommandError::Downgrade {
            what: String::from("zone secret asks over plain DNS"),
        },
    ];
    let (token, _) = limited_with(
        &served.state,
        &on_sections(&[], &[("mine.test", Level::Modify)]),
    );
    let caller = caller_of(&served.state, &token).await;
    let admin = caller_of(&served.state, &served.admin()).await;
    for error in &errors {
        let told = serde_json::to_string(&caller.told(&served.state, error)).unwrap();
        assert!(!told.contains("secret"), "{error:?}: {told}");
        assert!(!caller.hears(&served.state, error), "{error:?}");
        let full = serde_json::to_value(admin.told(&served.state, error)).unwrap();
        assert!(full.to_string().contains("secret"), "{full}");
        let told: Value = serde_json::from_str(&told).unwrap();
        assert_eq!(told["status"], full["status"], "{error:?}");
        if !matches!(error, CommandError::Invalid(inner) if inner.rule.is_some()) {
            assert_eq!(told["type"], full["type"], "{error:?}");
        }
    }
    let own = "zones/mine/records.zone";
    for error in [
        CommandError::Invalid(about(own).from_its_file()),
        CommandError::Invalid(about(own).with_rule(settings::Rule::ZoneUnloaded)),
        CommandError::Frozen(about(own)),
        CommandError::ZoneState(about("zones/mine").from_its_file()),
        // The fixed words in place of a reason that went with the days of the audit.
        CommandError::AlreadyFailed {
            id: id(),
            problem: String::from(state::REASON_GONE),
        },
    ] {
        let told = serde_json::to_value(caller.told(&served.state, &error)).unwrap();
        let full = serde_json::to_value(admin.told(&served.state, &error)).unwrap();
        assert_eq!(told, full, "{error:?}");
    }
    // It names nothing, and each caller can send the change again.
    for caller in [&caller, &admin] {
        let told = serde_json::to_value(caller.told(&served.state, &CommandError::Busy)).unwrap();
        assert_eq!(told["type"], "/problems/signing-busy");
        assert_eq!(told["status"], 409);
    }
}

async fn caller_of(state: &ApiState, token: &str) -> crate::auth::Caller {
    let mut headers = axum::http::HeaderMap::new();
    headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
    let now = crate::routes::now_seconds;
    let client = Client(None, None, false);
    crate::auth::reader(state, &headers, client, Needs::Own, now)
        .await
        .unwrap()
}

/// A mistake in the own file is told in full. One against a file that the caller cannot view is not, and
/// the history keeps its reason for who can view everything. The repeat of it under its key is told in
/// fixed words too. Break: mark the check of the groups as one of its file, or unmark the reads.
#[tokio::test]
async fn a_mistake_is_told_where_the_caller_views_what_it_is_about() {
    let served = served();
    let clients = [(Section::Clients, Level::Modify)];
    let (one, _) = limited_with(&served.state, &on_sections(&clients, &[]));
    let mut both = clients.to_vec();
    both.push((Section::Blocking, Level::View));
    let (two, _) = limited_with(&served.state, &on_sections(&both, &[]));
    let own = "[[group]]\nname = \"tv\"\nsources = 7\n";
    let (status, answer) = served.put(&one, "/api/clients", own).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(answer["line"], 3, "{answer}");
    let cross = "[[group]]\nname = \"tv\"\nsources = [\"nothing\"]\n";
    let (status, answer) = served.put(&one, "/api/clients", cross).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{answer}");
    assert_eq!(
        answer["type"], "/problems/invalid-configuration",
        "{answer}"
    );
    assert!(!answer.to_string().contains("secret-list"), "{answer}");
    assert!(
        answer.get("file").is_none() && answer.get("setting").is_none(),
        "{answer}"
    );
    let (_, answer) = served.put(&two, "/api/clients", cross).await;
    assert!(
        answer["detail"].as_str().unwrap().contains("secret-list"),
        "{answer}"
    );
    let (_, _, rows) = send(
        &served.router,
        &served.admin(),
        (&Method::GET, "/api/revisions"),
        &[],
        "",
    )
    .await;
    assert!(rows.contains("secret-list"), "{rows}");

    let keyed = [
        (header::CONTENT_TYPE.as_str(), "application/toml"),
        ("idempotency-key", "again"),
    ];
    for wanted in [StatusCode::UNPROCESSABLE_ENTITY, StatusCode::CONFLICT] {
        let put = (&Method::PUT, "/api/clients");
        let (status, _, body) = send(&served.router, &one, put, &keyed, cross).await;
        assert_eq!(status, wanted, "{body}");
        assert!(!body.contains("secret-list"), "{body}");
    }
}

/// What needs an admin names the sources of a list to who can view them, and to nobody else. Break: give
/// everybody the ids.
#[tokio::test]
async fn a_grant_names_no_hidden_source() {
    let served = served();
    let text = "[[source]]\nid = \"secret-list\"\nurl = \"https://192.0.2.7/x\"\nprivate = true\n";
    let raw: settings::raw::Blocking = toml::from_str(text).unwrap();
    let blocking =
        settings::Blocking::validate(raw, std::path::Path::new("blocking.toml")).unwrap();
    let grants = settings::grants::needed(None, (&blocking, &settings::Node::default()));
    let node = [(Section::Node, Level::Modify)];
    let (one, _) = limited_with(&served.state, &on_sections(&node, &[]));
    let mut both = node.to_vec();
    both.push((Section::Blocking, Level::View));
    let (two, _) = limited_with(&served.state, &on_sections(&both, &[]));
    for (token, named) in [(one, false), (two, true)] {
        let caller = caller_of(&served.state, &token).await;
        let told = crate::routes::needs_admin(&served.state, &caller, &grants);
        assert_eq!(
            (told.status, told.kind.as_str()),
            (403, "/problems/needs-admin")
        );
        assert_eq!(told.sources.is_some(), named);
        assert_eq!(
            told.detail.contains("secret-list"),
            named,
            "{}",
            told.detail
        );
    }
}

/// The deletion of a catalog zone that zones name lists those zones where the caller can view each of them.
/// Break: list them for everybody.
#[tokio::test]
async fn a_catalog_in_use_names_no_hidden_member() {
    let served = served();
    let meta = |name: &str| format!("name = \"{name}\"\nkind = \"primary\"\ncatalog = \"cat\"\n");
    let files = vec![
        create(
            "zones/cat/zone.toml",
            "name = \"cat.invalid\"\nkind = \"catalog\"\n",
        ),
        replace("zones/mine/zone.toml", &meta("mine.test")),
        replace("zones/secret/zone.toml", &meta("secret.test")),
    ];
    served.submit("catalog", files).unwrap();
    let cat = ("cat.invalid", Level::Delete);
    let some = [cat, ("mine.test", Level::View)];
    let all = [
        cat,
        ("mine.test", Level::View),
        ("secret.test", Level::View),
    ];
    let keyed = [("idempotency-key", "drop")];
    for (zones, named) in [(&some[..], false), (&all[..], true)] {
        let (token, _) = limited_with(&served.state, &on_sections(&[], zones));
        let delete = (&Method::DELETE, "/api/zones/cat");
        let (status, _, body) = send(&served.router, &token, delete, &keyed, "").await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(body.contains("catalog-in-use"), "{body}");
        assert_eq!(body.contains("secret"), named, "{body}");
        let (status, _, body) = send(&served.router, &token, delete, &keyed, "").await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert!(!body.contains("secret"), "the repeat: {body}");
    }
    let revisions = (&Method::GET, "/api/revisions");
    let (_, _, rows) = send(&served.router, &served.admin(), revisions, &[], "").await;
    let rows: Value = serde_json::from_str(&rows).unwrap();
    for row in rows.as_array().unwrap().iter().take(2) {
        let reason = row["problem"].as_str().unwrap();
        assert!(
            reason.contains("mine, secret"),
            "the ledger keeps the reason: {row}"
        );
    }
}

/// A change of records that a rule across the files refuses names no part that the caller cannot view, and
/// a repeat of its key gets the same answer. An operator reads the reason. Break: put the reason in the
/// stored answer.
#[tokio::test]
async fn a_change_of_records_names_no_hidden_part() {
    let served = served();
    let records = "$TTL 300\n@ IN SOA ns admin ( 2 3600 600 604800 300 )\n@ IN NS ns\n\
                   ns IN A 192.0.2.1\nsecret-sub IN NS ns.secret-sub\nns.secret-sub IN A 192.0.2.2\n";
    let forward = "[[forward]]\nsuffix = \"secret-sub.mine.test\"\nto = [\"192.0.2.53\"]\n";
    let files = vec![
        replace("zones/mine/records.zone", records),
        replace("server.toml", forward),
    ];
    served.submit("forward", files).unwrap();
    let (token, _) = limited_with(
        &served.state,
        &on_sections(&[], &[("mine.test", Level::Modify)]),
    );
    let operator = token_of(&served.state, Role::Operator, &Grants::default()).0;
    let cut = r#"{"remove": ["secret-sub.mine.test. IN NS ns.secret-sub.mine.test."]}"#;
    let post = (&Method::POST, "/api/zones/mine/records");
    let json = |key: &'static str| {
        [
            ("content-type", "application/json"),
            ("idempotency-key", key),
        ]
    };
    let mut answers = Vec::new();
    for _ in 0..2 {
        let (status, _, body) = send(&served.router, &token, post, &json("one"), cut).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(body.contains("/problems/cross-file"), "{body}");
        assert!(
            !body.contains("forward") && !body.contains("secret-sub"),
            "{body}"
        );
        answers.push(body);
    }
    assert_eq!(answers[0], answers[1]);
    let (_, _, body) = send(&served.router, &operator, post, &json("two"), cut).await;
    assert!(body.contains("forward[0]"), "{body}");
}

/// The words of an error in full come from the one place that knows what a caller can view. Break: call
/// `Problem::in_full` in a route.
#[test]
fn one_place_alone_tells_an_error_in_full() {
    fn walk(directory: &std::path::Path, found: &mut Vec<String>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, found);
                continue;
            }
            let name = path.file_name().unwrap().to_str().unwrap();
            let of_a_test = path.to_str().unwrap().contains("tests");
            if of_a_test || path.extension() != Some("rs".as_ref()) {
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap();
            // The tests of a file are its last part.
            let code = text.split("\nmod tests {").next().unwrap();
            if code.contains("in_full") {
                found.push(name.to_owned());
            }
        }
    }
    let mut found = Vec::new();
    walk(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut found,
    );
    found.sort();
    assert_eq!(found, ["auth.rs", "problem.rs"]);
}

/// Each code of a warning, about each file: a caller of one zone reads those of that zone alone, a caller
/// of one section none that names a zone, and nobody of them a count. Break: judge by the code or by the
/// file alone.
#[tokio::test]
async fn a_warning_goes_to_who_views_what_it_reads() {
    use settings::revision_warnings::{RevisionWarning, WarningCode};
    let served = served();
    let files = [
        "zones/mine/zone.toml",
        "zones/secret/zone.toml",
        "server.toml",
        "node.toml",
    ];
    let every: Vec<RevisionWarning> = WarningCode::ALL
        .iter()
        .flat_map(|code| {
            files.iter().map(move |file| RevisionWarning {
                file: (*file).into(),
                code: *code,
                detail: format!("{code:?} about {file}"),
            })
        })
        .collect();
    let read = async |grants: &Grants| {
        let (token, _) = limited_with(&served.state, grants);
        let caller = caller_of(&served.state, &token).await;
        let list = caller.warned(&served.state, every.clone());
        let (more, list): (Vec<_>, Vec<_>) = list
            .into_iter()
            .partition(|one| one.code == WarningCode::More);
        assert!(
            more.iter().all(|one| !one.detail.contains("about")),
            "{more:?}"
        );
        list
    };
    let of = |list: &[RevisionWarning], file: &str| {
        list.iter()
            .filter(|one| one.file == std::path::Path::new(file))
            .count()
    };
    let own = read(&on_sections(&[], &[("mine.test", Level::View)])).await;
    assert_eq!(of(&own, files[0]), own.len(), "{own:?}");
    let others = [
        WarningCode::TransferPastDescendants,
        WarningCode::CatalogRefuses,
        WarningCode::CatalogAname,
        WarningCode::NotifyNoSource,
        WarningCode::TransferNoEncryptedListener,
    ];
    assert!(own.iter().all(|one| !others.contains(&one.code)), "{own:?}");
    assert!(
        own.iter().any(|one| one.code == WarningCode::TransferAname),
        "{own:?}"
    );
    let resolver = read(&on_sections(&[(Section::Resolver, Level::View)], &[])).await;
    let exposures = [
        WarningCode::ExposurePrivateRange,
        WarningCode::ExposureOpenRecursion,
        WarningCode::ExposureOpenBypass,
    ];
    assert!(
        resolver.iter().all(|one| exposures.contains(&one.code)),
        "{resolver:?}"
    );
    let node = read(&on_sections(&[(Section::Node, Level::View)], &[])).await;
    let codes: Vec<WarningCode> = node.iter().map(|one| one.code).collect();
    assert_eq!(codes, exposures, "{node:?}");
    assert_eq!(of(&node, files[3]), 3);
    let zones = [
        (Section::Zones, Level::View),
        (Section::Resolver, Level::View),
    ];
    let zones = read(&on_sections(&zones, &[])).await;
    assert_eq!(of(&zones, files[3]), 0, "{zones:?}");
    assert!(
        zones
            .iter()
            .any(|one| one.code == WarningCode::ZoneReachDefault),
        "{zones:?}"
    );
    let admin = caller_of(&served.state, &served.admin()).await;
    assert_eq!(admin.warned(&served.state, every.clone()), every);
}

/// The health of a caller with `node` alone names no zone, no list, no refusal and no count of another
/// part. A viewer and the socket read the whole report. Break: any filter of the report.
#[tokio::test]
async fn the_health_names_no_hidden_part() {
    let mut served = served();
    let signatures = tadoru_core::Signatures::default();
    let found = tadoru_core::Report {
        stripping: vec![String::from("one.secret.")],
        no_answer: vec![String::from("two.secret.")],
    };
    signatures.record(Default::default(), Some(found));
    served.state.signatures = Some(std::sync::Arc::new(signatures));
    let address = std::net::IpAddr::from([192, 0, 2, 111]);
    let report = tadoru_core::DiscoveryReport {
        name: Some(String::from("dns.example")),
        local_answer: vec![address],
        sets: vec![address],
        problems: vec![String::from("the zone secret covers dns.example")],
        ..tadoru_core::DiscoveryReport::default()
    };
    let report = std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(report));
    served.state.discovery = Some(report);
    served.router = crate::testing::router(served.state.clone(), Door::Api);
    let bad = replace(
        "clients.toml",
        "[[group]]\nname = \"tv\"\nsources = [\"secret-x\"]\n",
    );
    served.submit("bad", vec![bad]).unwrap_err();
    let freeze = zone::ZoneId::new("secret").unwrap();
    let own = zone::ZoneId::new("mine").unwrap();
    let by = || {
        let user = String::from("op");
        (
            config::ChangeOrigin::Api { user },
            config::Authority::Socket,
            tadoru_core::Acting::server(),
        )
    };
    for (id, name) in [(&freeze, "f1"), (&own, "f2")] {
        let name = config::CommandId::new(name).unwrap();
        served
            .manager
            .zones()
            .freeze(id, name, by(), UnixSeconds::new(1000))
            .unwrap();
    }
    let health = (&Method::GET, "/api/health");
    let read = async |token: &str| {
        let (status, _, body) = send(&served.router, token, health, &[], "").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        serde_json::from_str::<Value>(&body).unwrap()
    };
    let node = [(Section::Node, Level::View)];
    let (token, _) = limited_with(
        &served.state,
        &on_sections(&node, &[("mine.test", Level::View)]),
    );
    let some = read(&token).await;
    assert!(!some.to_string().contains("secret"), "{some}");
    assert!(!some.to_string().contains("192.0.2.111"), "{some}");
    assert_eq!(some["discovery"]["name"], "dns.example", "{some}");
    assert_eq!(some["discovery"]["ok"], false, "{some}");
    assert!(
        some.get("upstreams").is_none() && some["listen"].is_array(),
        "{some}"
    );
    assert_eq!(some["zones"][0]["zone"], "mine", "{some}");
    assert!(some["last_failure"]["problem"].is_string(), "{some}");
    let viewer = token_of(&served.state, Role::Viewer, &Grants::default()).0;
    let whole = read(&viewer).await;
    assert_eq!(whole["zones"].as_array().unwrap().len(), 2, "{whole}");
    assert!(whole["upstreams"].is_number(), "{whole}");
    for named in [
        "one.secret.",
        "two.secret.",
        "192.0.2.111",
        "the zone secret covers",
    ] {
        assert!(whole.to_string().contains(named), "{named}: {whole}");
    }
    assert!(
        whole["last_failure"]["problem"]
            .as_str()
            .unwrap()
            .contains("secret-list"),
        "{whole}"
    );
}

/// The sources that `all` means are names of `blocking.toml`. Break: give them to who can view `clients`.
#[tokio::test]
async fn the_clients_name_no_hidden_source() {
    let served = served();
    for (sections, named) in [
        (&[(Section::Clients, Level::View)][..], false),
        (
            &[
                (Section::Clients, Level::View),
                (Section::Blocking, Level::View),
            ][..],
            true,
        ),
    ] {
        let (token, _) = limited_with(&served.state, &on_sections(sections, &[]));
        let clients = (&Method::GET, "/api/clients");
        let (status, _, body) = send(&served.router, &token, clients, &[], "").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body.contains("secret-list"), named, "{body}");
        assert_eq!(body.contains("\"hidden\":true"), !named, "{body}");
    }
}

/// The list of the keys names each zone that uses one to who can view the zone, and says that there are
/// others. Break: keep each use, or leave out the mark.
#[tokio::test]
async fn a_key_names_no_hidden_zone() {
    let mut served = served();
    let rule = |name: &str| {
        format!(
            "name = \"{name}\"\nkind = \"primary\"\n[[transfer.allow]]\nkey = [\"xfr.example.com\"]\n"
        )
    };
    let files = vec![
        replace("zones/mine/zone.toml", &rule("mine.test")),
        replace("zones/secret/zone.toml", &rule("secret.test")),
    ];
    served.submit("keys", files).unwrap();
    let (control, mut asks) = crate::tsig_keys::TsigControl::channel();
    served.state.tsig_control = Some(control);
    let router = crate::testing::router(served.state.clone(), Door::Api);
    tokio::spawn(async move {
        while let Some(ask) = asks.recv().await {
            if let crate::tsig_keys::TsigAsk::List(reply) = ask {
                let key = crate::tsig_keys::KeyListing {
                    name: dns_proto::Name::from_text("xfr.example.com").unwrap(),
                    algorithm: tadoru_core::TsigAlgorithm::HmacSha512,
                    secret_octets: 64,
                    made: true,
                    created_at: 7,
                };
                let _ = reply.send(crate::tsig_keys::KeyList::Keys(vec![key]));
            }
        }
    });
    let node = (Section::Node, Level::Modify);
    for (sections, zones, seen) in [
        (vec![node], vec![("mine.test", Level::View)], vec!["mine"]),
        (vec![node], vec![], vec![]),
        (
            vec![node, (Section::Zones, Level::View)],
            vec![],
            vec!["mine", "secret"],
        ),
    ] {
        let (token, _) = limited_with(&served.state, &on_sections(&sections, &zones));
        let list = (&Method::GET, "/api/tsig-keys");
        let (status, _, body) = send(&router, &token, list, &[], "").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let answer: Value = serde_json::from_str(&body).unwrap();
        let key = &answer["keys"][0];
        let uses = key["used_by"].as_array().unwrap();
        let uses: Vec<&str> = uses
            .iter()
            .map(|one| one["zone"].as_str().unwrap())
            .collect();
        assert_eq!(uses, seen, "{body}");
        let mark = (seen.len() < 2).then_some(true);
        assert_eq!(key.get("hidden").and_then(Value::as_bool), mark, "{body}");
    }
}

/// A search by the name of a client says nothing of the name to who cannot view the clients. A search by
/// an address goes on. Break: ask the task first.
#[tokio::test]
async fn a_search_by_a_client_takes_the_right_to_the_clients() {
    let served = served();
    let blocking = (Section::Blocking, Level::View);
    let (one, _) = limited_with(&served.state, &on_sections(&[blocking], &[]));
    let both = [blocking, (Section::Clients, Level::View)];
    let (two, _) = limited_with(&served.state, &on_sections(&both, &[]));
    let path = "/api/blocking/search?name=a.example&";
    for (token, whom, wanted) in [
        (&one, "client_name=default", StatusCode::FORBIDDEN),
        (&one, "client_name=nobody", StatusCode::FORBIDDEN),
        // Nothing answers a search in this test, which is past the check of the right.
        (&one, "client=192.0.2.1", StatusCode::SERVICE_UNAVAILABLE),
        (&two, "client_name=default", StatusCode::SERVICE_UNAVAILABLE),
    ] {
        let path = format!("{path}{whom}");
        let (status, _, body) = send(&served.router, token, (&Method::GET, &path), &[], "").await;
        assert_eq!(status, wanted, "{whom}: {body}");
    }
}

/// The owner of a zone reads why their thaw is refused, as an operator does. Break: take the mark from a
/// refusal of a thaw.
#[tokio::test]
async fn a_thaw_tells_the_owner_what_to_mend() {
    let served = served();
    let (token, _) = limited_with(
        &served.state,
        &on_sections(&[], &[("mine.test", Level::Modify)]),
    );
    let operator = token_of(&served.state, Role::Operator, &Grants::default()).0;
    let freeze = (&Method::POST, "/api/zones/mine/freeze");
    let (status, _, body) = send(&served.router, &token, freeze, &[], "").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let file = served
        .state
        .config
        .roots()
        .config
        .path
        .join("zones/mine/records.zone");
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, text.replace("192.0.2.1", "192.0.2.77")).unwrap();
    let thaw = (&Method::POST, "/api/zones/mine/thaw");
    let (status, _, own) = send(&served.router, &token, thaw, &[], "").await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{own}");
    assert!(
        own.contains("Raise the serial") || own.contains("serial ahead"),
        "{own}"
    );
    let (_, _, full) = send(&served.router, &operator, thaw, &[], "").await;
    assert_eq!(own, full);
}

/// The defaults of `[zones]` are values of `server.toml`. An account for the zones alone that makes a zone
/// which they refuse reads that they refuse it, and the ledger keeps the words. Break: give each account
/// the words of the defaults.
#[tokio::test]
async fn a_new_zone_quotes_no_hidden_default() {
    let served = served();
    let defaults = replace(
        "server.toml",
        "[zones]\nname_server = \"secret-ns.example\"\n",
    );
    served.submit("defaults", vec![defaults]).unwrap();
    let zones = [(Section::Zones, Level::Modify)];
    let (one, _) = limited_with(&served.state, &on_sections(&zones, &[]));
    let mut both = zones.to_vec();
    both.push((Section::Resolver, Level::View));
    let (two, _) = limited_with(&served.state, &on_sections(&both, &[]));
    let made =
        r#"{"id": "new", "name": "new.test", "kind": "primary", "addresses": ["192.0.2.1"]}"#;
    let json = [
        ("content-type", "application/json"),
        ("idempotency-key", "new"),
    ];
    let post = (&Method::POST, "/api/zones");
    for (token, named) in [(&one, false), (&two, true)] {
        let (status, _, body) = send(&served.router, token, post, &json, made).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        assert!(body.contains("/problems/new-zone"), "{body}");
        assert_eq!(body.contains("secret-ns"), named, "{body}");
    }
    let revisions = (&Method::GET, "/api/revisions");
    let (_, _, rows) = send(&served.router, &served.admin(), revisions, &[], "").await;
    assert_eq!(
        rows.matches("secret-ns.example. is outside").count(),
        2,
        "{rows}"
    );
    // What the request itself gets wrong is told.
    let twice = made
        .replace("[\"192.0.2.1\"]", "[\"192.0.2.1\", \"192.0.2.1\"]")
        .replace("\"kind\"", "\"name_server\": \"ns.new.test\", \"kind\"");
    let (_, _, body) = send(&served.router, &one, post, &json[..1], &twice).await;
    assert!(
        body.contains("addresses[1]") || body.contains("named twice"),
        "{body}"
    );
}

/// A mistake in the `zone.toml` of a secondary is told in full to who can view the zones, whichever check
/// reads the file first. Break: take the mark from the first read of the secondaries.
#[tokio::test]
async fn a_mistake_in_a_secondary_is_told() {
    let served = served();
    let meta = "name = \"copy.test\"\nkind = \"secondary\"\nprimaries = [\"192.0.2.9\"]\n";
    served
        .submit("copy", vec![create("zones/copy/zone.toml", meta)])
        .unwrap();
    let zones = [(Section::Zones, Level::Modify)];
    let (token, _) = limited_with(&served.state, &on_sections(&zones, &[]));
    let caller = caller_of(&served.state, &token).await;
    let bad = replace(
        "zones/copy/zone.toml",
        &meta.replace("[\"192.0.2.9\"]", "7"),
    );
    let refused = served.submit("bad", vec![bad]).unwrap_err();
    assert!(caller.hears(&served.state, &refused), "{refused:?}");
}

/// The reason of a zone that waits for an earlier change can name a change of any zone. The owner of the
/// zone reads fixed words, and every other reason as it is. Break: give the reason with the zone.
#[tokio::test]
async fn a_zone_that_waits_names_no_hidden_change() {
    let served = served();
    let (token, _) = limited_with(
        &served.state,
        &on_sections(&[], &[("mine.test", Level::View)]),
    );
    let owner = caller_of(&served.state, &token).await;
    let admin = caller_of(&served.state, &served.admin()).await;
    let reason = || String::from("zone mine waits for command api:freeze:secret:1");
    let told = owner.state_reason(&served.state, true, reason());
    assert!(!told.contains("secret"), "{told}");
    assert_eq!(owner.state_reason(&served.state, false, reason()), reason());
    assert_eq!(admin.state_reason(&served.state, true, reason()), reason());
}

/// The health for the owner of one zone names no key file of a hidden zone in the reason of the lost facts,
/// and keeps the code of the stop. A viewer reads the whole reason. Break: give the reason in the
/// health as it is.
#[tokio::test]
async fn the_health_names_no_key_file_of_a_hidden_zone() {
    let served = served();
    let mine = zone::ZoneId::new("mine").unwrap();
    let reason = "signing-lost: why. secrets/dnssec/secret/keys.toml does not say its zone";
    let mut snapshot = (*served.state.live.snapshot()).clone();
    let zones = snapshot.zones.with_stopped(&[(mine, reason.into())]);
    snapshot.zones = std::sync::Arc::new(zones);
    served.state.live.publish(snapshot);
    let rights = on_sections(
        &[(Section::Node, Level::View)],
        &[("mine.test", Level::View)],
    );
    let (owner, _) = limited_with(&served.state, &rights);
    let viewer = token_of(&served.state, Role::Viewer, &Grants::default()).0;
    let read = async |token: &str| {
        let health = (&Method::GET, "/api/health");
        let (_, _, body) = send(&served.router, token, health, &[], "").await;
        serde_json::from_str::<Value>(&body).unwrap()["zones"][0].clone()
    };
    let told = read(&owner).await;
    assert_eq!(
        (&told["zone"], &told["state"]),
        (&"mine".into(), &"stopped".into())
    );
    let words = told["reason"].as_str().unwrap();
    assert!(words.starts_with("signing-lost: "), "{words}");
    assert!(!words.contains("secret"), "{words}");
    assert_eq!(read(&viewer).await["reason"], reason);
}

/// A warning about a member of a secondary catalog zone can hold what the member takes from it. Break: judge
/// it by the file of the member.
#[tokio::test]
async fn a_warning_about_a_member_takes_a_right_on_its_catalog() {
    use settings::revision_warnings::{RevisionWarning, WarningCode};
    let served = served();
    let catalog = "name = \"secret-catalog.example\"\nkind = \"secondary_catalog\"\n\
                   primaries = [\"192.0.2.53\"]\nmember_names = [\"partner.example\"]\n";
    let member = "name = \"shop.partner.example\"\nkind = \"secondary\"\nmember_of = \"catalog\"\n\
                  member_label = \"xcagvnti\"\n";
    let files = vec![
        create("zones/catalog/zone.toml", catalog),
        create("zones/shop/zone.toml", member),
    ];
    served.submit("members", files).unwrap();
    let warning = || {
        vec![RevisionWarning {
            file: "zones/shop/zone.toml".into(),
            code: WarningCode::TransferWideNetwork,
            detail: String::from("10.0.0.0/8 is wide"),
        }]
    };
    let shop = ("shop.partner.example", Level::View);
    for (zones, shown) in [
        (vec![shop], 0),
        (vec![shop, ("secret-catalog.example", Level::View)], 1),
    ] {
        let (token, _) = limited_with(&served.state, &on_sections(&[], &zones));
        let caller = caller_of(&served.state, &token).await;
        assert_eq!(
            caller.warned(&served.state, warning()).len(),
            shown,
            "{zones:?}"
        );
    }
}

/// A block list that names a file of another part would show lines of it. So a new one takes the right to
/// view that part, and the answer does not say whether the zone is there. A source that is there already
/// asks for nothing again. Break: judge a source by `blocking.toml` alone.
#[tokio::test]
async fn a_list_reads_no_file_of_a_hidden_part() {
    let served = served();
    let blocking = (Section::Blocking, Level::Modify);
    let (one, _) = limited_with(
        &served.state,
        &on_sections(&[blocking], &[("mine.test", Level::View)]),
    );
    let list = |path: &str| format!("[[source]]\nid = \"probe\"\npath = \"{path}\"\n");
    let mut answers = Vec::new();
    for path in [
        "zones/secret/records.zone",
        "zones/secret/RECORDS.zone",
        "zones/absent/records.zone",
        "./zones/mine/records.zone",
        "ZONES/secret/records.zone",
        "ZONES/absent/records.zone",
    ] {
        let (status, answer) = served.put(&one, "/api/blocking", &list(path)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {answer}");
        answers.push(answer);
    }
    answers.dedup();
    assert_eq!(answers.len(), 1, "{answers:?}");
    served
        .submit("note", vec![create("note.txt", "a note\n")])
        .unwrap();
    for path in [
        "clients.toml",
        "server.toml",
        "node.toml",
        "SERVER.toml",
        // Files that no part owns.
        "note.txt",
        "Note.TXT",
        "absent.txt",
        "sign-in.toml",
        // Some file systems take the first letter for an `s` or a `k`.
        "zone\u{17f}/secret/records.zone",
        "zone\u{17f}/absent/records.zone",
        "bloc\u{212a}lists/x.txt",
    ] {
        let (status, answer) = served.put(&one, "/api/blocking", &list(path)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {answer}");
    }
    let own = list("blocklists/own.txt");
    let (status, answer) = served.put(&one, "/api/blocking", &own).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let operator = token_of(&served.state, Role::Operator, &Grants::default()).0;
    let theirs = list("zones/secret/records.zone");
    let (status, answer) = served.put(&operator, "/api/blocking", &theirs).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (status, answer) = served
        .put(&one, "/api/blocking", &format!("{theirs}min_rules = 1\n"))
        .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}
