//! `GET /api/zones/{id}/signing` over the real key files, through the socket of the API.

use http_body_util::BodyExt as _;

use super::*;
use crate::listeners::testing::{TOKEN, api_state};

/// The answer of the socket in `runtime` to a GET of `path`, with `token` or with the word of the
/// kernel alone.
async fn read(runtime: &Path, path: &str, token: Option<&str>) -> (u16, String) {
    ask(runtime, ("GET", path), token, "").await
}

/// The answer to `body` as JSON, with the path as the key of the command.
async fn ask(
    runtime: &Path,
    (method, path): (&str, &str),
    token: Option<&str>,
    body: &'static str,
) -> (u16, String) {
    asked(runtime, (method, path, path), token, body).await
}

/// The answer to `body` as JSON, sent with `key` as the key of the command.
pub(super) async fn asked(
    runtime: &Path,
    (method, path, key): (&str, &str, &str),
    token: Option<&str>,
    body: &'static str,
) -> (u16, String) {
    let socket = runtime.join(api::SOCKET);
    let deadline = Instant::now() + Duration::from_secs(10);
    while !socket.exists() {
        assert!(Instant::now() < deadline, "the socket is not served");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let stream = tokio::net::UnixStream::connect(&socket).await.unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(connection);
    let mut request = hyper::Request::builder()
        .method(method)
        .uri(path)
        .header("host", "localhost")
        .header("content-type", "application/json")
        .header("idempotency-key", key);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let request = request
        .body(http_body_util::Full::new(hyper::body::Bytes::from_static(
            body.as_bytes(),
        )))
        .unwrap();
    let answer = sender.send_request(request).await.unwrap();
    let status = answer.status().as_u16();
    let bytes = answer.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

/// The state of the API over a manager with the real key files, which serves `zones`, each an id and an
/// apex, and the owner of its state root.
pub(super) fn served(zones: &[(&str, &str)]) -> (tempfile::TempDir, api::ApiState, Arc<Owner>) {
    let (dir, mut state) = api_state();
    let roots = state.config.roots().clone();
    let owner = Arc::new(state::owner::testing::take(&roots.state.path).unwrap());
    let manager = config::ConfigManager::open(&roots)
        .unwrap()
        .with_live(Arc::clone(&state.live));
    let manager = config::with_key_files(manager, DnssecFiles::opener(Arc::clone(&owner)));
    let records =
        "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n";
    let files = zones.iter().flat_map(|(id, apex)| {
        let meta = format!("name = \"{apex}\"\nkind = \"primary\"\n");
        [("zone.toml", meta), ("records.zone", records.to_owned())].map(|(name, content)| {
            config::Payload::CreateFile {
                path: PathBuf::from(format!("zones/{id}/{name}")),
                content,
            }
        })
    });
    let command = config::Command {
        id: config::CommandId::new("the-zones").unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        acting: tadoru_core::Acting::server(),
        revision: None,
        payload: config::Payload::Batch(files.collect()),
    };
    let made = manager.submit(command, tadoru_core::UnixSeconds::new(200));
    made.unwrap();
    state.config = Arc::new(manager);
    (dir, state, owner)
}

/// A directory for the socket in `dir`.
pub(super) fn runtime_in(dir: &tempfile::TempDir) -> PathBuf {
    let runtime = dir.path().join("api");
    std::fs::create_dir(&runtime).unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
    runtime
}

/// A viewer and the socket read the public key and the DS record of the key in place. No answer has a
/// line of the private key, of a good file or of a damaged one, and none has the name or the directory
/// of a key file. Breaks: the row has the text of a fault; the row has the names of the retired files.
#[tokio::test]
async fn the_answer_has_nothing_of_the_private_key() {
    let (dir, state, owner) = served(&[("home", "home.arpa")]);
    let state_root = state.config.roots().state.path.clone();

    let apex = dns_proto::Name::from_text("home.arpa").unwrap();
    let id = ZoneId::new("home").unwrap();
    let files = DnssecFiles::of(owner).unwrap();
    let algorithm = NewKeyAlgorithm::EcdsaP256Sha256;
    let key = StoredKey::generate(algorithm, KeyRole::Csk, RolloverState::Active).unwrap();
    let (dnskey, ds) = (key.key().dnskey().to_string(), key.key().ds(&apex).unwrap());
    let of = SigningAlgorithm::EcdsaP256Sha256;
    let new = KeyFile::new(1, &apex, of, KeyMode::Csk, vec![key]).unwrap();
    let to = files.prepare(&id, &apex, None, &new).unwrap();
    assert_eq!(files.commit(&id, None, to), KeyCommit::Written);
    let place = state_root.join("secrets/dnssec/home");
    let good = std::fs::read_to_string(place.join("keys.toml")).unwrap();
    std::fs::copy(place.join("keys.toml"), place.join("keys.retired-7.toml")).unwrap();
    // The longest value of the file is the private key.
    let private = good.split('"').max_by_key(|part| part.len()).unwrap();
    assert!(private.len() > 40);

    let runtime = runtime_in(&dir);
    let served = runtime.clone();
    let serving = tokio::spawn(async move { api::serve(&served, state).await });
    let mut answers = Vec::new();
    for damaged in [false, true] {
        if damaged {
            let text = good.replacen("version", "version_", 1);
            std::fs::write(place.join("keys.toml"), text).unwrap();
        }
        for token in [Some(TOKEN), None] {
            let (status, body) = read(&runtime, "/api/zones/home/signing", token).await;
            assert_eq!(status, 200, "{body}");
            answers.push(serde_json::from_str::<serde_json::Value>(&body).unwrap());
            assert!(!body.contains(private), "the private key is in the answer");
            for word in ["secrets", "keys.toml", "keys.retired", "private"] {
                assert!(!body.contains(word), "{word}: {body}");
            }
        }
    }
    let (status, body) = read(&runtime, "/api/zones/home/signing", Some("wrong")).await;
    assert_eq!(status, 401, "{body}");
    serving.abort();
    assert_eq!(answers[0], answers[1]);
    assert_eq!(answers[0]["state"], "key_ready");
    assert_eq!(answers[0]["keys"][0]["dnskey"], dnskey);
    assert_eq!(answers[0]["ds"][0]["record"], ds.to_string());
    assert_eq!(answers[0]["retired_keys"], 1);
    assert_eq!(
        (&answers[2]["key_fault"], &answers[2]["ds"]),
        (&"damaged".into(), &serde_json::json!([]))
    );
}

/// The token of a new account of `role` that can change the zones at `apexes`.
#[cfg(debug_assertions)]
pub(super) fn account(state: &api::ApiState, role: tadoru_core::Role, apexes: &[&str]) -> String {
    account_with(state, role, &[], apexes)
}

/// The same with a level on each of `sections`.
#[cfg(debug_assertions)]
pub(super) fn account_with(
    state: &api::ApiState,
    role: tadoru_core::Role,
    sections: &[(tadoru_core::rights::Section, tadoru_core::rights::Level)],
    apexes: &[&str],
) -> String {
    use state::Grants;
    use tadoru_core::rights::Level;
    let by = tadoru_core::Acting::cli("test", "test");
    let now = tadoru_core::UnixSeconds::new(100);
    let name = format!("{role:?}").to_lowercase();
    let account = state
        .auth
        .create_account(&name, role, None, None, state::Vouch::Host, &by, now);
    let account = account.unwrap().unwrap().id;
    let zone = |apex: &&str| (dns_proto::Name::from_text(apex).unwrap(), Level::Modify);
    let grants = Grants::new(sections.iter().copied(), apexes.iter().map(zone)).unwrap();
    let holder = state::Holder::Account(&account);
    let set = state
        .auth
        .set_own_rights(
            holder,
            &grants,
            &Grants::default(),
            state::Vouch::Host,
            &by,
            now,
        )
        .unwrap();
    assert!(matches!(set, state::RightsSet::Applied { .. }), "{set:?}");
    let (presented, whole) = tadoru_core::Presented::generate();
    let token = state::Token {
        id: presented.id,
        verifier: tadoru_core::hash_token(&presented.secret),
        kind: state::TokenKind::Api,
        label: None,
        account: Some(account),
        created_at: now,
        expires_at: None,
        spent_at: None,
    };
    state
        .auth
        .put_token(&token, &tadoru_core::Acting::cli("test", "test"), now)
        .unwrap();
    whole.expose().to_string()
}

#[cfg(debug_assertions)]
fn with_keys(roots: &config::Roots, owner: &Arc<Owner>) -> config::ConfigManager {
    let manager = config::ConfigManager::open(roots).unwrap();
    config::with_key_files(manager, DnssecFiles::opener(Arc::clone(owner)))
}

/// A start of the server on `roots`, with the real key files.
#[cfg(debug_assertions)]
pub(super) fn started(
    roots: &config::Roots,
    owner: &Arc<Owner>,
    now: tadoru_core::UnixSeconds,
) -> (config::ConfigManager, Arc<settings::Live>) {
    let live = Arc::new(settings::Live::starting());
    let manager = with_keys(roots, owner).with_live(Arc::clone(&live));
    manager.witness().open_witness(now).unwrap();
    manager.recover(now).unwrap();
    let running = manager.generations().current().unwrap().unwrap();
    let snapshot = manager.snapshot_of(running).unwrap();
    let publish = |snapshot| {
        live.publish(snapshot);
        Ok::<(), config::CommandError>(())
    };
    manager
        .zones()
        .replay_and_publish(snapshot, publish)
        .unwrap();
    (manager, live)
}

/// After a loss of the facts of the signing, a damaged key file of one zone stops each primary, and the
/// reason names that file. An account with the right on another zone reads neither its path nor the id of
/// its zone, in any answer. A viewer of every zone and the socket read the whole reason.
/// Breaks: the reason of a stop goes to each account as it is; the records and the export give it as it
/// is; the viewer reads the fixed words.
#[cfg(debug_assertions)]
#[tokio::test]
async fn a_damaged_key_file_of_a_hidden_zone_is_not_named() {
    let (dir, before, owner) = served(&[("home", "home.arpa"), ("covert", "covert.test")]);
    let roots = before.config.roots().clone();
    // The start needs the state file for itself.
    drop(before);
    let place = roots.state.path.join("secrets/dnssec/covert");
    DnssecFiles::of(Arc::clone(&owner)).unwrap();
    for directory in ["secrets", "secrets/dnssec", "secrets/dnssec/covert"] {
        let directory = roots.state.path.join(directory);
        if !directory.exists() {
            std::fs::create_dir(&directory).unwrap();
        }
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let damage = || {
        let path = place.join("keys.toml");
        std::fs::write(&path, "no key file\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    };
    damage();

    // A start that finds no witness where a server had one.
    let now = tadoru_core::UnixSeconds::new(300);
    let ledger = state::testing::control(&roots.state.path).unwrap();
    ledger.mark_witness_since(now).unwrap();
    drop(ledger);
    state::testing::witness_dropped(&roots.state.path).unwrap();
    drop(started(&roots, &owner, now));
    // The person states the serials, which takes the damaged file out of the way for a moment. So the
    // loss of the facts of the signing is what is left.
    std::fs::remove_file(place.join("keys.toml")).unwrap();
    let stated = with_keys(&roots, &owner);
    stated.witness().accept_witness(None, "test", now).unwrap();
    drop(stated);
    damage();
    let (manager, live) = started(&roots, &owner, now);
    // The accounts come from another state root.
    let (_accounts, mut state) = api_state();
    let one = account(&state, tadoru_core::Role::Limited, &["home.arpa"]);
    (state.config, state.live) = (Arc::new(manager), live);

    let runtime = runtime_in(&dir);
    let served = runtime.clone();
    let serving = tokio::spawn(async move { api::serve(&served, state).await });
    let file = "secrets/dnssec/covert/keys.toml";
    let add = r#"{"add": ["new.home.arpa. 300 IN A 192.0.2.44"]}"#;
    let off = r#"{"enabled": false}"#;
    // A status of 0 is any refusal of the state of the zone. A change of the settings takes the right on
    // the section, whose holder can view every zone.
    for (method, path, body, status, tells) in [
        ("GET", "/api/zones", "", 200, true),
        ("GET", "/api/zones/home", "", 200, true),
        ("GET", "/api/zones/home/records", "", 503, true),
        ("GET", "/api/zones/home/export", "", 503, true),
        ("GET", "/api/zones/home/signing", "", 200, false),
        ("POST", "/api/zones/home/records", add, 503, true),
        ("POST", "/api/zones/home/check", off, 403, false),
        ("POST", "/api/zones/home/freeze", "", 0, false),
        ("POST", "/api/zones/home/checkpoint", "", 0, false),
        ("PATCH", "/api/zones/home", off, 403, false),
    ] {
        let what = format!("{method} {path}");
        let (got, answer) = ask(&runtime, (method, path), Some(&one), body).await;
        assert!(
            got == status || (status == 0 && ![401, 404, 500].contains(&got)),
            "{what}: {got} {answer}"
        );
        for word in ["covert", "secrets/", "keys.toml"] {
            assert!(!answer.contains(word), "{what}: {word}: {answer}");
        }
        for token in [Some(TOKEN), None] {
            if tells && method == "GET" {
                let (_, answer) = ask(&runtime, (method, path), token, body).await;
                assert!(answer.contains(file), "{what}: {answer}");
            }
        }
    }
    serving.abort();
}
