//! `GET /api/zones/{id}/signing` over the real key files, through the socket of the API.

use http_body_util::BodyExt as _;

use super::*;

/// The answer of the socket in `runtime` to a GET of `path`, with `token` or with the word of the
/// kernel alone.
async fn read(runtime: &Path, path: &str, token: Option<&str>) -> (u16, String) {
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
        .uri(path)
        .header("host", "localhost");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let request = request
        .body(http_body_util::Empty::<hyper::body::Bytes>::new())
        .unwrap();
    let answer = sender.send_request(request).await.unwrap();
    let status = answer.status().as_u16();
    let bytes = answer.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

/// A viewer and the socket read the public key and the DS record of the key in place. No answer has a
/// line of the private key, of a good file or of a damaged one, and none has the name or the directory
/// of a key file. Breaks: the row has the text of a fault; the row has the names of the retired files.
#[tokio::test]
async fn the_answer_has_nothing_of_the_private_key() {
    use crate::listeners::testing::{TOKEN, api_state};
    let (dir, mut state) = api_state();
    let roots = state.config.roots().clone();
    let owner = Arc::new(state::owner::testing::take(&roots.state.path).unwrap());
    let manager = config::ConfigManager::open(&roots)
        .unwrap()
        .with_live(Arc::clone(&state.live));
    let manager = config::with_key_files(manager, DnssecFiles::opener(Arc::clone(&owner)));
    let file = |name: &str, content: &str| config::Payload::CreateFile {
        path: PathBuf::from(format!("zones/home/{name}")),
        content: content.to_owned(),
    };
    let zone = vec![
        file("zone.toml", "name = \"home.arpa\"\nkind = \"primary\"\n"),
        file(
            "records.zone",
            "$TTL 300\n@ IN SOA ns admin ( 7 3600 600 604800 300 )\n@ IN NS ns\nns IN A 192.0.2.1\n",
        ),
    ];
    let command = config::Command {
        id: config::CommandId::new("a-zone").unwrap(),
        origin: config::ChangeOrigin::Filesystem,
        authority: tadoru_core::rights::Authority::Server,
        revision: None,
        payload: config::Payload::Batch(zone),
    };
    let made = manager.submit(command, tadoru_core::UnixSeconds::new(200));
    made.unwrap();
    state.config = Arc::new(manager);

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
    let place = roots.state.path.join("secrets/dnssec/home");
    let good = std::fs::read_to_string(place.join("keys.toml")).unwrap();
    std::fs::copy(place.join("keys.toml"), place.join("keys.retired-7.toml")).unwrap();
    // The longest value of the file is the private key.
    let private = good.split('"').max_by_key(|part| part.len()).unwrap();
    assert!(private.len() > 40);

    let runtime = dir.path().join("api");
    std::fs::create_dir(&runtime).unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o700)).unwrap();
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
