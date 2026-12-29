//! `PUT /api/zones/{id}/signing` over the real key files, through the socket of the API.

use super::import::holders;
use super::route::{account, asked, runtime_in, served, started};
use super::*;
use crate::listeners::testing::{TOKEN, api_state};

/// What a capture of the log kept.
#[derive(Clone, Default)]
struct Kept(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Kept {
    fn write(&mut self, part: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(part);
        Ok(part.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Run `work` on a runtime whose threads sign zones and write each line of the log to the capture.
pub(super) fn traced(work: impl Future<Output = ()>) -> Vec<u8> {
    let kept = Kept::default();
    let sink = kept.clone();
    let log = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || sink.clone())
        .finish();
    let log = tracing::Dispatch::new(log);
    tracing::dispatcher::with_default(&log, || {
        let inherited = log.clone();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .on_thread_start(move || {
                std::mem::forget(tracing::dispatcher::set_default(&inherited));
                std::mem::forget(settings::open_signing_for_tests());
            })
            .build()
            .unwrap();
        runtime.block_on(work);
    });
    let kept = kept.0.lock().unwrap();
    kept.clone()
}

/// The names and the octets of the key files of each zone.
fn key_files(state: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut all = Vec::new();
    for zone in std::fs::read_dir(state.join("secrets/dnssec")).unwrap() {
        for file in std::fs::read_dir(zone.unwrap().path()).unwrap() {
            let path = file.unwrap().path();
            let octets = std::fs::read(&path).unwrap();
            all.push((path, octets));
        }
    }
    all.sort();
    all
}

/// Who asks: a holder of a token, or the word of the kernel alone.
struct Asks<'a> {
    runtime: &'a Path,
    answers: std::cell::RefCell<String>,
    asked: std::cell::Cell<u32>,
}

impl Asks<'_> {
    async fn put(&self, zone: &str, body: &'static str, token: Option<&str>) -> (u16, String) {
        self.asked.set(self.asked.get() + 1);
        let key = format!("k{}", self.asked.get());
        self.put_as(&key, zone, body, token).await
    }

    async fn put_as(
        &self,
        key: &str,
        zone: &str,
        body: &'static str,
        token: Option<&str>,
    ) -> (u16, String) {
        let path = format!("/api/zones/{zone}/signing");
        let (status, answer) = asked(self.runtime, ("PUT", &path, key), token, body).await;
        self.answers.borrow_mut().push_str(&answer);
        (status, answer)
    }
}

/// A start as [`started`] gives it, whose saves sign zones by a clock of `clock`.
pub(super) fn signing(
    (roots, owner): (&config::Roots, &Arc<Owner>),
    clock: &Path,
) -> (config::ConfigManager, Arc<settings::Live>) {
    let (manager, live) = started(roots, owner, now());
    config::sign_by_the_host_for_tests(&manager, clock);
    (manager, live)
}

pub(super) fn now() -> tadoru_core::UnixSeconds {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    tadoru_core::UnixSeconds::new(since.unwrap().as_secs().cast_signed())
}

fn parsed(answer: &str) -> serde_json::Value {
    serde_json::from_str(answer).unwrap()
}

const ON: &str = r#"{"enabled": true}"#;
const NEW: &str = r#"{"enabled": true, "new_key": true}"#;

/// An operator turns the signing on and makes the first key. A key file leaves its place for an
/// admin and for the kernel's word alone, and a held name gets a key from them alone. Each refusal comes
/// before a file moves. No answer, no line of the log and no other file of the roots has a private key, and
/// no answer has the identity of a key file.
/// Breaks: each caller can replace a key file. The kernel's word cannot. The role is judged after the old
/// file has its new name. The log has the text of the key file.
#[test]
fn a_key_file_leaves_its_place_for_an_admin_alone() {
    let _open = settings::open_signing_for_tests();
    let zones = ["home", "other", "plain", "covert"];
    let apexes = ["home.arpa", "other.test", "plain.test", "covert.test"];
    let named: Vec<_> = zones.into_iter().zip(apexes).collect();
    let (dir, before, owner) = served(&named);
    let roots = before.config.roots().clone();
    drop(before);
    let files = DnssecFiles::of(Arc::clone(&owner)).unwrap();
    for (id, apex) in &named {
        if *id == "plain" {
            continue;
        }
        let (id, apex) = (
            ZoneId::new(id).unwrap(),
            dns_proto::Name::from_text(apex).unwrap(),
        );
        let key = StoredKey::generate(
            NewKeyAlgorithm::EcdsaP256Sha256,
            KeyRole::Csk,
            RolloverState::Active,
        );
        let of = SigningAlgorithm::EcdsaP256Sha256;
        let new = KeyFile::new(1, &apex, of, KeyMode::Csk, vec![key.unwrap()]).unwrap();
        let to = files.prepare(&id, &apex, None, &new).unwrap();
        assert_eq!(files.commit(&id, None, to), KeyCommit::Written);
    }
    drop(files);
    let state_root = roots.state.path.clone();
    let clock = tempfile::tempdir().unwrap();
    let answers = std::cell::RefCell::new(String::new());
    let (_accounts, mut state) = api_state();
    let one = account(&state, tadoru_core::Role::Operator, &[]);
    let limited = account(&state, tadoru_core::Role::Limited, &["home.arpa"]);
    let admin = account(&state, tadoru_core::Role::Admin, &[]);

    let log = traced(async {
        let (manager, live) = signing((&roots, &owner), clock.path());
        (state.config, state.live) = (Arc::new(manager), live);
        let runtime = runtime_in(&dir);
        let (serves, api) = (runtime.clone(), state.clone());
        let serving = tokio::spawn(async move { api::serve(&serves, api).await });
        let asks = Asks {
            runtime: &runtime,
            answers: std::cell::RefCell::new(String::new()),
            asked: std::cell::Cell::new(0),
        };

        let old = key_files(&state_root);
        for (zone, body, token, status) in [
            ("home", NEW, Some(one.as_str()), 403),
            ("home", NEW, Some(TOKEN), 403),
            ("home", ON, Some(TOKEN), 403),
            ("home", ON, Some("wrong"), 401),
            ("home", NEW, Some(limited.as_str()), 403),
            ("covert", NEW, Some(limited.as_str()), 404),
        ] {
            let (got, answer) = asks.put(zone, body, token).await;
            assert_eq!(got, status, "{zone} {body}: {answer}");
            assert!(key_files(&state_root) == old, "{zone} {body}: {answer}");
        }

        // The first key, a repeat of its request, and a request that has nothing to do.
        let (status, made) = asks.put_as("first", "plain", ON, Some(&one)).await;
        assert_eq!(status, 200, "{made}");
        let done = parsed(&made);
        assert_eq!(done["key"]["outcome"], "made", "{made}");
        assert!(done["revision"].is_u64() && done.get("problem").is_none());
        let again = asks.put_as("first", "plain", ON, Some(&one)).await;
        assert_eq!(again, (200, made));
        let (status, answer) = asks.put("plain", ON, Some(&one)).await;
        assert_eq!(
            (status, &parsed(&answer)["key"]["outcome"]),
            (200, &"in_place_before".into())
        );
        let path = "/api/zones/plain/signing";
        let (_, shown) = asked(&runtime, ("GET", path, "g"), Some(&one), "").await;
        let shown = parsed(&shown);
        for part in ["tag", "algorithm"] {
            assert_eq!(done["key"][part], shown["keys"][0][part], "{part}");
        }
        // What the pages of the console read of a signed zone and of the others. `test` is a name
        // of local use, so no look asks a parent and no wait runs.
        let what = ["state", "parent_kind", "algorithm", "denial"];
        let said: Vec<_> = what.map(|field| shown[field].clone()).into();
        assert_eq!(said, ["signed", "local_use", "ecdsap256sha256", "nsec"]);
        assert_eq!(shown["signature_days"], 30, "{shown}");
        assert_eq!(
            shown["stop_wait"],
            serde_json::json!({"reason": "local_use"})
        );
        let (_, one_row) = asked(&runtime, ("GET", "/api/zones/plain", "g"), Some(&one), "").await;
        let one_row = parsed(&one_row);
        assert_eq!(
            (&one_row["signed"], &one_row["can_sign"]),
            (&true.into(), &true.into())
        );
        let (_, list) = asked(&runtime, ("GET", "/api/zones", "g"), Some(&one), "").await;
        let list = parsed(&list);
        for row in list.as_array().unwrap() {
            assert_eq!(row["signed"], row["id"] == "plain", "{row}");
            assert!(row.get("can_sign").is_none(), "{row}");
        }

        for (zone, token) in [("home", None), ("other", Some(admin.as_str()))] {
            let (status, answer) = asks.put(zone, NEW, token).await;
            assert_eq!(status, 200, "{answer}");
            let done = parsed(&answer);
            assert_eq!(done["key"]["outcome"], "made", "{answer}");
            let retired = done["key"]["retired"].as_str().unwrap();
            let kept = state_root.join("secrets/dnssec").join(zone).join(retired);
            assert!(kept.exists(), "{answer}");
        }
        answers.borrow_mut().push_str(&asks.answers.borrow());
        serving.abort();
        let _ = serving.await;
    });

    let files = key_files(&state_root);
    // The four in place, and the two that left.
    assert_eq!(files.len(), 6);
    let said = answers.into_inner();
    for (_, octets) in &files {
        let text = std::str::from_utf8(octets).unwrap();
        // The longest value of the file is the private key.
        let private = text.split('"').max_by_key(|part| part.len()).unwrap();
        let needle = &private.as_bytes()[52..84];
        let is_in = |place: &[u8]| place.windows(needle.len()).any(|part| part == needle);
        assert!(!is_in(said.as_bytes()), "a private key is in an answer");
        assert!(!is_in(&log), "a private key is in the log");
        let identity = KeyFileId::read_from(&mut octets.as_slice()).unwrap();
        let hex: String = identity
            .octets()
            .iter()
            .map(|one| format!("{one:02x}"))
            .collect();
        assert!(
            !said.contains(&hex),
            "the identity of a key file is in an answer"
        );
        let mut found = Vec::new();
        holders(dir.path(), &[needle], &mut found);
        assert!(
            found
                .iter()
                .all(|path| files.iter().any(|(own, _)| own == path)),
            "{found:?}"
        );
    }
    let log = String::from_utf8_lossy(&log);
    assert!(log.contains("a request to turn the signing of a zone on ended"));
}

/// The mark in a refusal of the route, where it has one.
fn mark_in(answer: &str) -> Option<String> {
    let (_, rest) = answer.split_once("--old-ds-is-gone ")?;
    let mark = rest.get(..32)?;
    mark.bytes()
        .all(|digit| digit.is_ascii_hexdigit())
        .then(|| mark.to_owned())
}

/// The field with the earlier ends in a refusal of the route: the commands, the count of the rest and the mark.
fn ends_in(answer: &str) -> Option<(Vec<String>, u64, Option<String>)> {
    let answer = parsed(answer);
    let field = answer.get("old_ds_ends")?;
    let ends = field["ends"].as_array().unwrap().iter().map(|end| {
        assert_eq!(end["action"], "leave", "{end}");
        assert!(end["at"].as_i64().unwrap() > 0, "{end}");
        end["command"].as_str().unwrap().to_owned()
    });
    let mark = field
        .get("mark")
        .map(|mark| mark.as_str().unwrap().to_owned());
    Some((ends.collect(), field["more"].as_u64().unwrap(), mark))
}

/// The signing of a name ended before by an override. Who has no credential, and who cannot change the zone,
/// hears nothing of that. An operator hears each end and gets no mark, also with the right one in the request.
/// An admin gets the mark, and the change with it signs the zone. The mark of fewer ends is refused with the
/// new one. The kernel's word on the socket counts as an admin. No refusal makes a key.
/// The refusals have the ends and the mark in a field too, as the text has them.
/// Breaks: the role is not judged for the answer. The text or the field for an operator has the mark. An old
/// mark counts. A refusal for another reason has the field.
#[test]
fn an_admin_alone_answers_for_the_old_ds_records() {
    let _open = settings::open_signing_for_tests();
    let (dir, before, owner) = served(&[("home", "home.arpa"), ("other", "other.test")]);
    let roots = before.config.roots().clone();
    drop(before);
    let state_root = roots.state.path.clone();
    let clock = tempfile::tempdir().unwrap();
    let (_accounts, mut state) = api_state();
    let operator = account(&state, tadoru_core::Role::Operator, &[]);
    let limited = account(&state, tadoru_core::Role::Limited, &["home.arpa"]);
    let admin = account(&state, tadoru_core::Role::Admin, &[]);

    traced(async {
        let (manager, live) = signing((&roots, &owner), clock.path());
        (state.config, state.live) = (Arc::new(manager), live);
        let ledger = state::ControlStore::open(&state_root).unwrap();
        let ends = |name: &str, apex: &[u8]| {
            let new = state::NewOverride {
                audit: [u8::try_from(name.len()).unwrap(); 16],
                command: &config::CommandId::new(name).unwrap(),
                apex,
                asked: state::OverrideWay::Leave,
                actor: "a person",
                by: &tadoru_core::Acting::socket("a person"),
                shown: "the state",
                said: "the words",
            };
            let end = state::OverrideEnd::Applied("the signing ended");
            ledger.end_override(&new, end, now()).unwrap();
        };
        let (home, other) = (b"\x04home\x04arpa\0", b"\x05other\x04test\0");
        ends("one", home);
        ends("elsewhere", other);
        let runtime = runtime_in(&dir);
        let (serves, api) = (runtime.clone(), state.clone());
        let serving = tokio::spawn(async move { api::serve(&serves, api).await });
        let asks = Asks {
            runtime: &runtime,
            answers: std::cell::RefCell::new(String::new()),
            asked: std::cell::Cell::new(0),
        };
        let with = |mark: &str| -> &'static str {
            format!(r#"{{"enabled": true, "old_ds_is_gone": "{mark}"}}"#).leak()
        };
        let has_no_key = || {
            let place = state_root.join("secrets/dnssec/home");
            std::fs::read_dir(place).map_or(0, Iterator::count) == 0
        };

        let (status, first) = asks.put("home", ON, Some(&admin)).await;
        assert_eq!(status, 409, "{first}");
        assert!(first.contains("/problems/signing-refused"), "{first}");
        assert!(
            first.contains("by command one") && first.contains("`old_ds_is_gone`"),
            "{first}"
        );
        let old = mark_in(&first).unwrap();
        let named = |names: &[&str]| names.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(
            ends_in(&first),
            Some((named(&["one"]), 0, Some(old.clone())))
        );
        for (token, body, status) in [
            (Some("wrong"), with(&old), 401),
            (Some(limited.as_str()), with(&old), 403),
            (Some(operator.as_str()), ON, 403),
            (Some(operator.as_str()), with(&old), 403),
        ] {
            let (got, answer) = asks.put("home", body, token).await;
            assert_eq!(got, status, "{answer}");
            assert!(
                !answer.contains(&old) && mark_in(&answer).is_none(),
                "{answer}"
            );
            let is_operator = token == Some(operator.as_str());
            assert_eq!(answer.contains("by command one"), is_operator, "{answer}");
            let ends = is_operator.then(|| (named(&["one"]), 0, None));
            assert_eq!(ends_in(&answer), ends, "{answer}");
            assert_eq!(
                answer.contains("An admin has to say"),
                is_operator,
                "{answer}"
            );
            assert!(has_no_key(), "{answer}");
        }

        ends("three", home);
        let (status, again) = asks.put("home", with(&old), Some(&admin)).await;
        assert_eq!(status, 409, "{again}");
        let new = mark_in(&again).unwrap();
        assert!(new != old && again.contains("by command three"), "{again}");
        assert!(has_no_key(), "{again}");
        let (names, more, mark) = ends_in(&again).unwrap();
        assert_eq!(
            (names.len(), more, mark),
            (2, 0, Some(new.clone())),
            "{again}"
        );
        let (status, made) = asks.put_as("signs", "home", with(&new), Some(&admin)).await;
        assert_eq!(status, 200, "{made}");
        assert_eq!(parsed(&made)["key"]["outcome"], "made", "{made}");
        assert!(ledger.open_ends(home).unwrap().is_none());
        let repeat = asks.put_as("signs", "home", with(&new), Some(&admin)).await;
        assert_eq!(repeat, (200, made));
        let (status, answer) = asks.put("home", with(&new), Some(&admin)).await;
        assert_eq!(status, 409, "{answer}");
        assert!(answer.contains("no earlier end"), "{answer}");
        assert_eq!(ends_in(&answer), None, "{answer}");

        let (status, refused) = asks.put("other", ON, None).await;
        assert_eq!(status, 409, "{refused}");
        let mark = mark_in(&refused).unwrap();
        let own = Some((named(&["elsewhere"]), 0, Some(mark.clone())));
        assert_eq!(ends_in(&refused), own, "{refused}");
        let (status, made) = asks.put("other", with(&mark), None).await;
        assert_eq!(status, 200, "{made}");
        assert!(ledger.open_ends(other).unwrap().is_none());
        serving.abort();
        let _ = serving.await;
    });
}

/// After a loss of the facts of the signing, the name of a signed zone is held. A new key for it needs an
/// admin or the kernel's word, and the refusal comes before a file moves. The hold stays.
/// Break: an operator changes the key of a held name.
#[test]
fn a_held_name_gets_a_key_from_an_admin_alone() {
    let _open = settings::open_signing_for_tests();
    let (dir, before, owner) = served(&[("home", "home.arpa")]);
    let roots = before.config.roots().clone();
    drop(before);
    let (_accounts, mut state) = api_state();
    let one = account(&state, tadoru_core::Role::Operator, &[]);
    let state_root = roots.state.path.clone();
    let clock = tempfile::tempdir().unwrap();
    drop(traced(async {
        let (manager, _live) = signing((&roots, &owner), clock.path());
        let on = config::SignOn {
            zone: ZoneId::new("home").unwrap(),
            algorithm: config::SignChoice::Keep,
            denial: config::SignChoice::Keep,
            signature_days: config::SignChoice::Keep,
            new_key: false,
            may_replace: false,
            old_ds_is_gone: None,
        };
        let by = (
            config::ChangeOrigin::Filesystem,
            tadoru_core::rights::Authority::Server,
            tadoru_core::Acting::server(),
        );
        let id = config::CommandId::new("on").unwrap();
        manager
            .zones()
            .signing()
            .turn_on(&id, &by, &on, now())
            .unwrap();
        drop(manager);
        state::testing::witness_dropped(&roots.state.path).unwrap();

        let (manager, live) = signing((&roots, &owner), clock.path());
        (state.config, state.live) = (Arc::new(manager), live);
        let runtime = runtime_in(&dir);
        let (serves, api) = (runtime.clone(), state.clone());
        let serving = tokio::spawn(async move { api::serve(&serves, api).await });
        let asks = Asks {
            runtime: &runtime,
            answers: std::cell::RefCell::default(),
            asked: std::cell::Cell::new(0),
        };
        let old = key_files(&state_root);
        let (status, answer) = asks.put("home", NEW, Some(&one)).await;
        assert_eq!(status, 403, "{answer}");
        assert!(key_files(&state_root) == old, "{answer}");
        let (status, answer) = asks.put("home", NEW, None).await;
        assert_eq!(status, 200, "{answer}");
        assert_eq!(parsed(&answer)["key"]["outcome"], "made", "{answer}");
        assert_eq!(key_files(&state_root).len(), 2);
        let shown = asked(&runtime, ("GET", "/api/zones/home/signing", "g"), None, "").await;
        assert_eq!(parsed(&shown.1)["state"], "held", "{}", shown.1);
        serving.abort();
        let _ = serving.await;
    }));
}

/// A key file with a wrong mode, a damaged one, and a prepared one that nothing names are each refused for an
/// operator with words that name no file and no fault. The log has them, and each file stays.
/// Breaks: the route gives the words of the config manager. The log has not the reason.
#[test]
fn a_refused_key_file_has_no_name_in_the_answer() {
    use std::os::unix::fs::PermissionsExt as _;
    let _open = settings::open_signing_for_tests();
    let named = [
        ("mode", "mode.test"),
        ("damaged", "damaged.test"),
        ("next", "next.test"),
    ];
    let (dir, before, owner) = served(&named);
    let roots = before.config.roots().clone();
    drop(before);
    let state_root = roots.state.path.clone();
    let (_accounts, mut state) = api_state();
    let one = account(&state, tadoru_core::Role::Operator, &[]);
    let clock = tempfile::tempdir().unwrap();
    let log = traced(async {
        let (manager, live) = signing((&roots, &owner), clock.path());
        (state.config, state.live) = (Arc::new(manager), live);
        let runtime = runtime_in(&dir);
        let (serves, api) = (runtime.clone(), state.clone());
        let serving = tokio::spawn(async move { api::serve(&serves, api).await });
        let asks = Asks {
            runtime: &runtime,
            answers: std::cell::RefCell::default(),
            asked: std::cell::Cell::new(0),
        };
        for (zone, file, mode) in [
            ("mode", "keys.toml", 0o644),
            ("damaged", "keys.toml", 0o600),
            ("next", "keys.toml.next", 0o600),
        ] {
            let place = state_root.join("secrets/dnssec").join(zone);
            std::fs::create_dir_all(&place).unwrap();
            for made in [
                state_root.join("secrets"),
                state_root.join("secrets/dnssec"),
                place.clone(),
            ] {
                std::fs::set_permissions(&made, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
            let path = place.join(file);
            std::fs::write(&path, "no key file\n").unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        let old = key_files(&state_root);
        for (zone, body, words) in [
            ("mode", ON, "cannot be used"),
            ("mode", NEW, "cannot be used"),
            ("damaged", ON, "is damaged"),
            (
                "next",
                ON,
                "Do not delete one, because it can be the only copy of a key",
            ),
        ] {
            let (status, answer) = asks.put(zone, body, Some(&one)).await;
            assert!([409, 422].contains(&status), "{zone} {body}: {answer}");
            assert!(answer.contains(words), "{zone} {body}: {answer}");
            for name in ["secrets", "keys.toml", "keys.retired", "refused:"] {
                assert!(!answer.contains(name), "{zone} {body}: {answer}");
            }
            assert!(key_files(&state_root) == old, "{zone} {body}: {answer}");
        }
        serving.abort();
        let _ = serving.await;
    });
    let log = String::from_utf8_lossy(&log);
    for name in [
        "secrets/dnssec/mode/keys.toml",
        "keys.toml.damaged-1",
        "keys.toml.next",
    ] {
        assert!(log.contains(name), "{name}");
    }
}
