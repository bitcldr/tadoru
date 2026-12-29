//! `POST /api/zones/{id}/signing/rollover/confirm` on a signed zone with the real key files and the real stores,
//! through the socket of the API. The report of the looks is the one part that the test writes.

use config::LooksReport;
use serde_json::{Value, json};
use tadoru_core::rights::{Level, Section};
use tadoru_core::{
    AskedParent, LookSources, ParentShowed, ServerOrigin, SigningTask, StepLook, StepWait,
    StepWaitKind, ZoneLook, ZoneServer,
};

use super::route::{account_with, asked, runtime_in, served};
use super::turn_on::{now, signing, traced};
use super::*;
use crate::listeners::testing::api_state;

const PATH: &str = "/api/zones/plain/signing";
/// A server that the test looks at and that no setting of the zone names.
const HIDDEN: &str = "10.0.0.9:53";

/// A look of now at the step `seen` of the zone, in which a person can speak for the parent and for [`HIDDEN`].
fn look(manager: &config::ConfigManager, key_file: KeyFileId, seen: &str) -> ZoneLook {
    let zones = manager.zones();
    let id = ZoneId::new("plain").unwrap();
    let wait = StepWait {
        kind: StepWaitKind::Ds,
        proved: Duration::ZERO,
        needed: Duration::from_secs(7 * 24 * 60 * 60),
        is_running: false,
        is_over: false,
    };
    let step = StepLook {
        seen: seen.to_owned(),
        is_of_parent: true,
        chosen_at: Some(now()),
        failing: false,
        waits: vec![wait],
        missing: Vec::new(),
        more_missing: 0,
        lacks_parent_servers: false,
        lacks_servers_by_parent: false,
        parent_can_be_stated: true,
        can_be_stated: vec![ZoneServer {
            server: HIDDEN.parse().unwrap(),
            origin: ServerOrigin::NsSet,
            from_settings: false,
        }],
        edits: None,
    };
    ZoneLook {
        apex: String::from("plain.test."),
        key_file: *key_file.octets(),
        at: now(),
        whole: true,
        unconfirmed: Vec::new(),
        cut: false,
        rollover: None,
        parent: ParentShowed::Unknown,
        sources: LookSources {
            named: Vec::new(),
            mark: zones.signing().sources_mark(&id, &[]).unwrap(),
        },
        // `test` is a name of local use.
        asked_parent: AskedParent::LocalUse,
        step: Some(step),
    }
}

/// Who asks, with the word of the kernel where there is no token.
struct Asks<'a> {
    runtime: &'a Path,
    token: Option<String>,
}

impl Asks<'_> {
    async fn ask(&self, method: &str, path: &str, key: &str, body: Value) -> (u16, Value) {
        let body: &'static str = body.to_string().leak();
        let to = (method, path, key);
        let (status, answer) = asked(self.runtime, to, self.token.as_deref(), body).await;
        (status, serde_json::from_str(&answer).unwrap())
    }

    async fn get(&self, path: &str) -> Value {
        let (status, answer) = self.ask("GET", path, "g", Value::Null).await;
        assert_eq!(status, 200, "{answer}");
        answer
    }

    async fn confirm(&self, key: &str, body: &Value) -> (u16, Value) {
        let path = format!("{PATH}/rollover/confirm");
        self.ask("POST", &path, key, body.clone()).await
    }

    /// The type of the refusal of `body`.
    async fn refusal(&self, key: &str, body: &Value) -> (u16, String) {
        let (status, answer) = self.confirm(key, body).await;
        (status, answer["type"].as_str().unwrap().to_owned())
    }
}

/// The report of the looks says of a statement what the read offers, at the moment of the write. A statement that
/// comes too early, or that a server of the parent is against, is refused with no row, also where that came after
/// the person read the page and while the request waited. A repeat gets its answer with no place to read and
/// whatever the report says. The history has the address of a statement for who can view the resolver alone.
/// Breaks: the route judges by the page. An early statement passes. A repeat waits for a place to read. The history
/// has the address for each reader.
#[test]
fn a_statement_rests_on_the_newest_report() {
    let _open = settings::open_signing_for_tests();
    let (dir, before, owner) = served(&[("plain", "plain.test")]);
    let roots = before.config.roots().clone();
    drop(before);
    let files = DnssecFiles::of(Arc::clone(&owner)).unwrap();
    let (id, apex) = (
        ZoneId::new("plain").unwrap(),
        dns_proto::Name::from_text("plain.test").unwrap(),
    );
    let key = |state| {
        let algorithm = NewKeyAlgorithm::EcdsaP256Sha256;
        StoredKey::generate(algorithm, KeyRole::Csk, state).unwrap()
    };
    let keys = vec![key(RolloverState::Active), key(RolloverState::Incoming)];
    let of = SigningAlgorithm::EcdsaP256Sha256;
    let new = KeyFile::new(1, &apex, of, KeyMode::Csk, keys).unwrap();
    let key_file = files.prepare(&id, &apex, None, &new).unwrap();
    assert_eq!(files.commit(&id, None, key_file), KeyCommit::Written);
    drop(files);
    let clock = tempfile::tempdir().unwrap();
    let (_accounts, mut state) = api_state();
    let sections = [
        (Section::History, Level::View),
        (Section::Zones, Level::View),
    ];
    let limited = account_with(&state, tadoru_core::Role::Limited, &sections, &[]);

    traced(async {
        let (manager, live) = signing((&roots, &owner), clock.path());
        let (manager, report) = (Arc::new(manager), Arc::new(LooksReport::default()));
        (state.config, state.live) = (Arc::clone(&manager), live);
        state.signing_looks = Some(Arc::clone(&report));
        let runtime = runtime_in(&dir);
        let (serves, api) = (runtime.clone(), state.clone());
        let serving = tokio::spawn(async move { api::serve(&serves, api).await });
        let of = |token| Asks {
            runtime: &runtime,
            token,
        };
        let (person, reader) = (of(None), of(Some(limited)));

        let on = person
            .ask("PUT", PATH, "on", json!({"enabled": true}))
            .await;
        assert_eq!(on.0, 200, "{on:?}");
        let seen = person.get(PATH).await["rollover"]["seen"].clone();
        let goal = json!({"seen": seen});
        let finish = format!("{PATH}/rollover/finish");
        let chosen = person.ask("POST", &finish, "goal", goal).await;
        assert_eq!(chosen.0, 200, "{chosen:?}");
        let seen = person.get(PATH).await["rollover"]["seen"].clone();
        let seen = seen.as_str().unwrap();
        let good = look(&manager, key_file, seen);
        let says = |edit: &dyn Fn(&mut StepLook)| {
            let mut look = good.clone();
            edit(look.step.as_mut().unwrap());
            report.change(move |report| {
                report.task = SigningTask::Running;
                report.zones.insert(String::from("plain"), look);
            });
        };
        let parent = json!({"seen": seen, "fact": "parent_names_staying_key", "names_servers": false,
            "confirm": "plain.test"});
        let offers = async || {
            let page = person.get(PATH).await;
            let facts = page["rollover"]["facts"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            facts
                .iter()
                .any(|fact| fact["fact"] == "parent_names_staying_key")
        };
        let changed = (409, String::from("/problems/signing-changed"));

        type Edit = fn(&mut StepLook);
        let refused: [(&str, Edit); 3] = [
            ("early", |step| step.waits[0].kind = StepWaitKind::Dnskey),
            ("early for the old key", |step| {
                step.waits[0].kind = StepWaitKind::OldKey;
                step.lacks_servers_by_parent = true;
            }),
            ("a server of the parent is against it", |step| {
                step.parent_can_be_stated = false;
            }),
        ];
        for (case, edit) in refused {
            says(&edit);
            assert!(!offers().await, "{case}");
            assert_eq!(person.refusal(case, &parent).await, changed, "{case}");
        }

        // The page offers it, and an answer against it comes while the request waits.
        says(&|_| ());
        assert!(offers().await);
        let places = u32::try_from(api::SIGNING_READS_AT_ONCE).unwrap();
        let held = Arc::clone(&state.signing_reads);
        let held = held.acquire_many_owned(places).await.unwrap();
        let waits = person.refusal("late", &parent);
        let comes = async {
            tokio::time::sleep(Duration::from_millis(200)).await;
            says(&refused[2].1);
            drop(held);
        };
        assert_eq!(tokio::join!(waits, comes).0, changed);
        let rows = async |asks: &Asks<'_>| {
            let page = asks.get("/api/audit?ledger=overrides&limit=200").await;
            let mut rows = page["rows"].as_array().unwrap().clone();
            rows.retain(|row| row["action"].as_str().unwrap().starts_with("state-"));
            rows
        };
        assert_eq!(rows(&person).await, [Value::Null; 0]);

        // A repeat needs no place to read and no report.
        says(&|_| ());
        let kept = person.confirm("kept", &parent).await;
        assert_eq!(kept.0, 200, "{kept:?}");
        let server = json!({"seen": seen, "fact": "server_is_current", "server": HIDDEN,
            "confirm": "plain.test"});
        let of_server = person.confirm("server", &server).await;
        assert_eq!(of_server.0, 200, "{of_server:?}");
        report.change(|report| *report = tadoru_core::SigningLooks::default());
        let held = Arc::clone(&state.signing_reads);
        let held = held.acquire_many_owned(places).await.unwrap();
        assert_eq!(person.confirm("kept", &parent).await, kept);
        assert_eq!(person.confirm("server", &server).await, of_server);
        let busy = person.refusal("new", &parent).await;
        assert_eq!(busy, (503, String::from("/problems/signing-busy")));
        drop(held);

        // One row, and two readers.
        for (asks, sees) in [(&person, true), (&reader, false)] {
            let rows = rows(asks).await;
            assert_eq!(rows.len(), 2, "{rows:?}");
            let row = rows.iter().find(|row| row["action"] == "state-server");
            let path = format!(
                "/api/audit/overrides/{}",
                row.unwrap()["row"].as_str().unwrap()
            );
            let one = asks.get(&path).await;
            for text in [&row.unwrap()["detail"], &one["detail"], &one["said"]] {
                assert_eq!(text.as_str().unwrap().contains("10.0.0.9"), sees, "{text}");
            }
            assert_eq!(one.to_string().contains("10.0.0.9"), sees, "{one}");
        }
        serving.abort();
        let _ = serving.await;
    });
}
