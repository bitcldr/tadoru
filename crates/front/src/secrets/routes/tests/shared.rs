//! The shared secret and the list of all secrets over the socket of the API, with the real secret
//! task: a write and a clear to the file, a change that came to the writer too late, and a look at
//! the files that a disk holds.

use state::ActOutcome;

use super::*;

const CLIENT: &str = "/api/secrets/oidc_client_secret";
const LIST: &str = "/api/secrets";
const FILE: &str = "secrets/shared/oidc_client_secret";

fn body_of(value: &str) -> Option<String> {
    Some(serde_json::json!({ "value": value }).to_string())
}

impl Rig {
    /// The row of `name` in the list of all secrets.
    async fn listed(&self, name: &str) -> serde_json::Value {
        let (status, body) = self.send("GET", LIST, None).await;
        assert_eq!(status, 200, "{body}");
        assert!(!body.contains(MARKER), "{body}");
        let list: serde_json::Value = serde_json::from_str(&body).unwrap();
        let mut rows = list["secrets"].as_array().unwrap().iter();
        rows.find(|row| row["name"] == name).unwrap().clone()
    }

    /// The last act, once it has its end.
    async fn ended_act(&self) -> state::Act {
        tokio::time::timeout(DEADLINE, async {
            loop {
                let act = self.config.acts().recent(1).unwrap().remove(0);
                if act.outcome != ActOutcome::Started {
                    return act;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the act has its end")
    }
}

/// A write and a clear of the client secret, through the route to the file, the list, the act and
/// the log, which calls it a shared secret. A key file of the root is in the list too. No line and
/// no answer holds a value. Break: name the secret of the node in the log, or answer the list from
/// the book alone.
#[test]
fn a_write_and_a_clear_of_the_client_secret_reach_its_file() {
    let mut actor = String::new();
    let kept = &mut actor;
    let text = traced(false, |_| async move {
        let rig = rig(DEADLINE).await;
        *kept = rig.actor.clone();
        assert_eq!(rig.listed("oidc_client_secret").await["set"], false);
        let sent = rig.send("PUT", CLIENT, body_of(MARKER)).await;
        // The task of this test has no configuration, so no settings name a provider.
        let answer = format!(
            r#"{{"reload":"none","bound":false,"note":"{}"}}"#,
            api::node_secrets::NOT_BOUND
        );
        assert_eq!(sent, (200, answer));
        let file = rig.root.path().join(FILE);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), MARKER);
        let row = rig.listed("oidc_client_secret").await;
        assert_eq!(
            (&row["set"], &row["readable"]),
            (&true.into(), &true.into())
        );
        assert!(row["changed_at"].as_i64().unwrap() > 1_700_000_000, "{row}");
        let act = rig.ended_act().await;
        assert_eq!(
            (&*act.action, act.object.as_deref()),
            ("secret-set", Some("oidc_client_secret"))
        );
        assert!(matches!(act.outcome, ActOutcome::Done { .. }), "{act:?}");

        std::fs::write(rig.root.path().join("setup-token"), MARKER).unwrap();
        assert_eq!(rig.listed("setup_token").await["reason"], "wrong_mode");

        let sent = rig.send("DELETE", CLIENT, None).await;
        assert_eq!(sent, (200, String::from(r#"{"reload":"none"}"#)));
        assert!(!file.exists());
        assert_eq!(rig.ended_act().await.action, "secret-clear");
        rig.stop().await;
    });
    let lines = changes_of(&text, &actor);
    assert_eq!(lines.len(), 2, "{text}");
    for line in lines {
        assert!(
            line.contains("a change of a shared secret is in place"),
            "{line}"
        );
        assert!(line.contains("oidc_client_secret"), "{line}");
    }
    assert!(!text.contains(MARKER));
}

/// A write and a clear that wait behind another change of the writer past their end change nothing,
/// though the writer takes them: the file and the book hold the value of before, the act ends with
/// `expired`, and the log says that the change was not made. The client got 503
/// `secret-uncertain` at the end of its wait. Break: leave out the look at the end in `write` or in
/// `clear`, or make the end from the moment that the writer takes the change.
#[test]
fn a_change_that_waited_past_its_end_does_not_start() {
    let mut actor = String::new();
    let kept = &mut actor;
    let text = traced(false, |_| async move {
        let rig = rig(SHORT).await;
        *kept = rig.actor.clone();
        let secrets = rig.running.secrets.clone();
        let client = tadoru_core::SharedSecret::OidcClientSecret;
        secrets.write(client, Secret::new("before")).await.unwrap();
        for (method, body) in [("PUT", body_of(MARKER)), ("DELETE", None)] {
            // Another change of the writer, which no route sent, so no permit is out.
            let (reached, release) = rig.running.files.faults.hold(Step::Write);
            let other = secrets.clone();
            let held = tokio::spawn(async move {
                other
                    .write(NodeSecret::OutboundProxyPassword, Secret::new("held"))
                    .await
            });
            tokio::time::timeout(DEADLINE, reached)
                .await
                .unwrap()
                .unwrap();
            let (status, answer) = rig.send(method, CLIENT, body).await;
            assert_eq!(
                (status, kind(&answer)),
                (503, String::from("/problems/secret-uncertain")),
                "{method}"
            );
            release.send(()).unwrap();
            held.await.unwrap().unwrap();
            let act = rig.ended_act().await;
            assert!(
                matches!(&act.outcome, ActOutcome::Failed { problem, .. } if problem == "expired"),
                "{method}: {act:?}"
            );
            let file = std::fs::read_to_string(rig.root.path().join(FILE)).unwrap();
            assert_eq!(file, "before", "{method}");
            let book = secrets.book().load();
            let Held::Set { value, .. } = &book.entry(client).held else {
                panic!("{method}: the book lost the value")
            };
            assert_eq!(value.expose(), "before", "{method}");
        }
        rig.stop().await;
    });
    let lines = changes_of(&text, &actor);
    assert_eq!(lines.len(), 2, "{text}");
    for line in lines {
        assert!(
            line.contains("a change of a shared secret was not made"),
            "{line}"
        );
        assert!(line.contains("result=\"expired\""), "{line}");
    }
}

/// A look at the files that a disk holds delays no change, no list of the node and no stop. The
/// list itself comes at its bound: the client secret from the book, and `unfinished` for each kind
/// that the look did not answer. A second list does not start a second look. Break: await the look
/// in the loop of the task, or join it at the stop.
#[tokio::test]
async fn a_look_that_hangs_delays_no_change() {
    let rig = Arc::new(rig(DEADLINE).await);
    std::fs::create_dir_all(rig.root.path().join("pki/acme/accounts")).unwrap();
    let (reached, release) = rig.running.files.faults.hold(Step::ListKeys);
    let listing = tokio::spawn({
        let rig = Arc::clone(&rig);
        async move { rig.listed("acme_account_key").await }
    });
    tokio::time::timeout(DEADLINE, reached)
        .await
        .unwrap()
        .unwrap();
    let start = std::time::Instant::now();
    assert_eq!(rig.send("PUT", CLIENT, body_of("during")).await.0, 200);
    assert_eq!(rig.put("during").await.0, 200);
    assert_eq!(rig.list().await["set"], true);
    assert!(!listing.is_finished(), "the list answered before its bound");
    assert!(
        start.elapsed() < list::BOUND,
        "a change waited for the look"
    );
    // The second list does not wait for the first one.
    let asked = std::time::Instant::now();
    let (_, second) = rig.send("GET", LIST, None).await;
    assert!(
        asked.elapsed() < Duration::from_secs(2),
        "a list waited for another one"
    );
    let second: serde_json::Value = serde_json::from_str(&second).unwrap();
    assert_eq!(second["secrets"][2]["readable"], true, "{second}");
    assert_eq!(second["secrets"][9]["reason"], "unfinished", "{second}");
    assert_eq!(listing.await.unwrap()["reason"], "unfinished");
    let looks = rig.running.files.faults.seen();
    assert_eq!(
        looks.iter().filter(|step| **step == Step::ListKeys).count(),
        1
    );
    drop(release);
    Arc::into_inner(rig).unwrap().stop().await;
}

/// One ask for the list, sent to the task: where its answer comes.
async fn asked_every(asks: &mpsc::Sender<SecretAsk>) -> oneshot::Receiver<Vec<Listed>> {
    let (reply, answer) = oneshot::channel();
    asks.send(SecretAsk::Every(reply)).await.unwrap();
    answer
}

/// While a disk holds a look, no ask for the list makes a task or waits, also where its client went
/// away: many of them leave as many tasks as one, and each live one gets the book and `unfinished`
/// at once. The stop does not wait for the look. The next look after it runs again.
/// Break: make the task of an ask before the permit, or join the look at the stop.
#[tokio::test]
async fn asks_beside_a_look_that_hangs_leave_no_task() {
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join("pki/acme/accounts")).unwrap();
    let running = started(root.path());
    let (asks, waiting) = mpsc::channel(4);
    let handle = tokio::runtime::Handle::current();
    let forwarder = spawn(&handle, running.secrets.clone(), waiting);
    let (reached, release) = running.files.faults.hold(Step::ListKeys);
    let first = asked_every(&asks).await;
    tokio::time::timeout(DEADLINE, reached)
        .await
        .unwrap()
        .unwrap();
    let before = handle.metrics().num_alive_tasks();
    for _ in 0..200 {
        // A client that went away, then one that waits.
        drop(asked_every(&asks).await);
        let listed = tokio::time::timeout(SHORT, asked_every(&asks).await)
            .await
            .expect("an answer at once")
            .unwrap();
        assert_eq!(listed[3..], list::unfinished());
        assert!(handle.metrics().num_alive_tasks() <= before);
    }
    let looks = running.files.faults.seen();
    let looks = looks.iter().filter(|step| **step == Step::ListKeys);
    assert_eq!(looks.count(), 1);

    let start = std::time::Instant::now();
    forwarder.stop().await;
    assert!(start.elapsed() < SHORT, "the stop waited for the look");
    assert!(first.await.is_err(), "the look that hangs gave an answer");
    drop(release);
    running.stopper.stop().await;
}

/// The place of a look is free again after it, so each list alone has a whole answer. Break: keep
/// the permit in the task of the routes.
#[tokio::test]
async fn one_list_after_another_is_whole() {
    let rig = rig(DEADLINE).await;
    for _ in 0..5 {
        assert_eq!(rig.listed("acme_account_key").await["set"], false);
    }
    rig.stop().await;
}

/// A change that the disk holds right before its commit, past the end of its time, does not commit:
/// `step` is that point, and `method` the change. The file, the book and the directory are as
/// before, the act ends with `expired`, and the log says that the change was not made.
fn held_at_its_commit(method: &'static str, body: Option<String>, step: Step) {
    let mut actor = String::new();
    let kept = &mut actor;
    let text = traced(false, |_| async move {
        let rig = rig(SHORT).await;
        *kept = rig.actor.clone();
        let secrets = rig.running.secrets.clone();
        let client = tadoru_core::SharedSecret::OidcClientSecret;
        secrets.write(client, Secret::new("before")).await.unwrap();
        let before = secrets.book().load().entry(client).generation;
        let (reached, release) = rig.running.files.faults.hold(step);
        // The check of the caller and the wait of the route begin after this moment, and the change
        // is held at its commit until both are past.
        let (status, answer) = rig.send(method, CLIENT, body).await;
        let mut reached = reached;
        assert_eq!(reached.try_recv(), Ok(()), "the change came to its commit");
        assert_eq!(
            (status, kind(&answer)),
            (503, String::from("/problems/secret-uncertain"))
        );
        release.send(()).unwrap();
        let act = rig.ended_act().await;
        assert!(
            matches!(&act.outcome, ActOutcome::Failed { problem, .. } if problem == "expired"),
            "{act:?}"
        );
        let shared = rig.root.path().join("secrets/shared");
        let names: Vec<_> = std::fs::read_dir(&shared)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, ["oidc_client_secret"], "a temporary file stayed");
        assert_eq!(
            std::fs::read_to_string(rig.root.path().join(FILE)).unwrap(),
            "before"
        );
        let book = secrets.book().load();
        let entry = book.entry(client);
        assert_eq!(entry.generation, before);
        assert!(matches!(&entry.held, Held::Set { value, .. } if value.expose() == "before"));
        rig.stop().await;
    });
    let lines = changes_of(&text, &actor);
    assert_eq!(lines.len(), 1, "{text}");
    assert!(lines[0].contains("result=\"expired\""), "{}", lines[0]);
    assert!(lines[0].contains("a change of a shared secret was not made"));
    assert!(!text.contains(MARKER));
}

/// Break: ask the time before the temporary file is written alone.
#[test]
fn a_write_past_its_end_does_not_rename() {
    held_at_its_commit("PUT", body_of(MARKER), Step::Rename);
}

/// Break: ask the time before the removal is reached alone.
#[test]
fn a_clear_past_its_end_does_not_remove() {
    held_at_its_commit("DELETE", None, Step::Remove);
}

/// An ask for the list that waits when the task stops is answered from the book, with no look.
/// Break: drop it.
#[tokio::test]
async fn the_stop_answers_a_list_that_waits() {
    let root = tempfile::tempdir().unwrap();
    let running = started(root.path());
    let (asks, waiting) = mpsc::channel(2);
    let (reply, answer) = oneshot::channel();
    asks.send(SecretAsk::Every(reply)).await.unwrap();
    let (stop, stopped) = oneshot::channel();
    stop.send(()).unwrap();
    run(running.secrets.clone(), waiting, stopped).await;
    let listed = answer.await.unwrap();
    let states: Vec<_> = listed.iter().map(|row| row.state).collect();
    assert_eq!(states[0], api::secrets::ListedState::Unset);
    assert_eq!(listed[3..], list::unfinished());
    running.stopper.stop().await;
}

/// With settings that name a provider, the answer of a write says `bound: true`, names the issuer
/// and the client id, and has no note. Break: leave the names out of the answer.
#[tokio::test]
async fn a_write_with_a_provider_answers_bound_and_names_it() {
    let configured = crate::secrets::tests::client_secret::configured(
        "[oidc]\nissuer = \"https://id.example\"\nclient_id = \"tadoru\"\n",
    );
    let rig = rig_over(configured.dir, configured.running, DEADLINE).await;
    let sent = rig.send("PUT", CLIENT, body_of(MARKER)).await;
    let answer =
        r#"{"reload":"none","bound":true,"issuer":"https://id.example","client_id":"tadoru"}"#;
    assert_eq!(sent, (200, answer.to_owned()));
}

/// The word of the task about the client secret for `sign_in`.
async fn word_of(asks: &mpsc::Sender<SecretAsk>, sign_in: &str) -> ClientSecretState {
    let path = std::path::Path::new(settings::sign_in::FILE);
    let (reply, answer) = oneshot::channel();
    let of = Arc::new(settings::sign_in::from_text(sign_in, path).unwrap());
    let ask = SecretAsk::ClientSecret { of, reply };
    asks.send(ask).await.unwrap();
    tokio::time::timeout(DEADLINE, answer)
        .await
        .unwrap()
        .unwrap()
}

/// The client secret is ready for the three settings that it was set for. Another value of each one alone gives
/// `other_provider`, and so does a file with no provider, and a secret of before the file named one. With no secret
/// it is `absent`, and a file that does not read is `unreadable`. Break: the binding leaves `metadata_url` out.
#[tokio::test]
async fn the_client_secret_is_ready_for_its_own_provider_alone() {
    let of = |issuer: &str, client_id: &str, metadata_url: &str| {
        format!(
            "[oidc]\nissuer = \"{issuer}\"\nclient_id = \"{client_id}\"\nmetadata_url = \"{metadata_url}\"\n"
        )
    };
    let (issuer, id, metadata) = ("https://id.example", "tadoru", "https://id.example/m");
    let runs = of(issuer, id, metadata);
    let others = [
        of("https://other.example", id, metadata),
        of(issuer, "other", metadata),
        of(issuer, id, "https://id.example/n"),
        of(issuer, id, ""),
        String::new(),
    ];
    for (at_write, ready) in [(runs.as_str(), true), ("", false)] {
        let configured = crate::secrets::tests::client_secret::configured(at_write);
        let (asks, waiting) = mpsc::channel(4);
        let handle = tokio::runtime::Handle::current();
        let secrets = configured.running.secrets.clone();
        let forwarder = spawn(&handle, secrets.clone(), waiting);
        assert_eq!(word_of(&asks, &runs).await, ClientSecretState::Absent);
        let client = SharedSecret::OidcClientSecret;
        secrets
            .write(client, tadoru_core::Secret::new(MARKER))
            .await
            .unwrap();
        let expected = match ready {
            true => ClientSecretState::Ready,
            false => ClientSecretState::OtherProvider,
        };
        assert_eq!(word_of(&asks, &runs).await, expected);
        for other in &others {
            let word = word_of(&asks, other).await;
            assert_eq!(word, ClientSecretState::OtherProvider, "{other}");
        }
        forwarder.stop().await;
    }
    let root = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(root.path().join(FILE)).unwrap();
    let running = started(root.path());
    let (asks, waiting) = mpsc::channel(4);
    let handle = tokio::runtime::Handle::current();
    let forwarder = spawn(&handle, running.secrets.clone(), waiting);
    assert_eq!(word_of(&asks, &runs).await, ClientSecretState::Unreadable);
    forwarder.stop().await;
}
