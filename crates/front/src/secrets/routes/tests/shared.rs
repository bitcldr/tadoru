//! The shared secret over the socket of the API, with the real secret task: a write and a clear to
//! the file, and a change that came to the writer too late.

use state::ActOutcome;

use super::*;

const CLIENT: &str = "/api/secrets/oidc_client_secret";
const FILE: &str = "secrets/shared/oidc_client_secret";

fn body_of(value: &str) -> Option<String> {
    Some(serde_json::json!({ "value": value }).to_string())
}

impl Rig {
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

/// A write and a clear of the client secret, through the route to the file, the act and the
/// log, which calls it a shared secret. No line holds a value. Break: name the secret of the node
/// in the log.
#[test]
fn a_write_and_a_clear_of_the_client_secret_reach_its_file() {
    let mut actor = String::new();
    let kept = &mut actor;
    let text = traced(false, |_| async move {
        let rig = rig(DEADLINE).await;
        *kept = rig.actor.clone();
        let sent = rig.send("PUT", CLIENT, body_of(MARKER)).await;
        assert_eq!(sent, (200, String::from(r#"{"reload":"none"}"#)));
        let file = rig.root.path().join(FILE);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), MARKER);
        let act = rig.ended_act().await;
        assert_eq!(
            (&*act.action, act.object.as_deref()),
            ("secret-set", Some("oidc_client_secret"))
        );
        assert!(matches!(act.outcome, ActOutcome::Done { .. }), "{act:?}");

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
