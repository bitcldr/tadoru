//! The client secret of the sign-in provider: what a write stores beside the value, and what a start
//! reads back.

use std::sync::Arc;

use tadoru_core::{Secret, SecretBinding, SecretFault, SharedSecret, UnixSeconds};

use super::*;

const CLIENT: SharedSecret = SharedSecret::OidcClientSecret;
const FILE: &str = "secrets/shared/oidc_client_secret";

/// The sign-in settings of an active configuration, and the secret task over its state root.
struct Configured {
    dir: tempfile::TempDir,
    running: Running,
}

fn configured(sign_in: &str) -> Configured {
    let dir = tempfile::tempdir().unwrap();
    let decided = |name: &str| config::Decided {
        path: dir.path().join(name),
        source: config::Source::Flag,
    };
    let roots = config::Roots {
        config: decided("config"),
        state: decided("state"),
        runtime: decided("run"),
    };
    config::prepare(&roots).unwrap();
    std::fs::write(roots.config.path.join(settings::sign_in::FILE), sign_in).unwrap();
    state::testing::state_file(&roots.state.path).unwrap();
    let manager = Arc::new(config::ConfigManager::open(&roots).unwrap());
    manager.adopt(UnixSeconds::new(100)).unwrap();
    let files = Files::new(roots.state.path.clone());
    let book = open(&files);
    files.faults.clear();
    let (secrets, stopper, health) = spawn_configured(
        &tokio::runtime::Handle::current(),
        files.clone(),
        Arc::new(SecretBook::new(book)),
        (None, None),
        (tsig::TsigServed::of(tsig::Held::Unset), None, Some(manager)),
    );
    Configured {
        running: Running {
            secrets,
            stopper,
            health,
            files,
            script: Arc::new(Script::default()),
        },
        dir,
    }
}

impl Configured {
    /// The bytes of the file, and the provider that the book holds beside the value.
    async fn written(&self, value: &str) -> (String, Option<SecretBinding>) {
        let done = self.running.secrets.write(CLIENT, Secret::new(value)).await;
        assert!(matches!(done, Ok(Done::Committed { .. })), "{done:?}");
        let file = std::fs::read_to_string(self.dir.path().join("state").join(FILE)).unwrap();
        let entry = self.running.secrets.book().load().entry(CLIENT).clone();
        assert!(
            matches!(&entry.held, Held::Set { value: held, .. } if held.expose() == value),
            "{entry:?}"
        );
        (file, entry.binding)
    }
}

/// The write stores the issuer and the client id as the active configuration has them, a start
/// reads them back, and a clear takes them away.
/// Break: write the value alone, or leave the provider out of the read of a start.
#[tokio::test]
async fn a_write_sets_the_value_for_the_provider_of_the_active_configuration() {
    let rig = configured(
        "[oidc]\nissuer = \"https://id.example/realms/home/\"\nclient_id = \"tadoru\"\n",
    );
    let provider = SecretBinding::new("https://id.example/realms/home/", "tadoru");
    let (file, binding) = rig.written("s3cret").await;
    assert_eq!(file, "s3cret\nhttps://id.example/realms/home/\ntadoru");
    assert_eq!(binding, provider);

    let start = open(&rig.running.files);
    assert_eq!(start.entry(CLIENT).binding, provider);
    assert!(
        matches!(&start.entry(CLIENT).held, Held::Set { value, .. } if value.expose() == "s3cret")
    );

    let cleared = rig.running.secrets.clear(CLIENT).await;
    assert!(matches!(cleared, Ok(Done::Committed { .. })), "{cleared:?}");
    assert_eq!(
        rig.running.secrets.book().load().entry(CLIENT).binding,
        None
    );
}

/// A value that is written before the settings name a provider is stored as it is and is set for
/// none, so nothing can send it.
/// Break: bind the value at its first use, or to an empty issuer.
#[tokio::test]
async fn a_write_before_the_provider_is_named_is_set_for_none() {
    for sign_in in [
        "",
        "[oidc]\nissuer = \"https://id.example\"\n",
        "[oidc]\nclient_id = \"t\"\n",
    ] {
        let rig = configured(sign_in);
        let (file, binding) = rig.written("s3cret").await;
        assert_eq!((&*file, binding), ("s3cret", None), "{sign_in:?}");
        assert_eq!(open(&rig.running.files).entry(CLIENT).binding, None);
    }
}

/// A file of neither form is unreadable, and no part of it is a value.
/// Break: take the first line of any file as the value.
#[tokio::test]
async fn a_file_of_another_form_is_unreadable() {
    let rig = configured("");
    let (_, _) = rig.written("s3cret").await;
    let file = rig.dir.path().join("state").join(FILE);
    for text in [
        "s3cret\n",
        "s3cret\nhttps://id.example",
        "s3cret\nhttps://id.example\nt\nu",
    ] {
        std::fs::write(&file, text).unwrap();
        let (held, binding) = rig.running.files.read_client_secret();
        assert!(
            matches!(held, Held::Unreadable(SecretFault::BadCharacter)),
            "{text:?} {held:?}"
        );
        assert_eq!(binding, None);
    }
}
