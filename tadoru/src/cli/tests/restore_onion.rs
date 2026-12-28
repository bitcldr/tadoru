//! A restore of an archive whose active configuration holds a forwarder under onion with addresses,
//! which an earlier build took.

use std::sync::{Arc, Mutex};

#[cfg(debug_assertions)]
use super::*;
#[cfg(debug_assertions)]
use crate::cli::archive::backup;
#[cfg(debug_assertions)]
use crate::cli::restore::restore_reporting;

/// The forwarder that an older build took, and this one refuses in a new generation.
const LISTED_ONION: &str = "forwarders = [\"tls://resolver.onion (192.0.2.1)\"]\n";

/// What `run` logs at `WARN` and above on this thread. A second dispatcher stays alive for the
/// test binary, so a callsite that another test's thread meets first is still wanted here.
fn warnings(run: impl FnOnce()) -> String {
    #[derive(Clone, Default)]
    struct Kept(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Kept {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Kept {
        type Writer = Self;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }
    static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
        tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
    });
    std::sync::LazyLock::force(&SECOND);
    let kept = Kept::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(kept.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    tracing::subscriber::with_default(subscriber, run);
    String::from_utf8_lossy(&kept.0.lock().unwrap()).into_owned()
}

/// A server that an older build left with a listed forwarder under onion restores its backup on
/// this build, with a serial witness and without one: the restore ends and prints the warning in
/// its report, the start reads the generation (`snapshot_of`) and logs it, and a later change that
/// keeps the entry is refused. Break: judge the active generation of the restore as a new one, in
/// `check_file`, `check_set`, `snapshot_in` (read with a witness alone) or the adoption that
/// records it.
#[cfg(debug_assertions)]
#[test]
fn a_restore_of_a_listed_onion_forwarder_ends_and_starts_with_its_warning() {
    for witnessed in [false, true] {
        restores_with_its_warning(witnessed);
    }
}

#[cfg(debug_assertions)]
fn restores_with_its_warning(witnessed: bool) {
    let (dir, roots) = adopted();
    let archive = dir.path().join("backup.tar.gz");
    {
        let manager = open(&roots).unwrap();
        if witnessed {
            let _claim = crate::cli::tests::held_as_server(&roots.state.path);
            manager
                .witness()
                .open_witness(state::backup::now())
                .unwrap();
        }
        settings::take_onion_as_an_older_build_for_tests(true);
        let applied = manager.submit(
            config::Command {
                id: config::CommandId::new("older-onion").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: Payload::ReplaceFile {
                    path: PathBuf::from("server.toml"),
                    content: String::from(LISTED_ONION),
                },
            },
            UnixSeconds::new(150),
        );
        settings::take_onion_as_an_older_build_for_tests(false);
        applied.expect("an older build took it");
    }
    backup(&roots, Some(archive.clone()), false, None, "0.1.0").unwrap();

    // The command as it runs, with no subscriber of the log: the warning is in its report, in the
    // preview and in the run.
    let other = adopted();
    for yes in [false, true] {
        let mut report = Vec::new();
        restore_reporting(&other.1, &archive, None, yes, "0.1.0", &mut report).unwrap_or_else(
            |error| panic!("the restore ends, witnessed {witnessed}, yes {yes}: {error}"),
        );
        let report = String::from_utf8(report).unwrap();
        let line = report
            .lines()
            .find(|line| line.starts_with("warning: "))
            .unwrap_or_else(|| panic!("no warning in the report: {report}"));
        assert!(
            line.ends_with(
                "server.toml, setting forwarders[0], entry tls://resolver.onion: a forwarder \
                 under onion with addresses is served as before, and its addresses go past Tor. \
                 The next change of the configuration is refused until the entry is taken out, \
                 so take it out"
            ) && line.starts_with("warning: generations/"),
            "{line}"
        );
    }
    assert!(!state::backup::unfinished(&other.1.state.path), "a mark");

    let manager = open(&other.1).unwrap();
    let running = manager.generations().current().unwrap().unwrap();
    let mut started = None;
    let logged = warnings(|| started = Some(manager.snapshot_of(running)));
    let snapshot = started
        .unwrap()
        .expect("the server starts on the restored generation");
    assert_eq!(snapshot.server.forwarders().len(), 1);
    assert!(
        logged.contains("a forwarder under onion with addresses is served as before")
            && logged.contains("take it out"),
        "{logged}"
    );

    let kept = manager
        .submit(
            config::Command {
                id: config::CommandId::new("keeps-onion").unwrap(),
                origin: config::ChangeOrigin::Filesystem,
                authority: tadoru_core::rights::Authority::Server,
                acting: tadoru_core::Acting::server(),
                revision: None,
                payload: Payload::ReplaceFile {
                    path: PathBuf::from("node.toml"),
                    content: String::from("name = \"dns1\"\n"),
                },
            },
            UnixSeconds::new(300),
        )
        .expect_err("a change that keeps the entry");
    assert!(
        kept.to_string().contains("under onion with addresses"),
        "{kept}"
    );
    assert_eq!(manager.generations().current().unwrap(), Some(running));
}
