//! What `tadoru restore` says of a shared secret of this node that the archive does not replace, in
//! its preview and at the end of its run, and a cut before such a secret is placed.

use super::*;
use crate::cli::archive::backup;
use crate::cli::restore::restore_reporting;
use front::secrets::{Files, Held, Outcome};
use tadoru_core::{NodeSecret, Secret, ServerSecret, SharedSecret};

const CLIENT: SharedSecret = SharedSecret::OidcClientSecret;
const HERE: &str = "MARKER-of-this-node";
const ELSEWHERE: &str = "MARKER-of-the-archive";

fn wrote(roots: &Roots, secret: impl Into<ServerSecret>, text: &str) {
    let written = Files::new(roots.state.path.clone()).write(secret, &Secret::new(text));
    assert!(matches!(written, Outcome::Committed { synced: Ok(()), .. }));
}

/// The client secret as a start of the server reads it.
fn client(roots: &Roots) -> Option<String> {
    match Files::new(roots.state.path.clone()).read(CLIENT) {
        Held::Set { value, .. } => Some(value.expose().to_owned()),
        Held::Unset => None,
        Held::Unreadable(fault) => panic!("{fault}"),
    }
}

/// A node, its archive with the secrets `held`, sealed with the file of the passphrase, and then the
/// client secret [`HERE`] and no other secret at the node.
fn archived(held: &[(ServerSecret, &str)]) -> (tempfile::TempDir, Roots, PathBuf, PathBuf) {
    let (dir, roots) = adopted();
    for (secret, text) in held {
        wrote(&roots, *secret, text);
    }
    let passphrase = dir.path().join("passphrase");
    std::fs::write(&passphrase, "a long enough passphrase").unwrap();
    let archive = dir.path().join("node.tar.gz");
    backup(
        &roots,
        Some(archive.clone()),
        false,
        Some(&passphrase),
        "0.1.0",
    )
    .unwrap();
    let _ = std::fs::remove_dir_all(roots.state.path.join("secrets"));
    wrote(&roots, CLIENT, HERE);
    (dir, roots, archive, passphrase)
}

/// The preview says what the restore does with the client secret of this node, by its path, and the
/// run says it at its end: left in place for an archive with no secret and for one that no passphrase
/// opened, removed for one with other secrets, and nothing where the archive replaces it. No line
/// holds a value.
/// Break: say it in the preview alone, or say that a sealed secret took the place of the one here.
#[test]
fn a_restore_says_what_it_does_with_the_client_secret() {
    let proxy = ServerSecret::from(NodeSecret::OutboundProxyPassword);
    let sealed = "because no passphrase opened the secrets of the archive";
    let none = "because the archive holds no secret that goes in its directory";
    let others = "because the archive holds other secrets and not this one";
    for (held, open, said, after) in [
        (vec![], true, Some(("left", "leaves", none)), Some(HERE)),
        (
            vec![(CLIENT.into(), ELSEWHERE)],
            false,
            Some(("left", "leaves", sealed)),
            Some(HERE),
        ),
        (
            vec![(proxy, "a password")],
            true,
            Some(("removed", "removes", others)),
            None,
        ),
        (
            vec![(CLIENT.into(), ELSEWHERE)],
            true,
            None,
            Some(ELSEWHERE),
        ),
    ] {
        let (_dir, roots, archive, passphrase) = archived(&held);
        let file = roots.state.path.join("secrets/shared/oidc_client_secret");
        for yes in [false, true] {
            let case = format!("{held:?} open {open} yes {yes}");
            let mut report = Vec::new();
            let passphrase = open.then_some(passphrase.as_path());
            restore_reporting(&roots, &archive, passphrase, yes, "0.1.0", &mut report)
                .unwrap_or_else(|error| panic!("{case}: {error}"));
            let report = String::from_utf8(report).unwrap();
            assert!(!report.contains("MARKER"), "{case}: {report}");
            let lines: Vec<&str> = report
                .lines()
                .filter(|line| line.contains("the shared secret of this node"))
                .collect();
            let expected = said.map(|(ended, planned, why)| {
                let start = match yes {
                    true => format!("the restore {ended} the shared secret of this node"),
                    false => format!("this {planned} the shared secret of this node"),
                };
                let place = if ended == "left" { " in place" } else { "" };
                format!("{start}{place}: {}, {why}", file.display())
            });
            assert_eq!(
                lines,
                Vec::from_iter(expected.as_deref()),
                "{case}: {report}"
            );
            match yes {
                true => assert_eq!(client(&roots).as_deref(), after, "{case}"),
                false => assert_eq!(client(&roots).as_deref(), Some(HERE), "{case}"),
            }
        }
    }
}

/// A stop after the sweep and before the client secret is placed leaves the mark that a start
/// refuses. The same archive again finishes, and the server reads the client secret of the archive.
/// Break: clear the mark at a stop, or keep a file that already stands at its name.
#[test]
fn a_cut_before_the_client_secret_is_finished_by_a_second_run() {
    use state::backup::stops::{Side, stop_at};
    let (_dir, roots, archive, passphrase) = archived(&[(CLIENT.into(), ELSEWHERE)]);
    wrote(&roots, NodeSecret::OutboundProxyPassword, "goes");
    let run = || {
        restore_reporting(
            &roots,
            &archive,
            Some(&passphrase),
            true,
            "0.1.0",
            &mut Vec::new(),
        )
    };
    stop_at(Some((
        PathBuf::from("secrets/shared/oidc_client_secret"),
        Side::Before,
    )));
    let stopped = run();
    stop_at(None);
    assert!(
        stopped
            .unwrap_err()
            .contains("a test stopped the restore before")
    );
    assert!(state::backup::unfinished(&roots.state.path));
    assert!(
        !roots
            .state
            .path
            .join("secrets/node/outbound_proxy_password")
            .exists()
    );
    assert_eq!(client(&roots).as_deref(), Some(HERE));

    run().unwrap();
    assert!(!state::backup::unfinished(&roots.state.path));
    assert_eq!(client(&roots).as_deref(), Some(ELSEWHERE));
}

/// A link where the client secret goes, or at a directory above it, refuses the preview and the run
/// before the mark: the other secret of this node stays, and no restore waits for its end.
/// Break: look at the last part of each path alone, or look after the mark.
#[test]
fn a_link_where_a_shared_secret_goes_leaves_no_mark() {
    for at in ["secrets/shared/oidc_client_secret", "secrets/shared"] {
        let (dir, roots, _, passphrase) = archived(&[]);
        // An entry below a directory of its own, whose path is there behind the link too.
        let nested = roots.state.path.join("secrets/shared/custom/value");
        std::fs::create_dir_all(nested.parent().unwrap()).unwrap();
        std::fs::write(&nested, ELSEWHERE).unwrap();
        let archive = dir.path().join("nested.tar.gz");
        let to = Some(archive.clone());
        backup(&roots, to, false, Some(&passphrase), "0.1.0").unwrap();
        wrote(&roots, NodeSecret::OutboundProxyPassword, "stays");
        let there = roots.state.path.join(at);
        let aside = dir.path().join("aside");
        std::fs::rename(&there, &aside).unwrap();
        std::os::unix::fs::symlink(&aside, &there).unwrap();
        for yes in [false, true] {
            let mut report = Vec::new();
            let given = Some(passphrase.as_path());
            let refused = restore_reporting(&roots, &archive, given, yes, "0.1.0", &mut report);
            let refused = refused.unwrap_err();
            assert!(refused.contains(&format!("{at} is a link")), "{refused}");
            assert!(!state::backup::unfinished(&roots.state.path));
            let other = roots
                .state
                .path
                .join("secrets/node/outbound_proxy_password");
            assert_eq!(std::fs::read_to_string(other).unwrap(), "stays");
        }
    }
}

/// A link where a secret of the node goes refuses the preview and the run before the mark too: the
/// client secret of this node stays, and no restore waits for its end.
/// Break: look at the names of the shared secrets alone.
#[test]
fn a_link_where_a_secret_of_the_node_goes_leaves_no_mark() {
    let held = [(NodeSecret::OutboundProxyPassword.into(), ELSEWHERE)];
    let (dir, roots, archive, passphrase) = archived(&held);
    wrote(&roots, CLIENT, "stays");
    wrote(&roots, NodeSecret::OutboundProxyPassword, "aside");
    let at = "secrets/node/outbound_proxy_password";
    let there = roots.state.path.join(at);
    let aside = dir.path().join("aside");
    std::fs::rename(&there, &aside).unwrap();
    std::os::unix::fs::symlink(&aside, &there).unwrap();
    for yes in [false, true] {
        let mut report = Vec::new();
        let given = Some(passphrase.as_path());
        let refused = restore_reporting(&roots, &archive, given, yes, "0.1.0", &mut report);
        let refused = refused.unwrap_err();
        assert!(refused.contains(&format!("{at} is a link")), "{refused}");
        assert!(!state::backup::unfinished(&roots.state.path));
        assert_eq!(client(&roots).as_deref(), Some("stays"));
    }
}

/// A stop right after the restore made a directory of the secrets, where a umask took a bit of the
/// owner away: the preview says that a run with --yes sets the mode, and changes nothing. Neither does
/// a run of another archive, which the mark refuses. The run of the same archive finishes.
/// Break: look at `secrets/node` or sweep before the repair, or repair before the mark is matched.
#[test]
fn a_cut_after_the_mkdir_of_the_secrets_is_finished_by_a_second_run() {
    use state::backup::stops::{Side, stop_at};
    use std::os::unix::fs::PermissionsExt as _;
    const TSIG: &str = "secrets/tsig/keys.toml";
    for (at, left) in [("secrets", 0o600), ("secrets/tsig", 0o300)] {
        let (dir, roots, other, passphrase) = archived(&[(CLIENT.into(), "MARKER-of-another")]);
        std::fs::create_dir(roots.state.path.join("secrets/tsig")).unwrap();
        std::fs::write(roots.state.path.join(TSIG), "version = 1\n").unwrap();
        wrote(&roots, CLIENT, ELSEWHERE);
        let archive = dir.path().join("keys.tar.gz");
        let to = Some(archive.clone());
        backup(&roots, to, false, Some(&passphrase), "0.1.0").unwrap();
        std::fs::remove_dir_all(roots.state.path.join("secrets")).unwrap();
        let run = |archive: &Path, yes| {
            let mut report = Vec::new();
            let given = Some(passphrase.as_path());
            restore_reporting(&roots, archive, given, yes, "0.1.0", &mut report)
        };
        stop_at(Some((PathBuf::from(at), Side::After)));
        let stopped = run(&archive, true);
        stop_at(None);
        let expected = format!("a test stopped the restore after {at}");
        assert!(stopped.unwrap_err().contains(&expected));
        assert!(state::backup::unfinished(&roots.state.path));
        // What the umask leaves of the directory.
        let made = roots.state.path.join(at);
        std::fs::set_permissions(&made, std::fs::Permissions::from_mode(left)).unwrap();
        let mode = || std::fs::metadata(&made).unwrap().permissions().mode() & 0o7777;

        let refused = run(&archive, false).unwrap_err();
        assert!(refused.contains("run it again with --yes"), "{refused}");
        assert_eq!(mode(), left);
        run(&other, true).unwrap_err();
        assert_eq!(mode(), left, "{at}: another archive changed the mode");
        run(&archive, true).unwrap_or_else(|error| panic!("{at}: {error}"));
        assert_eq!(mode(), 0o700);
        assert!(!state::backup::unfinished(&roots.state.path));
        assert_eq!(client(&roots).as_deref(), Some(ELSEWHERE));
        assert!(roots.state.path.join(TSIG).is_file());
    }
}
