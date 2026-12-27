//! What stands at the name of a secret of the node when a restore puts one there.

use super::*;

const PROXY: &str = "secrets/node/outbound_proxy_password";

/// A link where the archive puts a secret of the node refuses the restore before its mark, in the
/// look that the preview and the run share, and again before the first removal: the other secrets
/// of this node stay, and what the link names is as it was. Once the link is gone, the restore runs.
/// Break: look at the names of the shared secrets alone.
#[test]
fn a_link_where_a_secret_of_the_node_goes_refuses_before_any_removal() {
    for at in [PASSWORD, PROXY] {
        let (dir, what, archive) = holding(&[(at, "of the archive")]);
        write(&what, &archive).unwrap();
        let staged = opened(&archive);
        put(&what.state_root, CLIENT, "stays");
        let there = what.state_root.join(at);
        let aside = dir.path().join("aside");
        std::fs::rename(&there, &aside).unwrap();
        std::fs::write(&aside, "elsewhere").unwrap();
        std::os::unix::fs::symlink(&aside, &there).unwrap();
        let root = PinnedRoot::open(&what.state_root).unwrap();
        for refused in [
            places_checked(&staged, &root, false),
            put_in_place(&staged, &root).map(drop),
        ] {
            let words = refused.unwrap_err().to_string();
            assert!(words.contains(&format!("{at} is a link")), "{words}");
            assert!(words.contains("by hand"), "{words}");
        }
        assert_eq!(read(&what.state_root, CLIENT).as_deref(), Some("stays"));
        assert_eq!(std::fs::read_to_string(&aside).unwrap(), "elsewhere");
        std::fs::remove_file(&there).unwrap();
        put_in_place(&staged, &root).unwrap();
        assert_eq!(
            read(&what.state_root, at).as_deref(),
            Some("of the archive")
        );
    }
}

/// A link at the name of a secret of the node that the archive does not hold is no reason to refuse:
/// the restore writes nothing there.
/// Break: look at the name of every secret of the node.
#[test]
fn a_link_at_a_secret_that_the_archive_does_not_hold_is_not_looked_at() {
    let (dir, what, archive) = holding(&[(PASSWORD, "of the archive")]);
    write(&what, &archive).unwrap();
    let staged = opened(&archive);
    std::os::unix::fs::symlink(dir.path(), what.state_root.join(PROXY)).unwrap();
    let root = PinnedRoot::open(&what.state_root).unwrap();
    places_checked(&staged, &root, false).unwrap();
}

/// A named pipe where the archive puts a secret of the node does not stop the restore, which
/// replaces it with the file, as the rename of the placement does.
/// Break: give the names of the node the rule of the shared ones, a file or nothing.
#[test]
fn a_pipe_where_a_secret_of_the_node_goes_is_replaced() {
    for at in [PASSWORD, PROXY] {
        let (_dir, what, archive) = holding(&[(at, "of the archive")]);
        write(&what, &archive).unwrap();
        let staged = opened(&archive);
        let there = what.state_root.join(at);
        std::fs::remove_file(&there).unwrap();
        let made = std::process::Command::new("mkfifo").arg(&there).status();
        assert!(made.unwrap().success());
        let root = PinnedRoot::open(&what.state_root).unwrap();
        places_checked(&staged, &root, false).unwrap();
        put_in_place(&staged, &root).unwrap();
        assert_eq!(
            read(&what.state_root, at).as_deref(),
            Some("of the archive")
        );
        assert_eq!(mode(&there), 0o600);
    }
}

/// A directory where the archive puts a secret of the node, empty or not, refuses the restore before
/// its mark: the rename of the placement would stop at it, after the sweep and at each run. The
/// other secrets of this node stay, those that the restore removes too. Once the directory is gone,
/// the restore runs.
/// Break: let every kind but a link pass at the name of a secret of the node.
#[test]
fn a_directory_where_a_secret_of_the_node_goes_refuses_before_the_mark() {
    for (at, other) in [(PASSWORD, PROXY), (PROXY, PASSWORD)] {
        for within in [None, Some("kept")] {
            let (_dir, what, archive) = holding(&[(at, "of the archive")]);
            write(&what, &archive).unwrap();
            let staged = opened(&archive);
            put(&what.state_root, CLIENT, "stays");
            put(&what.state_root, other, "stays too");
            let there = what.state_root.join(at);
            std::fs::remove_file(&there).unwrap();
            std::fs::create_dir(&there).unwrap();
            if let Some(name) = within {
                std::fs::write(there.join(name), "a file").unwrap();
            }
            let root = PinnedRoot::open(&what.state_root).unwrap();
            for refused in [
                places_checked(&staged, &root, false),
                put_in_place(&staged, &root).map(drop),
            ] {
                let words = refused.unwrap_err().to_string();
                assert!(words.contains(&format!("{at} is in the way")), "{words}");
            }
            assert!(!unfinished(&what.state_root), "{at}: the mark is there");
            assert_eq!(read(&what.state_root, CLIENT).as_deref(), Some("stays"));
            assert_eq!(read(&what.state_root, other).as_deref(), Some("stays too"));
            std::fs::remove_dir_all(&there).unwrap();
            put_in_place(&staged, &root).unwrap();
            assert_eq!(
                read(&what.state_root, at).as_deref(),
                Some("of the archive")
            );
        }
    }
}
