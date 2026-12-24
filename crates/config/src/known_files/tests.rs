//! The tests of the configuration files that a report reads.

use std::os::unix::fs::symlink;

use super::*;

fn put(root: &Path, path: &str, text: &str) {
    let path = root.join(path);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
}

fn shown(root: &Path) -> Vec<(String, Result<String, Unread>)> {
    read(root)
        .unwrap()
        .files
        .into_iter()
        .map(|file| {
            (
                file.path,
                file.bytes.map(|bytes| String::from_utf8(bytes).unwrap()),
            )
        })
        .collect()
}

fn text(path: &str, text: &str) -> (String, Result<String, Unread>) {
    (path.to_owned(), Ok(text.to_owned()))
}

/// The configuration files come with their bytes. Every other name at the top is counted, a name
/// that the walk skips is not, and a stray name under `zones/` comes with no bytes.
#[test]
fn a_root_gives_its_configuration_files() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    put(root, "server.toml", "s");
    put(root, "node.toml", "n");
    put(root, "zones/lan/zone.toml", "z");
    put(root, "zones/lan/records.zone", "r");
    put(root, "zones/lan/more.zone", "m");
    put(root, "zones/lan/key.pem", "secret");
    put(root, "zones/lan/deep/zone.toml", "secret");
    put(root, "zones/note.txt", "secret");
    put(root, "zones/lan/.zone.toml.swp", "x");
    put(root, "key.pem", "secret");
    put(root, "tls/key.pem", "secret");
    put(root, "blocklists/a.txt", "x");
    put(root, "bootstrap.toml", "x");
    assert_eq!(
        shown(root),
        [
            text("node.toml", "n"),
            text("server.toml", "s"),
            (String::from("zones/lan/deep"), Err(Unread::Stray)),
            (String::from("zones/lan/key.pem"), Err(Unread::Stray)),
            text("zones/lan/more.zone", "m"),
            text("zones/lan/records.zone", "r"),
            text("zones/lan/zone.toml", "z"),
            (String::from("zones/note.txt"), Err(Unread::Stray)),
        ]
    );
    assert_eq!(read(root).unwrap().others, 3);
}

/// A file that does not read says why and stops no other. Break: the first refusal ends the read.
#[test]
fn a_file_that_does_not_read_stops_no_other() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    put(root, "secret", "secret");
    put(root, "server.toml", "s");
    symlink(root.join("secret"), root.join("node.toml")).unwrap();
    std::fs::create_dir(root.join("blocking.toml")).unwrap();
    let past = "#".repeat(4 * 1024 * 1024 + 1);
    put(root, "clients.toml", &past);
    put(root, "zones/lan/zone.toml", "z");
    symlink(root.join("zones/lan"), root.join("zones/link")).unwrap();
    assert_eq!(
        shown(root),
        [
            (String::from("blocking.toml"), Err(Unread::NotRegular)),
            (String::from("clients.toml"), Err(Unread::TooLarge)),
            (String::from("node.toml"), Err(Unread::Link)),
            text("server.toml", "s"),
            text("zones/lan/zone.toml", "z"),
            (String::from("zones/link"), Err(Unread::Stray)),
        ]
    );
}

/// A root that is not there, or that is a link, is an error and not an empty root.
#[test]
fn a_root_that_does_not_open_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    assert!(read(&dir.path().join("absent")).is_err());
    symlink(dir.path(), dir.path().join("link")).unwrap();
    assert!(read(&dir.path().join("link")).is_err());
    assert_eq!(read(dir.path()).unwrap().others, 1);
}
