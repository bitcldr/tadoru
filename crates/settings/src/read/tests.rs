//! The bounded read of one regular file, with no link followed at the last step.

/// A file the walk reads is opened without following a link.
///
/// The entry said regular file and the open used to follow the name, so a link that arrived
/// between the two was read from wherever it pointed. `O_NOFOLLOW` closes that, for a `path`
/// source brought here. Found by review.
///
/// This holds the flag for the readers that open by a path. The window of the walk itself is
/// tested with a hook in `held_walk`.
#[cfg(unix)]
#[test]
fn a_file_is_opened_without_following_a_link() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config");
    std::fs::create_dir(&config).unwrap();
    std::fs::write(dir.path().join("outside.toml"), "# outside\n").unwrap();
    let linked = config.join("linked.toml");
    std::os::unix::fs::symlink(dir.path().join("outside.toml"), &linked).unwrap();

    let refused =
        super::open_without_following(&linked).expect_err("a link is not a file this walk reads");
    assert!(refused.to_string().contains("linked.toml"), "{refused}");

    // The real file beside it opens and reads.
    let plain = config.join("server.toml");
    std::fs::write(&plain, "# mine\n").unwrap();
    let file = super::open_without_following(&plain).expect("a plain file");
    let bytes = super::read_open(file, &plain, 64).expect("it reads");
    assert_eq!(bytes, b"# mine\n");
}
