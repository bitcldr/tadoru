//! What another writer of the state root can put in the store while a make runs or before a start:
//! a link in place of a directory that the make just made, and a key in the file of the
//! certificate.

use super::*;

/// How long a test waits for another thread at most, so a test that fails cannot hang.
const AT_MOST: Duration = Duration::from_secs(10);

/// A directory outside the store, of mode 0755, with a file in it.
fn outside() -> tempfile::TempDir {
    let outside = tempfile::tempdir().unwrap();
    std::fs::set_permissions(outside.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(outside.path().join("file"), "outside").unwrap();
    outside
}

/// Put a link to `target` in place of the empty directory at `at`.
fn swap_for_a_link(at: &Path, target: &Path) {
    std::fs::remove_dir(at).unwrap();
    std::os::unix::fs::symlink(target, at).unwrap();
}

/// A link put in place of a directory that the make just made, `pki/` or the directory of the new
/// generation, is refused, and the directory that the link names keeps its mode and its file.
/// Break: open the new directory with a link followed, or set its mode by its name.
#[test]
fn a_link_in_place_of_a_new_directory_is_refused_and_its_target_keeps_its_mode() {
    for step in [Step::MakeDirectory, Step::MakeGeneration] {
        let root = tempfile::tempdir().unwrap();
        let outside = outside();
        let faults = Faults::default();
        let (reached, release) = faults.pause(step);
        let identity = open_with(root.path(), faults);
        let making = {
            let identity = identity.clone();
            std::thread::spawn(move || identity.ensure(None))
        };
        reached.recv_timeout(AT_MOST).unwrap();
        let at = match step {
            // The new `pki/` under its own name, before its rename into place.
            Step::MakeDirectory => {
                let fresh: Vec<_> = std::fs::read_dir(root.path())
                    .unwrap()
                    .map(|entry| entry.unwrap().path())
                    .filter(|path| {
                        let name = path.file_name().unwrap().to_string_lossy();
                        name.starts_with(".pki.") && name.ends_with(".new")
                    })
                    .collect();
                assert_eq!(fresh.len(), 1, "{fresh:?}");
                fresh[0].clone()
            }
            _ => store_of(root.path()).join(&generations(root.path())[0]),
        };
        swap_for_a_link(&at, outside.path());
        release.send(()).unwrap();
        let answer = making.join().unwrap();
        assert_eq!(mode(outside.path()), 0o755, "{step:?}: {answer:?}");
        assert_eq!(
            std::fs::read_to_string(outside.path().join("file")).unwrap(),
            "outside",
            "{step:?}"
        );
        assert!(
            matches!(&answer, Err(MakeError::Unwritten(words)) if words.contains("follows no link")),
            "{step:?}: {answer:?}"
        );
    }
}

/// A `chain.pem` that holds the key of its generation after the certificate still reads, because
/// the parse of the certificates skips the key. The public certificate of the identity is written
/// again from the certificates that the store parsed, so the key reaches neither it, nor a `Debug`
/// print, nor a log line, nor the words of an error. Break: hand out the text of the file.
#[test]
fn a_key_in_the_file_of_the_certificate_never_reaches_the_public_certificate() {
    let root = tempfile::tempdir().unwrap();
    let made = open(root.path()).ensure(None).unwrap();
    let generation = store_of(root.path()).join(&made.serial);
    let key = std::fs::read(generation.join("key.pem")).unwrap();
    let mut chain = std::fs::read(generation.join("chain.pem")).unwrap();
    chain.extend_from_slice(&key);
    put(&generation.join("chain.pem"), &chain);
    let mut opened = None;
    let logged = crate::outbound_ways::tests::logged(|| opened = Some(open(root.path())));
    let identity = opened.unwrap();
    let read = ready(&identity);
    assert_eq!(pin(&read), pin(&made));
    assert_eq!(read.certificate, made.certificate);
    let refused = identity.make(None, false).unwrap_err().to_string();
    let forms = key_forms(&key);
    for text in [
        read.certificate.clone(),
        format!("{read:?}"),
        format!("{:#?}", identity.state()),
        logged,
        refused,
    ] {
        assert!(!text.contains("PRIVATE KEY"), "{text}");
        let flat: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        for form in &forms {
            assert!(!flat.contains(form.as_str()), "{form} in {text}");
        }
    }
}
