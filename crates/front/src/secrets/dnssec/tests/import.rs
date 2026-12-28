//! An import with the server stopped over the real key files, cut before the new file has its name.

use super::route::served;
use super::*;

/// The files below `dir` whose octets hold one of `needles`.
pub(super) fn holders(dir: &Path, needles: &[&[u8]], found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            holders(&entry.path(), needles, found);
        } else if kind.is_file() {
            let octets = std::fs::read(entry.path()).unwrap();
            let has = |needle: &&[u8]| octets.windows(needle.len()).any(|part| part == *needle);
            if needles.iter().any(has) {
                found.push(entry.path());
            }
        }
    }
}

/// A cut that leaves the prepared file leaves the key there alone, with the mode of a key file. Each other
/// file of the roots, the ledger with them, has nothing of it.
/// Breaks: the prepared file gets the mode 0644. The row of the change has the text of the key.
#[test]
fn a_cut_import_leaves_the_key_in_its_prepared_file_alone() {
    let _open = settings::open_signing_for_tests();
    let (dir, state, owner) = served(&[("home", "home.arpa")]);
    let roots = state.config.roots().clone();
    let at = tadoru_core::UnixSeconds::new(300);
    // A start makes the serial witness, and the import looks at it.
    state.config.witness().open_witness(at).unwrap();
    drop(state);

    let apex = dns_proto::Name::from_text("home.arpa").unwrap();
    let (text, _) = config::key_file_for_tests(&apex);
    let text = String::from_utf8(text).unwrap();
    // The longest value of the file is the private key.
    let private = text.split('"').max_by_key(|part| part.len()).unwrap();
    let pem = format!("-----BEGIN PRIVATE KEY-----\n{private}\n-----END PRIVATE KEY-----\n");
    let der = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, private);
    // The scalar of a P-256 key stands at this place of its PKCS #8 form.
    let scalar = der.unwrap()[36..68].to_vec();
    let needles = [&private.as_bytes()[52..84], &scalar];

    let manager = config::ConfigManager::open(&roots).unwrap();
    let manager = config::with_key_files(manager, move || {
        let files = DnssecFiles::of(Arc::clone(&owner)).map_err(|_| KeyFileFault::NameTaken)?;
        files.files.faults.fail(Step::CommitKeys, When::Before);
        Ok(Box::new(files))
    });
    let by = (
        config::ChangeOrigin::Api {
            user: String::from("a person"),
        },
        tadoru_core::rights::Authority::Socket,
        tadoru_core::Acting::socket("a person"),
    );
    let import = config::KeyImport {
        zone: ZoneId::new("home").unwrap(),
        key: signer::Import::read_from(&mut pem.as_bytes()).unwrap(),
        algorithm: None,
        may_replace: true,
        first_write: None,
    };
    let id = config::CommandId::new("the-import").unwrap();
    let done = manager.stopped().import_key(&id, &by, import);
    let is_open = matches!(
        &done,
        Err(config::SignOnError::Command(
            config::CommandError::NotSettled { .. }
        ))
    );
    assert!(is_open, "{done:?}");

    let place = roots.state.path.join("secrets/dnssec/home");
    let prepared = place.join("keys.toml.next");
    assert!(!place.join("keys.toml").exists());
    let mode = std::fs::metadata(&prepared).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o600);
    let mut found = Vec::new();
    holders(dir.path(), &needles, &mut found);
    assert_eq!(found, [prepared]);
}
