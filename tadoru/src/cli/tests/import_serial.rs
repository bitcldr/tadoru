//! Tests of `tadoru zone import --name --serial`: the scheme of a new
//! zone, offline into its `zone.toml` and online as the query `serial` of the import route.

use super::*;

/// Each scheme, by its word and its value.
const SCHEMES: [(&str, zone::SerialScheme); 3] = [
    ("increment", zone::SerialScheme::Increment),
    ("unixtime", zone::SerialScheme::UnixTime),
    ("date", zone::SerialScheme::Date),
];

/// `--serial` takes the three words, and goes with `--name` alone.
#[test]
fn the_serial_goes_with_a_name() {
    use clap::Parser as _;
    let parses = |words: &[&str]| {
        crate::Args::try_parse_from(
            ["tadoru", "zone", "import", "lab"]
                .into_iter()
                .chain(words.iter().copied()),
        )
        .is_ok()
    };
    for (word, _) in SCHEMES {
        assert!(
            parses(&["--name", "lab.test", "--serial", word, "lab.zone"]),
            "{word}"
        );
    }
    assert!(!parses(&[
        "--name", "lab.test", "--serial", "weekly", "lab.zone"
    ]));
    assert!(
        !parses(&["--replace", "--serial", "date", "lab.zone"]),
        "a replace"
    );
    assert!(
        !parses(&["--merge", "--serial", "date", "lab.zone"]),
        "a merge"
    );
    assert!(!parses(&["--serial", "date", "lab.zone"]), "no name");
}

/// With the server stopped, each scheme writes its `serial` into the `zone.toml` of the new zone,
/// and no scheme writes none.
#[test]
fn each_scheme_writes_its_key_with_the_server_stopped() {
    for (word, scheme) in SCHEMES {
        let (dir, roots) = adopted();
        let file = zone_file(&dir, "home.zone", ZONE);
        crate::cli::zone_command::import_zone(
            &roots,
            "home-arpa",
            Some("home.arpa"),
            Some(scheme),
            &file,
        )
        .unwrap();
        let meta = held(&roots, "zones/home-arpa/zone.toml").expect("zone.toml");
        assert_eq!(
            meta,
            format!("name = \"home.arpa\"\nkind = \"primary\"\nserial = \"{word}\"\n")
        );
    }
}

/// With a server on the socket, each scheme goes as the query `serial` after `name`, and no
/// scheme sends none. A scheme without a name is refused before any request.
#[test]
fn each_scheme_goes_as_the_query_of_the_route() {
    let cases = SCHEMES
        .map(|(word, scheme)| (format!("&serial={word}"), Some(scheme)))
        .into_iter()
        .chain([(String::new(), None)]);
    for (query, scheme) in cases {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("lab.zone");
        std::fs::write(&file, "$TTL 300\n@ IN SOA ns admin 1 3600 600 604800 300\n").unwrap();
        let seen = fake_server(dir.path(), |_| {
            http(
                "201 Created",
                "Content-Type: application/json\r\n",
                r#"{"command":"c","revision":5,"zone":"lab"}"#,
            )
        });
        let from = file.to_str().unwrap();
        crate::cli::zone_command::import_zone(
            &fake_roots(dir.path()),
            "lab",
            Some("lab.test"),
            scheme,
            from,
        )
        .unwrap();
        let requests = seen.lock().unwrap().clone();
        let route = format!("PUT http://localhost/api/zones/lab/import?name=lab.test{query} ");
        assert!(requests[0].starts_with(&route), "{}", requests[0]);
        if scheme.is_some() {
            let said = crate::cli::zone_command::import_zone(
                &fake_roots(dir.path()),
                "lab",
                None,
                scheme,
                from,
            )
            .unwrap_err();
            assert!(said.contains("--serial goes with --name"), "{said}");
            assert_eq!(seen.lock().unwrap().len(), 1, "no request for it");
        }
    }
}
