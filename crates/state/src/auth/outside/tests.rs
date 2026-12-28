use rusqlite::Connection;
use tadoru_core::login_provider::{HttpsUrl, SUBJECT_MAX};

/// The part `auth` in memory, with the account `a-1`, who came through a provider with the group `g-1`.
fn part() -> Connection {
    let connection = Connection::open_in_memory().unwrap();
    connection
        .execute_batch("PRAGMA foreign_keys = ON")
        .unwrap();
    for step in crate::auth::MIGRATIONS {
        connection.execute_batch(step.statements).unwrap();
    }
    connection
        .execute_batch(
            "INSERT INTO accounts (id, name, role, created_at, updated_at, mark)
                 VALUES ('a-1', 'alice', 'limited', 1, 1, zeroblob(16));
             INSERT INTO account_groups VALUES ('g-1', 'family', 'limited', 1, 1);
             INSERT INTO group_map VALUES (1, 'oidc', 'i', 'family', 'g-1');
             INSERT INTO outside_identities VALUES ('o-1', 'oidc', 'i', 's', 'a-1', 1, 0);
             INSERT INTO outside_members VALUES ('o-1', 1);",
        )
        .unwrap();
    connection
}

fn count(connection: &Connection, table: &str) -> usize {
    let sql = format!("SELECT count(*) FROM {table}");
    connection.query_row(&sql, [], |row| row.get(0)).unwrap()
}

/// The statement that puts the row of the settings in with `value` in `column`.
fn state(column: &str, value: &str) -> String {
    let values: Vec<&str> = [
        ("one", "1"),
        ("mark", "NULL"),
        ("settings", "zeroblob(32)"),
        ("secret_at", "NULL"),
        ("secret_changed", "NULL"),
        ("issuer", "NULL"),
        ("login_days", "30"),
    ]
    .into_iter()
    .map(|(name, usual)| if name == column { value } else { usual })
    .collect();
    format!("INSERT INTO sign_in_state VALUES ({})", values.join(", "))
}

fn person(column: &str, value: &str) -> String {
    format!("UPDATE outside_identities SET {column} = {value}")
}

fn line(column: &str, value: &str) -> String {
    format!("UPDATE group_map SET {column} = {value}")
}

/// Each bound of a column takes its last value and refuses the next one. A text is counted in octets: `é` has two,
/// and a NUL does not end it. The bounds of an issuer and of a subject are those that the readers of a provider
/// have. Breaks: a bound that is one off, and `length` of the text itself.
#[test]
fn each_column_takes_its_bound_and_no_more() {
    let connection = part();
    let mut cases = vec![
        (state("one", "1"), true),
        (state("one", "2"), false),
        (state("mark", "zeroblob(16)"), true),
        (state("mark", "zeroblob(17)"), false),
        (state("settings", "zeroblob(31)"), false),
        (state("secret_at", "1"), false),
        (state("login_days", "1"), true),
        (state("login_days", "0"), false),
        (state("login_days", "365"), true),
        (state("login_days", "366"), false),
        (person("source", "'saml'"), false),
        (line("source", "'saml'"), false),
        (person("login_at", "NULL"), true),
        (person("answer", "-1"), false),
        (person("answer", "9007199254740991"), true),
        (person("answer", "9007199254740992"), false),
        (person("account", "'gone'"), false),
        (line("account_group", "'gone'"), false),
    ];
    type Row = fn(&str, &str) -> String;
    let texts: [(Row, &str, usize); 6] = [
        (state, "issuer", HttpsUrl::TEXT_MAX),
        (person, "issuer", HttpsUrl::TEXT_MAX),
        (line, "issuer", HttpsUrl::TEXT_MAX),
        (person, "subject", SUBJECT_MAX),
        (line, "remote", 1024),
        (
            |_, value| {
                format!(
                    "INSERT INTO outside_identities VALUES ({value}, 'ldap', 'i', 's', 'a-1', 1, 0)"
                )
            },
            "id",
            64,
        ),
    ];
    for (row, column, most) in texts {
        let plain = |octets: usize| format!("'{}'", "x".repeat(octets));
        let after = |first: &str, octets: usize| format!("{first} || '{}'", "x".repeat(octets));
        cases.extend([
            (row(column, "''"), false),
            (row(column, &plain(1)), true),
            (row(column, &plain(most)), true),
            (row(column, &plain(most + 1)), false),
            (row(column, &after("'é'", most - 2)), true),
            (row(column, &after("'é'", most - 1)), false),
            (row(column, &after("'x' || char(0)", most - 1)), false),
        ]);
    }
    for (sql, taken) in cases {
        connection.execute_batch("SAVEPOINT one").unwrap();
        let answer = connection.execute_batch(&sql);
        connection
            .execute_batch("ROLLBACK TO one; RELEASE one")
            .unwrap();
        let shown: String = sql.chars().take(120).collect();
        assert_eq!(answer.is_ok(), taken, "{shown} ({}): {answer:?}", sql.len());
    }
}

/// One person of a provider is one account, and one account has one person of a provider. A line of the map is there
/// once. Breaks: leave one of the unique keys out.
#[test]
fn a_person_a_link_and_a_line_are_there_once() {
    let connection = part();
    connection
        .execute_batch(
            "INSERT INTO accounts (id, name, role, created_at, updated_at, mark)
             VALUES ('a-2', 'bob', 'limited', 1, 1, zeroblob(16))",
        )
        .unwrap();
    for (table, row, taken) in [
        (
            "outside_identities",
            "'o-2', 'oidc', 'i', 's', 'a-2', 1, 0",
            false,
        ),
        (
            "outside_identities",
            "'o-2', 'oidc', 'i', 't', 'a-1', 1, 0",
            false,
        ),
        (
            "outside_identities",
            "'o-2', 'ldap', 'i', 's', 'a-1', 1, 0",
            true,
        ),
        (
            "outside_identities",
            "'o-3', 'oidc', 'j', 's', 'a-1', 1, 0",
            true,
        ),
        ("group_map", "2, 'oidc', 'i', 'family', 'g-1'", false),
        ("group_map", "2, 'ldap', 'i', 'family', 'g-1'", true),
    ] {
        let answer = connection.execute_batch(&format!("INSERT INTO {table} VALUES ({row})"));
        assert_eq!(answer.is_ok(), taken, "{table}: {row}: {answer:?}");
    }
}

/// A membership goes with its account, with its link, with its line of the map and with the group that the line gives.
/// Break: leave the cascade out of one of the four references.
#[test]
fn a_membership_goes_with_each_thing_that_it_names() {
    for (table, people, lines) in [
        ("accounts", 0, 1),
        ("outside_identities", 0, 1),
        ("group_map", 1, 0),
        ("account_groups", 1, 0),
    ] {
        let connection = part();
        connection
            .execute_batch(&format!("DELETE FROM {table}"))
            .unwrap();
        assert_eq!(count(&connection, "outside_members"), 0, "{table}");
        assert_eq!(count(&connection, "outside_identities"), people, "{table}");
        assert_eq!(count(&connection, "group_map"), lines, "{table}");
    }
}
