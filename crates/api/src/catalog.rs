//! `GET /api/blocking/catalog`: the known blocklists that the console offers in "Add a known list".
//!
//! The table is built into the server, in [`settings::catalog::BLOCKLISTS`], so the route fetches
//! nothing and reads no file. The one thing it reads at the request is the running snapshot, to
//! name the source of the running revision that reads each address.

use crate::guard::Needs;
use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::IntoResponse as _;
use serde::Serialize;
use settings::catalog::{BLOCKLISTS, KnownList, Topic};
use tadoru_core::rights::Section;

use crate::routes::SourceAction;
use crate::{ApiState, auth};

/// What a known list is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CatalogTopic {
    /// Ads and tracking.
    Ads,
    /// Telemetry and the collection of data.
    Privacy,
    /// Malware, phishing and scams.
    Security,
    /// Sites for adults.
    Adult,
    /// Betting and casinos.
    Gambling,
    /// Social networks.
    Social,
    /// Names that other lists block by mistake, which an allow list gives back.
    Fixes,
}

impl From<Topic> for CatalogTopic {
    fn from(topic: Topic) -> Self {
        match topic {
            Topic::Ads => Self::Ads,
            Topic::Privacy => Self::Privacy,
            Topic::Security => Self::Security,
            Topic::Adult => Self::Adult,
            Topic::Gambling => Self::Gambling,
            Topic::Social => Self::Social,
            Topic::Fixes => Self::Fixes,
        }
    }
}

/// The dialect that a source reads the list as, the key `format` of a `[[source]]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum CatalogFormat {
    /// Each line is read as what it is.
    Auto,
    /// Only the Adblock Plus forms are read.
    Abp,
}

impl From<blocklist::Format> for CatalogFormat {
    fn from(format: blocklist::Format) -> Self {
        match format {
            blocklist::Format::Auto => Self::Auto,
            blocklist::Format::Abp => Self::Abp,
        }
    }
}

/// One known list.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct CatalogEntry {
    /// The source id that the console proposes. The operator can change it.
    pub id: String,
    /// The name of the list, as its publisher writes it.
    pub title: String,
    /// Who keeps the list.
    pub publisher: String,
    /// The address of the list, `https`.
    pub url: String,
    /// The page of the project, `https`.
    pub homepage: String,
    /// The license of the list: an SPDX identifier where it has one, or its name.
    pub license: String,
    /// What the list is for.
    pub topic: CatalogTopic,
    /// Whether the source blocks the names of the list or gives them back.
    pub action: SourceAction,
    /// The dialect that the source reads the list as.
    pub format: CatalogFormat,
    /// Whether a plain name of the list covers the names under it.
    pub subtree: bool,
    /// An estimate of how many names the list held on `as_of`. It is not the size of the list
    /// today.
    pub names: u32,
    /// The date of the estimate `names`, `YYYY-MM-DD`.
    pub as_of: String,
    /// The id of the first source of the running revision that reads this `url`. The scheme and the
    /// host count without case, and the rest of the address byte for byte. Absent where none does.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(nullable = false)]
    pub source: Option<String>,
}

/// Where the scheme and the authority of `url` end: the first `/`, `?` or `#` after `://`, or the
/// end of the text.
fn head_len(url: &str) -> usize {
    let start = url.find("://").map_or(0, |at| at + 3);
    url[start..]
        .find(['/', '?', '#'])
        .map_or(url.len(), |at| start + at)
}

/// Whether two addresses are the same: the scheme and the host (with its port) without case, which
/// RFC 3986 section 3.1 and 3.2.2 make case-insensitive, and the rest byte for byte, where case
/// counts. `blocking.toml` keeps the address as the operator wrote it, so `HTTPS://CDN.Example/x`
/// reads the same list as `https://cdn.example/x`.
fn same_address(a: &str, b: &str) -> bool {
    let (head_a, rest_a) = a.split_at(head_len(a));
    let (head_b, rest_b) = b.split_at(head_len(b));
    head_a.eq_ignore_ascii_case(head_b) && rest_a == rest_b
}

/// The entry of one known list, with the source of `sources` that reads its address.
fn entry_of(list: &KnownList, sources: &[settings::blocking::Source]) -> CatalogEntry {
    let source = sources
        .iter()
        .find(|source| {
            matches!(source.origin(), settings::blocking::Origin::Url(url) if same_address(url, list.url()))
        })
        .map(|source| String::from(source.id().as_str()));
    CatalogEntry {
        id: list.id().to_owned(),
        title: list.title().to_owned(),
        publisher: list.publisher().to_owned(),
        url: list.url().to_owned(),
        homepage: list.homepage().to_owned(),
        license: list.license().to_owned(),
        topic: list.topic().into(),
        action: list.action().into(),
        format: list.format().into(),
        subtree: list.subtree(),
        names: list.names(),
        as_of: list.as_of().to_owned(),
        source,
    }
}

/// The known blocklists, in the order that the console shows them.
///
/// Role: `admin`, `operator` or `viewer`, or the right `view` on `blocking`, as the other reads of the blocklists. The table is fixed by the release, and
/// `source` is the only field that reads the running revision. The socket proves nobody here.
#[utoipa::path(
    get,
    path = "/api/blocking/catalog",
    tag = "blocking",
    responses(
        (status = 200, body = Vec<CatalogEntry>, description = "Every known list, in the order of the table. `source` names the first source of the running revision with the same address, and is absent where none has it. The scheme and the host count without case, the rest of the address byte for byte. `names` is an estimate of the date `as_of`", example = json!([{"id": "hagezi-pro", "title": "HaGeZi's Multi PRO - extended protection (recommended)", "publisher": "HaGeZi", "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt", "homepage": "https://github.com/hagezi/dns-blocklists", "license": "GPL-3.0-only", "topic": "ads", "action": "block", "format": "auto", "subtree": true, "names": 224572, "as_of": "2026-09-15", "source": "hagezi-pro"}])),
        (status = 401, body = crate::problem::Problem, content_type = "application/problem+json", description = "No credentials, or credentials this server does not accept"),
        (status = 500, body = crate::problem::Problem, content_type = "application/problem+json", description = "Reading the store failed"),
    ),
)]
pub(crate) async fn read_catalog(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> axum::response::Response {
    if let Err(problem) = auth::reader(
        &state,
        &headers,
        client,
        Needs::view(Section::Blocking),
        crate::routes::now_seconds,
    )
    .await
    {
        return problem.into_response();
    }
    let snapshot = state.live.snapshot();
    let entries: Vec<CatalogEntry> = BLOCKLISTS
        .iter()
        .map(|list| entry_of(list, snapshot.blocking.sources()))
        .collect();
    drop(snapshot);
    // No entity tag: `source` follows the running revision, and the table follows the release.
    Json(entries).into_response()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::path::PathBuf;
    use tadoru_core::UnixSeconds;

    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tadoru_core::Role;
    use tower::ServiceExt as _;

    use super::*;

    async fn get(router: &axum::Router, bearer: Option<&str>) -> (StatusCode, serde_json::Value) {
        let mut request = Request::builder().uri("/api/blocking/catalog");
        if let Some(token) = bearer {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        let response = router
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        assert_eq!(
            response.headers().get("etag"),
            None,
            "the answer has no tag"
        );
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

    fn replace_blocking(manager: &config::ConfigManager, content: &str) {
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new(format!(
                        "write-blocking-{}",
                        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    ))
                    .unwrap(),
                    origin: tadoru_core::ChangeOrigin::Filesystem,
                    authority: tadoru_core::rights::Authority::Server,
                    acting: tadoru_core::Acting::server(),
                    revision: None,
                    payload: config::Payload::ReplaceFile {
                        path: PathBuf::from("blocking.toml"),
                        content: content.to_owned(),
                    },
                },
                UnixSeconds::new(200),
            )
            .unwrap();
    }

    /// The answer holds every entry of the table, in its order, with every field, and no source
    /// where the running revision names none.
    #[tokio::test]
    async fn the_answer_holds_every_entry_of_the_table() {
        let (_dir, state, _manager, token) = crate::testing::served();
        let router = crate::testing::router(state, crate::Door::Api);
        let (status, body) = get(&router, Some(&token)).await;
        assert_eq!(status, StatusCode::OK);
        let rows = body.as_array().unwrap();
        assert_eq!(rows.len(), BLOCKLISTS.len());
        for (row, list) in rows.iter().zip(BLOCKLISTS) {
            assert_eq!(row["id"], list.id());
            assert_eq!(row["title"], list.title());
            assert_eq!(row["publisher"], list.publisher());
            assert_eq!(row["url"], list.url());
            assert_eq!(row["homepage"], list.homepage());
            assert_eq!(row["license"], list.license());
            assert_eq!(row["topic"], list.topic().word());
            assert_eq!(
                row["action"],
                match list.action() {
                    blocklist::Action::Block => "block",
                    blocklist::Action::Allow => "allow",
                }
            );
            assert_eq!(
                row["format"],
                match list.format() {
                    blocklist::Format::Auto => "auto",
                    blocklist::Format::Abp => "abp",
                }
            );
            assert_eq!(row["subtree"], list.subtree());
            assert_eq!(row["names"], list.names());
            assert_eq!(row["as_of"], list.as_of());
            assert!(row.get("source").is_none(), "no source reads {}", list.id());
        }
    }

    /// `source` names the source of the running revision with the same address, whatever its id,
    /// and a source with another address names nothing.
    #[tokio::test]
    async fn source_names_the_source_with_the_same_address() {
        let (_dir, state, manager, token) = crate::testing::served();
        let first = &BLOCKLISTS[0];
        let second = &BLOCKLISTS[1];
        replace_blocking(
            &manager,
            &format!(
                "[[source]]\nid = \"mine\"\nurl = \"{}\"\n\n[[source]]\nid = \"other\"\nurl = \"https://lists.example.net/other.txt\"\n",
                first.url()
            ),
        );
        let router = crate::testing::router(state, crate::Door::Api);
        let (status, body) = get(&router, Some(&token)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body[0]["id"], first.id());
        assert_eq!(body[0]["source"], "mine");
        assert_eq!(body[1]["id"], second.id());
        assert!(body[1].get("source").is_none());
    }

    /// The example of the document is the first entry of the table, with the `source` that a
    /// running source of the same address gives. Break: change a word of the example.
    #[test]
    fn the_example_is_the_first_entry() {
        let document =
            serde_json::to_value(<crate::routes::ApiDoc as utoipa::OpenApi>::openapi()).unwrap();
        let mut example = document["paths"]["/api/blocking/catalog"]["get"]["responses"]["200"]
            ["content"]["application/json"]["example"][0]
            .clone();
        assert_eq!(example["source"], "hagezi-pro");
        example.as_object_mut().unwrap().remove("source");
        assert_eq!(
            example,
            serde_json::to_value(entry_of(&BLOCKLISTS[0], &[])).unwrap()
        );
    }

    /// `source` is left out when absent, never `null`, and is not required. Break: drop
    /// `nullable = false`.
    #[test]
    fn source_is_never_null() {
        use utoipa::PartialSchema as _;
        let schema = serde_json::to_value(CatalogEntry::schema()).unwrap();
        let required = schema["required"].as_array().unwrap();
        assert!(!required.contains(&serde_json::json!("source")), "{schema}");
        let property = &schema["properties"]["source"];
        assert!(property.is_object(), "{schema}");
        assert!(!property.to_string().contains("null"), "{property}");
    }

    /// Every word of the three enums, written out by hand. Break: swap two arms of
    /// `From<Topic> for CatalogTopic`.
    #[test]
    fn every_word_is_the_one_written_here() {
        let word = |value: &dyn erased::Word| value.word();
        let topics = [
            (Topic::Ads, "ads"),
            (Topic::Privacy, "privacy"),
            (Topic::Security, "security"),
            (Topic::Adult, "adult"),
            (Topic::Gambling, "gambling"),
            (Topic::Social, "social"),
            (Topic::Fixes, "fixes"),
        ];
        for (topic, expected) in topics {
            assert_eq!(word(&CatalogTopic::from(topic)), expected);
            assert_eq!(topic.word(), expected);
        }
        for (format, expected) in [
            (blocklist::Format::Auto, "auto"),
            (blocklist::Format::Abp, "abp"),
        ] {
            assert_eq!(word(&CatalogFormat::from(format)), expected);
        }
        for (action, expected) in [
            (blocklist::Action::Block, "block"),
            (blocklist::Action::Allow, "allow"),
        ] {
            assert_eq!(word(&SourceAction::from(action)), expected);
        }
    }

    mod erased {
        pub trait Word {
            fn word(&self) -> String;
        }
        impl<T: serde::Serialize> Word for T {
            fn word(&self) -> String {
                serde_json::to_value(self)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_owned()
            }
        }
    }

    /// The scheme and the host match without case, the rest byte for byte, and a port or a path
    /// that differs does not match. Break: compare the whole address without case, or with case.
    #[tokio::test]
    async fn the_address_matches_by_its_scheme_and_host_without_case() {
        let (_dir, state, manager, token) = crate::testing::served();
        let url = BLOCKLISTS[0].url();
        let (_, rest) = url.split_at(url.find("://").unwrap() + 3);
        let (host, path) = rest.split_once('/').unwrap();
        let shouted = format!("HTTPS://{}/{path}", host.to_ascii_uppercase());
        let other_case_path = format!("https://{host}/{}", path.to_ascii_uppercase());
        let other_port = format!("https://{host}:8443/{path}");
        for (written, expected) in [
            (shouted, Some("mine")),
            (other_case_path, None),
            (other_port, None),
        ] {
            replace_blocking(
                &manager,
                &format!("[[source]]\nid = \"mine\"\nurl = \"{written}\"\n"),
            );
            let router = crate::testing::router(state.clone(), crate::Door::Api);
            let (status, body) = get(&router, Some(&token)).await;
            assert_eq!(status, StatusCode::OK);
            match expected {
                Some(id) => assert_eq!(body[0]["source"], id, "{written}"),
                None => assert!(body[0].get("source").is_none(), "{written}"),
            }
        }
    }

    /// A viewer reads it, and a caller with no credential does not.
    #[tokio::test]
    async fn a_viewer_reads_it_and_a_stranger_does_not() {
        let (_dir, state, _manager, token) = crate::testing::served_as(Role::Viewer);
        let router = crate::testing::router(state, crate::Door::Api);
        assert_eq!(get(&router, Some(&token)).await.0, StatusCode::OK);
        assert_eq!(get(&router, None).await.0, StatusCode::UNAUTHORIZED);
    }

    /// The socket's word is not a credential for this route (the row has `socket` false).
    #[tokio::test]
    async fn the_socket_alone_does_not_read_it() {
        let (_dir, state, _manager, _token) = crate::testing::served();
        let router = crate::testing::router(state, crate::Door::Socket);
        let mut request = Request::builder()
            .uri("/api/blocking/catalog")
            .body(Body::empty())
            .unwrap();
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}
