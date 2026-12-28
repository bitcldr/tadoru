//! `GET /api/forwarders/catalog`: the public forwarders that the console offers in "Add a public
//! forwarder".
//!
//! The table is built into the server, in [`settings::catalog::FORWARDERS`], so the route fetches
//! nothing and reads no file. The one thing it reads at the request is the running snapshot, to say
//! which transports of each profile the running revision uses already (`in_use`), and which ones its
//! routes take (`usable`).

use crate::guard::Needs;
use std::net::{IpAddr, SocketAddr};
use tadoru_core::rights::Section;

use axum::Json;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::IntoResponse as _;
use serde::Serialize;
use settings::catalog::{FORWARDERS, Filter, ForwarderProfile, Stated};
use tadoru_core::{Encryption, Forwarder, Transport};

use crate::{ApiState, auth};

/// What a service refuses to answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ForwarderFilter {
    /// Malware, phishing and the hosts that control malware.
    Malware,
    /// Sites for adults.
    Adult,
    /// Ads and tracking.
    Ads,
}

impl From<Filter> for ForwarderFilter {
    fn from(filter: Filter) -> Self {
        match filter {
            Filter::Malware => Self::Malware,
            Filter::Adult => Self::Adult,
            Filter::Ads => Self::Ads,
        }
    }
}

/// What the pages of the operator say about a property of a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ForwarderStated {
    /// The pages say that the service does it.
    Yes,
    /// The pages say that the service does not do it.
    No,
    /// The pages do not say, or do not agree.
    Unknown,
}

impl From<Stated> for ForwarderStated {
    fn from(stated: Stated) -> Self {
        match stated {
            Stated::Yes => Self::Yes,
            Stated::No => Self::No,
            Stated::Unknown => Self::Unknown,
        }
    }
}

/// The transport of an entry of `forwarders`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum ForwarderTransport {
    /// A plain address. It asks over UDP, and over TCP for an answer cut short.
    Udp,
    /// A `tcp://` entry, which asks over TCP alone.
    Tcp,
    /// A `tls://` entry: DNS over TLS.
    Tls,
    /// An `https://` entry: DNS over HTTPS.
    Https,
    /// A `quic://` entry: DNS over QUIC.
    Quic,
    /// An `h3://` entry: DNS over HTTPS on HTTP/3.
    #[serde(rename = "h3")]
    Http3,
}

impl From<Transport> for ForwarderTransport {
    fn from(transport: Transport) -> Self {
        match transport {
            Transport::Udp => Self::Udp,
            Transport::Tcp => Self::Tcp,
            Transport::Tls => Self::Tls,
            Transport::Https => Self::Https,
            Transport::Quic => Self::Quic,
            Transport::Http3 => Self::Http3,
        }
    }
}

/// The entries of `forwarders` that reach a service over one transport.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ForwarderTransportEntries {
    /// The transport of every entry of the list.
    pub transport: ForwarderTransport,
    /// The entries, each as an entry of `forwarders` is written. A plain service has one entry for
    /// each address. An encrypted one has one entry, with its addresses in parentheses.
    pub entries: Vec<String>,
}

/// One public service, a profile of one operator.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ForwarderCatalogEntry {
    /// The name of the profile, unique in the table, such as `quad9-secure`.
    pub id: String,
    /// Who runs the service.
    pub operator: String,
    /// The name of the service, from the page of its operator.
    pub service: String,
    /// What it refuses to answer. Empty where it filters nothing.
    pub filters: Vec<ForwarderFilter>,
    /// Whether it validates DNSSEC.
    pub dnssec: ForwarderStated,
    /// Whether it sends EDNS Client Subnet onward.
    pub ecs: ForwarderStated,
    /// For each transport that it offers, the entries that reach it.
    pub entries: Vec<ForwarderTransportEntries>,
    /// The page of its privacy policy, `https`.
    pub privacy: String,
    /// The page of the service, `https`.
    pub homepage: String,
    /// The date that the operator's pages were read, `YYYY-MM-DD`.
    pub as_of: String,
    /// The transports whose every entry stands in one list of the running revision: the
    /// `forwarders` list, or the `to` of one `[[forward]]`. Two entries are the same where they
    /// read to the same transport, name, port, path and set of addresses. The order does not count.
    pub in_use: Vec<ForwarderTransport>,
    /// The transports whose every entry the routes of the running revision take, in the order of
    /// `entries`. A save of `forwarders` refuses the entries of a transport that is not here: `quic`
    /// and `h3` where a proxy carries the forwarders, for one. The server decides it, so the
    /// console copies no rule of the routes. It says that a save takes the entries. Whether the
    /// proxy lets their port through shows at query time.
    pub usable: Vec<ForwarderTransport>,
}

/// Where an entry sends its queries. Two entries are the same where the reader gives them the same
/// transport, name, port, path and set of addresses.
#[derive(Debug, PartialEq, Eq)]
enum Destination {
    Plain(SocketAddr),
    Tcp(SocketAddr),
    Encrypted {
        protocol: Encryption,
        name: String,
        port: u16,
        addresses: Vec<IpAddr>,
    },
}

impl Destination {
    fn of(forwarder: &Forwarder) -> Self {
        match forwarder {
            Forwarder::Plain(socket) => Self::Plain(*socket),
            Forwarder::Tcp(socket) => Self::Tcp(*socket),
            Forwarder::Encrypted(encrypted) => {
                let mut addresses = encrypted.addresses().listed().to_vec();
                addresses.sort_unstable();
                Self::Encrypted {
                    protocol: encrypted.protocol().clone(),
                    name: encrypted.name().to_string(),
                    port: encrypted.port(),
                    addresses,
                }
            }
        }
    }
}

/// The lists of entries that the running revision holds: `forwarders`, and the `to` of each
/// `[[forward]]`, each as a set of destinations.
fn lists_of(server: &settings::Server) -> Vec<Vec<Destination>> {
    let mut lists = vec![server.forwarders().iter().map(Destination::of).collect()];
    lists.extend(
        server
            .forwards()
            .iter()
            .map(|forward| forward.to().map(Destination::of).collect()),
    );
    lists
}

/// Whether one of `lists` holds every entry of `entries`. An entry that does not read is never held.
fn held(lists: &[Vec<Destination>], entries: &[&str]) -> bool {
    let Some(wanted) = entries
        .iter()
        .map(|entry| Forwarder::parse(entry).ok().map(|f| Destination::of(&f)))
        .collect::<Option<Vec<_>>>()
    else {
        return false;
    };
    !wanted.is_empty()
        && lists
            .iter()
            .any(|list| wanted.iter().all(|one| list.contains(one)))
}

/// Whether a save takes every one of `entries`, the entries of one transport, on the routes of
/// `node`. A transport with no entry is not usable.
fn usable_transport(entries: &[&str], node: &settings::node::Node) -> bool {
    !entries.is_empty()
        && entries
            .iter()
            .all(|entry| settings::entry_usable(node, entry))
}

/// The entry of one profile, with the transports of it that `lists` hold.
fn entry_of(
    profile: &ForwarderProfile,
    lists: &[Vec<Destination>],
    node: &settings::node::Node,
) -> ForwarderCatalogEntry {
    ForwarderCatalogEntry {
        id: profile.id().to_owned(),
        operator: profile.operator().to_owned(),
        service: profile.service().to_owned(),
        filters: profile.filters().iter().map(|f| (*f).into()).collect(),
        dnssec: profile.dnssec().into(),
        ecs: profile.ecs().into(),
        entries: profile
            .entries()
            .iter()
            .map(|offered| ForwarderTransportEntries {
                transport: offered.transport().into(),
                entries: offered.entries().iter().map(|e| (*e).to_owned()).collect(),
            })
            .collect(),
        privacy: profile.privacy().to_owned(),
        homepage: profile.homepage().to_owned(),
        as_of: profile.as_of().to_owned(),
        in_use: profile
            .entries()
            .iter()
            .filter(|offered| held(lists, offered.entries()))
            .map(|offered| offered.transport().into())
            .collect(),
        usable: profile
            .entries()
            .iter()
            .filter(|offered| usable_transport(offered.entries(), node))
            .map(|offered| offered.transport().into())
            .collect(),
    }
}

/// The public forwarders, in the order that the console shows them.
///
/// Role: `admin`, `operator` or `viewer`, or the right `view` on `resolver`, as the other reads of the settings. The table is fixed by the release, and
/// `in_use` and `usable` are the fields that read the running revision. The socket proves nobody here.
#[utoipa::path(
    get,
    path = "/api/forwarders/catalog",
    tag = "configuration",
    responses(
        (status = 200, body = Vec<ForwarderCatalogEntry>, description = "Every public forwarder profile, in the order of the table. `in_use` lists the transports whose every entry stands in one list of the running revision, the `forwarders` list or the `to` of one `[[forward]]`, in any order. A part of a list is not in use. `usable` lists the transports whose every entry the routes of the running revision take, as a save of `forwarders` does. It says that a save takes the entries. Whether the proxy lets their port through shows at query time", example = json!([{"id": "cloudflare", "operator": "Cloudflare", "service": "1.1.1.1", "filters": [], "dnssec": "yes", "ecs": "no", "entries": [{"transport": "udp", "entries": ["1.1.1.1:53", "1.0.0.1:53", "[2606:4700:4700::1111]:53", "[2606:4700:4700::1001]:53"]}, {"transport": "tls", "entries": ["tls://one.one.one.one (1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001)"]}, {"transport": "https", "entries": ["https://one.one.one.one/dns-query (1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001)"]}, {"transport": "h3", "entries": ["h3://one.one.one.one/dns-query (1.1.1.1, 1.0.0.1, 2606:4700:4700::1111, 2606:4700:4700::1001)"]}], "privacy": "https://developers.cloudflare.com/1.1.1.1/privacy/public-dns-resolver/", "homepage": "https://developers.cloudflare.com/1.1.1.1/", "as_of": "2026-12-17", "in_use": ["tls"], "usable": ["udp", "tls", "https", "h3"]}])),
        (status = 401, body = crate::problem::Problem, content_type = "application/problem+json", description = "No credentials, or credentials this server does not accept"),
    ),
)]
pub(crate) async fn read_forwarder_catalog(
    State(state): State<ApiState>,
    headers: HeaderMap,
    client: crate::guard::Client,
) -> axum::response::Response {
    if let Err(problem) = auth::reader(
        &state,
        &headers,
        client,
        Needs::view(Section::Resolver),
        crate::routes::now_seconds,
    )
    .await
    {
        return problem.into_response();
    }
    let snapshot = state.live.snapshot();
    let lists = lists_of(&snapshot.server);
    let entries: Vec<ForwarderCatalogEntry> = FORWARDERS
        .iter()
        .map(|profile| entry_of(profile, &lists, &snapshot.node))
        .collect();
    drop(snapshot);
    // No entity tag: the table follows the release, and `in_use` and `usable` the running revision.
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

    const PATH: &str = "/api/forwarders/catalog";

    /// The status, the length of the body and the body.
    async fn get(
        router: &axum::Router,
        bearer: Option<&str>,
    ) -> (StatusCode, usize, serde_json::Value) {
        let mut request = Request::builder().uri(PATH);
        if let Some(token) = bearer {
            request = request.header("authorization", format!("Bearer {token}"));
        }
        let response = router
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        assert_eq!(response.headers().get("etag"), None, "no tag");
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (
            status,
            bytes.len(),
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

    fn replace_server(manager: &config::ConfigManager, content: &str) {
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new(format!(
                        "write-server-{}",
                        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    ))
                    .unwrap(),
                    origin: tadoru_core::ChangeOrigin::Filesystem,
                    authority: tadoru_core::rights::Authority::Server,
                    acting: tadoru_core::Acting::server(),
                    revision: None,
                    payload: config::Payload::ReplaceFile {
                        path: PathBuf::from("server.toml"),
                        content: content.to_owned(),
                    },
                },
                UnixSeconds::new(200),
            )
            .unwrap();
    }

    fn entry<'a>(body: &'a serde_json::Value, id: &str) -> &'a serde_json::Value {
        body.as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == id)
            .unwrap()
    }

    /// The profile and the transports with the entries of `id`, as a TOML array of strings.
    fn toml_list(id: &str, transport: Transport) -> String {
        let profile = FORWARDERS.iter().find(|p| p.id() == id).unwrap();
        let offered = profile
            .entries()
            .iter()
            .find(|o| o.transport() == transport)
            .unwrap();
        let quoted: Vec<String> = offered.entries().iter().map(|e| format!("{e:?}")).collect();
        format!("[{}]", quoted.join(", "))
    }

    fn in_use(body: &serde_json::Value, id: &str) -> Vec<String> {
        entry(body, id)["in_use"]
            .as_array()
            .unwrap()
            .iter()
            .map(|word| word.as_str().unwrap().to_owned())
            .collect()
    }

    /// Every profile, in the order of the table, with every field, none in use on a bare server,
    /// and the answer is far under 64 KiB. Break: drop `operator` from `entry_of`, or reverse the
    /// table.
    #[tokio::test]
    async fn the_answer_holds_every_profile_of_the_table() {
        let (_dir, state, _manager, token) = crate::testing::served();
        let router = crate::testing::router(state, crate::Door::Api);
        let (status, length, body) = get(&router, Some(&token)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(length < 64 * 1024, "{length} bytes");
        let rows = body.as_array().unwrap();
        assert_eq!(rows.len(), FORWARDERS.len());
        for (row, profile) in rows.iter().zip(FORWARDERS) {
            assert_eq!(row["id"], profile.id());
            assert_eq!(row["operator"], profile.operator());
            assert_eq!(row["service"], profile.service());
            let filters: Vec<&str> = profile.filters().iter().map(|f| f.word()).collect();
            assert_eq!(row["filters"], serde_json::json!(filters));
            assert_eq!(row["dnssec"], profile.dnssec().word());
            assert_eq!(row["ecs"], profile.ecs().word());
            let offered = row["entries"].as_array().unwrap();
            assert_eq!(offered.len(), profile.entries().len());
            for (shown, one) in offered.iter().zip(profile.entries()) {
                assert_eq!(shown["transport"], one.transport().label());
                assert_eq!(shown["entries"], serde_json::json!(one.entries()));
            }
            assert_eq!(row["privacy"], profile.privacy());
            assert_eq!(row["homepage"], profile.homepage());
            assert_eq!(row["as_of"], profile.as_of());
            assert_eq!(row["in_use"], serde_json::json!([]), "{}", profile.id());
        }
    }

    /// The list of one transport in `forwarders` puts that transport in use, in another order of
    /// its entries too, and no other transport of the profile. Break: compare the lists in order.
    #[tokio::test]
    async fn a_list_in_forwarders_is_in_use_in_any_order() {
        let (_dir, state, manager, token) = crate::testing::served();
        let profile = FORWARDERS.iter().find(|p| p.id() == "cloudflare").unwrap();
        let mut plain: Vec<&str> = profile.entries()[0].entries().to_vec();
        assert_eq!(profile.entries()[0].transport(), Transport::Udp);
        assert!(plain.len() > 1);
        plain.reverse();
        let quoted: Vec<String> = plain.iter().map(|e| format!("{e:?}")).collect();
        replace_server(&manager, &format!("forwarders = [{}]\n", quoted.join(", ")));
        let router = crate::testing::router(state.clone(), crate::Door::Api);
        let (_, _, body) = get(&router, Some(&token)).await;
        assert_eq!(in_use(&body, "cloudflare"), ["udp"]);
        for other in FORWARDERS.iter().filter(|p| p.id() != "cloudflare") {
            assert!(in_use(&body, other.id()).is_empty(), "{}", other.id());
        }
        // The encrypted entry, with its addresses in another order.
        replace_server(
            &manager,
            "forwarders = [\"tls://one.one.one.one (1.0.0.1, 2606:4700:4700::1001, 1.1.1.1, 2606:4700:4700::1111)\"]\n",
        );
        let (_, _, body) = get(&router, Some(&token)).await;
        assert_eq!(in_use(&body, "cloudflare"), ["tls"]);
    }

    /// A plain entry of the catalog is the form that the server shows for it, and a list that the
    /// server shows (`9.9.9.9:53`) or that a file writes bare (`9.9.9.9`) is in use alike, so the
    /// console does not add a service twice. Break: write a catalog entry bare.
    #[tokio::test]
    async fn a_plain_entry_is_the_shown_form_and_in_use_either_way() {
        let (_dir, state, manager, token) = crate::testing::served();
        let profile = FORWARDERS
            .iter()
            .find(|p| p.id() == "quad9-secure")
            .unwrap();
        let plain = profile.entries()[0];
        assert_eq!(plain.transport(), Transport::Udp);
        for entry in plain.entries() {
            let shown = Forwarder::parse(entry).unwrap().to_string();
            assert_eq!(*entry, shown);
        }
        let bare: Vec<String> = plain
            .entries()
            .iter()
            .map(|e| format!("{:?}", e.trim_end_matches(":53").trim_matches(['[', ']'])))
            .collect();
        let router = crate::testing::router(state.clone(), crate::Door::Api);
        for list in [
            plain.entries().iter().map(|e| format!("{e:?}")).collect(),
            bare,
        ] {
            let list: Vec<String> = list;
            replace_server(&manager, &format!("forwarders = [{}]\n", list.join(", ")));
            let (_, _, body) = get(&router, Some(&token)).await;
            assert_eq!(in_use(&body, "quad9-secure"), ["udp"], "{list:?}");
        }
    }

    /// The `to` of a `[[forward]]` puts a transport in use, and so does a list of two transports
    /// in `forwarders` and another in a forward. Break: read `forwarders` alone.
    #[tokio::test]
    async fn the_to_of_a_forward_is_in_use() {
        let (_dir, state, manager, token) = crate::testing::served();
        let tls = toml_list("cloudflare", Transport::Tls);
        let https = toml_list("quad9-secure", Transport::Https);
        replace_server(
            &manager,
            &format!("forwarders = {https}\n\n[[forward]]\nsuffix = \"home.lan\"\nto = {tls}\n"),
        );
        let router = crate::testing::router(state, crate::Door::Api);
        let (_, _, body) = get(&router, Some(&token)).await;
        assert_eq!(in_use(&body, "cloudflare"), ["tls"]);
        assert_eq!(in_use(&body, "quad9-secure"), ["https"]);
    }

    /// The `h3://` entry of a profile puts `h3` in use, apart from the `https://` entry of the same
    /// name, and the `https://` entry does not put `h3` in use. Break: read an `h3://` entry as
    /// `https`.
    #[tokio::test]
    async fn an_h3_entry_is_in_use_apart_from_the_https_entry() {
        let (_dir, state, manager, token) = crate::testing::served();
        let h3 = toml_list("cloudflare", Transport::Http3);
        let https = toml_list("cloudflare", Transport::Https);
        assert_ne!(h3, https);
        let router = crate::testing::router(state, crate::Door::Api);
        replace_server(&manager, &format!("forwarders = {h3}\n"));
        let (_, _, body) = get(&router, Some(&token)).await;
        assert_eq!(in_use(&body, "cloudflare"), ["h3"]);
        replace_server(&manager, &format!("forwarders = {https}\n"));
        let (_, _, body) = get(&router, Some(&token)).await;
        assert_eq!(in_use(&body, "cloudflare"), ["https"]);
        replace_server(
            &manager,
            &format!("forwarders = {https}\n\n[[forward]]\nsuffix = \"home.lan\"\nto = {h3}\n"),
        );
        let (_, _, body) = get(&router, Some(&token)).await;
        assert_eq!(in_use(&body, "cloudflare"), ["https", "h3"]);
    }

    /// A part of a list is not in use, and the entries of one transport spread over two lists are
    /// not in use. Break: count one entry as the transport.
    #[tokio::test]
    async fn a_part_of_a_list_is_not_in_use() {
        let (_dir, state, manager, token) = crate::testing::served();
        let profile = FORWARDERS.iter().find(|p| p.id() == "cloudflare").unwrap();
        let plain = profile.entries()[0].entries();
        assert!(plain.len() >= 2);
        // One half in `forwarders`, the other half in a forward.
        let (first, second) = plain.split_at(1);
        let list = |part: &[&str]| {
            let quoted: Vec<String> = part.iter().map(|e| format!("{e:?}")).collect();
            format!("[{}]", quoted.join(", "))
        };
        replace_server(
            &manager,
            &format!(
                "forwarders = {}\n\n[[forward]]\nsuffix = \"home.lan\"\nto = {}\n",
                list(first),
                list(second)
            ),
        );
        let router = crate::testing::router(state, crate::Door::Api);
        let (_, _, body) = get(&router, Some(&token)).await;
        assert!(in_use(&body, "cloudflare").is_empty());
    }

    /// With one list that holds every entry of the table, each profile has every transport in
    /// use, and the whole answer stays under 64 KiB. Break: drop `in_use` of the last transport.
    #[test]
    fn the_largest_answer_is_under_sixty_four_kib() {
        let everything: Vec<Destination> = FORWARDERS
            .iter()
            .flat_map(|profile| profile.entries())
            .flat_map(|offered| offered.entries())
            .map(|entry| Destination::of(&Forwarder::parse(entry).unwrap()))
            .collect();
        let lists = [everything];
        let answer: Vec<ForwarderCatalogEntry> = FORWARDERS
            .iter()
            .map(|profile| entry_of(profile, &lists, &settings::Node::default()))
            .collect();
        for (shown, profile) in answer.iter().zip(FORWARDERS) {
            let all: Vec<ForwarderTransport> = profile
                .entries()
                .iter()
                .map(|offered| offered.transport().into())
                .collect();
            assert_eq!(shown.in_use, all, "{}", profile.id());
        }
        let length = serde_json::to_vec(&answer).unwrap().len();
        assert!(length < 64 * 1024, "{length} bytes");
    }

    /// A viewer reads it, and a caller with no credential does not.
    #[tokio::test]
    async fn a_viewer_reads_it_and_a_stranger_does_not() {
        let (_dir, state, _manager, token) = crate::testing::served_as(Role::Viewer);
        let router = crate::testing::router(state, crate::Door::Api);
        assert_eq!(get(&router, Some(&token)).await.0, StatusCode::OK);
        assert_eq!(get(&router, None).await.0, StatusCode::UNAUTHORIZED);
    }

    /// The word of the socket is not a credential for this route.
    #[tokio::test]
    async fn the_socket_alone_does_not_read_it() {
        let (_dir, state, _manager, _token) = crate::testing::served();
        let router = crate::testing::router(state, crate::Door::Socket);
        let mut request = Request::builder().uri(PATH).body(Body::empty()).unwrap();
        request.extensions_mut().insert(crate::Local {
            uid: 998,
            pid: None,
        });
        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    /// The example of the document is the first profile, with its `in_use`. Break: change a word
    /// of the example.
    #[test]
    fn the_example_is_the_first_profile() {
        let document =
            serde_json::to_value(<crate::routes::ApiDoc as utoipa::OpenApi>::openapi()).unwrap();
        let mut example = document["paths"][PATH]["get"]["responses"]["200"]["content"]
            ["application/json"]["example"][0]
            .clone();
        assert_eq!(example["in_use"], serde_json::json!(["tls"]));
        example["in_use"] = serde_json::json!([]);
        assert_eq!(
            example,
            serde_json::to_value(entry_of(&FORWARDERS[0], &[], &settings::Node::default()))
                .unwrap()
        );
    }

    /// Every word of the four enums, written out by hand. Break: swap two arms of a `From`.
    #[test]
    fn every_word_is_the_one_written_here() {
        let word = |value: &dyn erased::Word| value.word();
        for (filter, expected) in [
            (Filter::Malware, "malware"),
            (Filter::Adult, "adult"),
            (Filter::Ads, "ads"),
        ] {
            assert_eq!(word(&ForwarderFilter::from(filter)), expected);
        }
        for (stated, expected) in [
            (Stated::Yes, "yes"),
            (Stated::No, "no"),
            (Stated::Unknown, "unknown"),
        ] {
            assert_eq!(word(&ForwarderStated::from(stated)), expected);
        }
        for transport in [
            Transport::Udp,
            Transport::Tcp,
            Transport::Tls,
            Transport::Https,
            Transport::Quic,
            Transport::Http3,
        ] {
            assert_eq!(
                word(&ForwarderTransport::from(transport)),
                transport.label()
            );
        }
    }

    /// `usable_transport` on an HTTP proxy: one entry that a save refuses (a name with no addresses,
    /// which only SOCKS5 takes) makes the transport not usable, and so does an empty list.
    /// Break: `any` in place of `all`, or drop the `is_empty` guard.
    #[test]
    fn a_transport_is_usable_only_where_every_entry_is_taken_and_there_is_one() {
        let raw: settings::raw::Node = toml::from_str(HTTP_PROXY).unwrap();
        let node = settings::node::Node::validate(raw, std::path::Path::new("node.toml")).unwrap();
        let taken = "tls://dns.example (192.0.2.1)";
        let refused = "tls://dns.other";
        assert!(settings::entry_usable(&node, taken));
        assert!(!settings::entry_usable(&node, refused));
        assert!(usable_transport(&[taken], &node));
        assert!(!usable_transport(&[taken, refused], &node));
        assert!(!usable_transport(&[refused, taken], &node));
        assert!(!usable_transport(&[], &node));
    }

    /// `submit` of `content` for `path`, whose refusal is the answer.
    fn try_replace(
        manager: &config::ConfigManager,
        path: &str,
        content: &str,
    ) -> Result<(), config::CommandError> {
        manager
            .submit(
                config::Command {
                    id: config::CommandId::new(format!(
                        "write-{path}-{}",
                        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    ))
                    .unwrap(),
                    origin: tadoru_core::ChangeOrigin::Filesystem,
                    authority: tadoru_core::rights::Authority::Server,
                    acting: tadoru_core::Acting::server(),
                    revision: None,
                    payload: config::Payload::ReplaceFile {
                        path: PathBuf::from(path),
                        content: content.to_owned(),
                    },
                },
                UnixSeconds::new(200),
            )
            .map(|_| ())
    }

    /// The words of `usable` of one profile.
    fn usable(body: &serde_json::Value, id: &str) -> Vec<String> {
        entry(body, id)["usable"]
            .as_array()
            .unwrap()
            .iter()
            .map(|word| word.as_str().unwrap().to_owned())
            .collect()
    }

    /// The transports that a profile offers, in the order of its entries.
    fn offered(profile: &ForwarderProfile) -> Vec<&'static str> {
        profile
            .entries()
            .iter()
            .map(|one| one.transport().label())
            .collect()
    }

    const HTTP_PROXY: &str =
        "outbound_proxy = \"http://127.0.0.1:3128\"\noutbound_proxy_for = [\"forwarders\"]\n";

    /// With no proxy, every transport of every profile is usable, in the order of `entries`.
    /// Break: start `usable` from nothing, or drop the filter that keeps the usable ones.
    #[tokio::test]
    async fn with_no_proxy_every_transport_is_usable() {
        let (_dir, state, _manager, token) = crate::testing::served();
        let router = crate::testing::router(state, crate::Door::Api);
        let (_, _, body) = get(&router, Some(&token)).await;
        for profile in FORWARDERS {
            assert_eq!(
                usable(&body, profile.id()),
                offered(profile),
                "{}",
                profile.id()
            );
        }
    }

    /// With an HTTP proxy for the forwarders, `h3` is not usable, because a proxy carries TCP
    /// alone, and `udp`, `tcp`, `tls` and `https` are, for every profile that offers them: the
    /// resolver sends a plain entry over TCP through a proxy, and a save takes it. Break: read `Routes::direct()` in place of
    /// the routes of the node of the snapshot.
    #[tokio::test]
    async fn an_http_proxy_takes_away_the_udp_only_transports() {
        let (_dir, state, manager, token) = crate::testing::served();
        try_replace(&manager, "node.toml", HTTP_PROXY).unwrap();
        let router = crate::testing::router(state, crate::Door::Api);
        let (_, _, body) = get(&router, Some(&token)).await;
        let mut seen = std::collections::BTreeSet::new();
        for profile in FORWARDERS {
            let expected: Vec<&str> = offered(profile)
                .into_iter()
                .filter(|word| !matches!(*word, "h3" | "quic"))
                .collect();
            seen.extend(expected.iter().copied());
            assert_eq!(usable(&body, profile.id()), expected, "{}", profile.id());
        }
        // The profiles offer some of the transports that stay, so the list is not empty by chance.
        assert!(
            ["udp", "tls", "https"]
                .iter()
                .all(|word| seen.contains(word)),
            "{seen:?}"
        );
        assert!(
            FORWARDERS
                .iter()
                .any(|profile| offered(profile).contains(&"h3")),
            "no profile offers h3"
        );
    }

    /// A bypass that holds the addresses of one profile gives that profile a direct route, so its
    /// `h3` is usable, and the addresses of another service do not give it one. Break: read the
    /// routes of `Node::default()` in `read_forwarder_catalog`.
    #[tokio::test]
    async fn a_bypass_of_the_addresses_of_one_profile_gives_it_a_direct_route() {
        let (_dir, state, manager, token) = crate::testing::served();
        let addresses = [
            "1.1.1.1/32",
            "1.0.0.1/32",
            "2606:4700:4700::1111/128",
            "2606:4700:4700::1001/128",
        ];
        let quoted: Vec<String> = addresses.iter().map(|a| format!("{a:?}")).collect();
        try_replace(
            &manager,
            "node.toml",
            &format!(
                "{HTTP_PROXY}outbound_proxy_bypass = [{}]\n",
                quoted.join(", ")
            ),
        )
        .unwrap();
        let router = crate::testing::router(state, crate::Door::Api);
        let (_, _, body) = get(&router, Some(&token)).await;
        let cloudflare = FORWARDERS.iter().find(|p| p.id() == "cloudflare").unwrap();
        assert_eq!(usable(&body, "cloudflare"), offered(cloudflare));
        // The addresses of another service give no direct route to this one.
        try_replace(
            &manager,
            "node.toml",
            &format!("{HTTP_PROXY}outbound_proxy_bypass = [\"9.9.9.9/32\"]\n"),
        )
        .unwrap();
        let (_, _, body) = get(&router, Some(&token)).await;
        assert!(!usable(&body, "cloudflare").iter().any(|word| word == "h3"));
    }

    /// For each profile, a save of the entries of a transport that `usable` lists under the proxy
    /// `setting` passes, and a save of one that it does not list is refused. `refuses` says whether
    /// the setting refuses any. Break: let `usable` read another rule than the save, such as a rule
    /// that refuses `https`.
    async fn a_save_agrees_with_usable(setting: &str, refuses: bool) {
        let (_dir, state, manager, token) = crate::testing::served();
        let router = crate::testing::router(state, crate::Door::Api);
        // A server with the default forwarders, so the node can change under it.
        try_replace(&manager, "server.toml", "").unwrap();
        try_replace(&manager, "node.toml", setting).unwrap();
        let (_, _, body) = get(&router, Some(&token)).await;
        let mut refused = 0;
        for profile in FORWARDERS {
            let usable = usable(&body, profile.id());
            for one in profile.entries() {
                let list: Vec<String> = one.entries().iter().map(|e| format!("{e:?}")).collect();
                let saved = try_replace(
                    &manager,
                    "server.toml",
                    &format!("forwarders = [{}]\n", list.join(", ")),
                );
                let word = one.transport().label();
                assert_eq!(
                    saved.is_ok(),
                    usable.iter().any(|u| u == word),
                    "{} {word} on {setting:?}: {saved:?}",
                    profile.id()
                );
                refused += usize::from(saved.is_err());
            }
        }
        assert_eq!(refused > 0, refuses, "{refused} on {setting:?}");
    }

    #[tokio::test]
    async fn a_save_agrees_with_usable_with_no_proxy() {
        a_save_agrees_with_usable("", false).await;
    }

    #[tokio::test]
    async fn a_save_agrees_with_usable_on_an_http_proxy() {
        a_save_agrees_with_usable(HTTP_PROXY, true).await;
    }

    #[tokio::test]
    async fn a_save_agrees_with_usable_on_a_socks_proxy() {
        let setting =
            "outbound_proxy = \"socks5://127.0.0.1:9050\"\noutbound_proxy_for = [\"forwarders\"]\n";
        a_save_agrees_with_usable(setting, true).await;
    }

    #[tokio::test]
    async fn a_save_agrees_with_usable_past_a_bypass_of_a_socks_proxy() {
        let setting = "outbound_proxy = \"socks5://127.0.0.1:9050\"\noutbound_proxy_for = [\"forwarders\"]\noutbound_proxy_bypass = [\"1.1.1.1/32\", \"1.0.0.1/32\", \"2606:4700:4700::1111/128\", \"2606:4700:4700::1001/128\"]\n";
        a_save_agrees_with_usable(setting, false).await;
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
}
