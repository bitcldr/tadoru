//! The path of an answer in a row of `GET /api/queries`.
//!
//! The column holds the path as JSON text, which `pipeline` writes from the path that `resolver`
//! records. This reads it back into the types of the schema, so a caller reads an object rather
//! than a string to parse again. Text that does not read is left out, as `chain` is.

use serde::{Deserialize, Serialize};

/// The exchanges that forwarding or recursion had with a server for one query, in the order they
/// started.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct QueryPath {
    /// One exchange with one server each. A second query inside one exchange, such as a datagram
    /// asked again over TCP because it was cut short, shows as `queries` 2 and not as a second
    /// step.
    pub steps: Vec<QueryStep>,
    /// How many steps the server counted and did not keep: past 64 steps for one query, or past
    /// the 8192 bytes that the column holds. The steps kept are the first ones.
    pub left_out: u32,
}

/// One exchange with one server.
#[derive(Debug, Serialize, Deserialize, utoipa::ToSchema)]
pub struct QueryStep {
    /// The address and port of the server, such as `192.0.2.1:53` or `[2001:db8::1]:853`, or its
    /// name and port, such as `dns.example:853`, for a forwarder with no addresses that a SOCKS5
    /// proxy reaches by its name.
    pub server: String,
    /// The transport of the last query of the exchange.
    pub protocol: QueryStepProtocol,
    /// The zone that the walk asked, such as `com.`. Absent in the forwarding mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    /// The name that went out. Where the walk shortens names to hide the rest (QNAME
    /// minimisation), it is the shorter name.
    pub name: String,
    /// The record type asked, as its number.
    pub qtype: u16,
    /// What the reply was: `answer`, `referral`, `nodata`, `nxdomain`, `unusable` for a reply the
    /// server refused to use, `timeout`, `failed` for a connection that failed, `lost` for the half
    /// of a hedge that the walk did not read, or the name of another response code, such as
    /// `SERVFAIL`.
    pub answer: String,
    /// The queries that this exchange sent.
    pub queries: u32,
    /// How long the exchange took, in microseconds.
    pub elapsed_us: u64,
    /// Why the server asked.
    #[serde(rename = "for")]
    pub purpose: QueryStepPurpose,
}

/// The transport of a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum QueryStepProtocol {
    Udp,
    Tcp,
    Tls,
    Https,
    Quic,
    /// DNS over HTTPS on HTTP/3, an `h3://` forwarder.
    H3,
}

/// Why the server asked: `answer` for the question of the query, `lookup` for the address of a
/// name server, `chain` for a question of the chain of trust, `probe` for the server's own check
/// of an upstream at rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum QueryStepPurpose {
    Answer,
    Lookup,
    Chain,
    Probe,
}

// The map of the rows of the old store, which the shape tests compare with the bodies of the
// log of segments.
#[cfg(test)]
/// The path that the column holds, or `None` where the text does not read: a word that this build
/// does not know, from a newer build, or text that nothing this server writes produces. A row with
/// no path beats a row that nobody can read, as for `chain`.
pub(super) fn path_of(text: &str) -> Option<QueryPath> {
    serde_json::from_str(text).ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    /// A path of one step, with each word of `protocol` and of `for`.
    fn text(protocol: &str, purpose: &str) -> String {
        format!(
            r#"{{"steps":[{{"server":"192.0.2.1:53","protocol":"{protocol}","zone":"com.",
                "name":"example.com.","qtype":2,"answer":"referral","queries":1,
                "elapsed_us":11873,"for":"{purpose}"}}],"left_out":3}}"#
        )
    }

    /// Each word that `pipeline` writes reads, and the path answers as it was written, with
    /// `for` under its own name. Break: drop the rename of `purpose`, and nothing reads.
    #[test]
    fn every_word_reads_and_answers_as_written() {
        for protocol in ["udp", "tcp", "tls", "https", "quic", "h3"] {
            for purpose in ["answer", "lookup", "chain", "probe"] {
                let written = text(protocol, purpose);
                let path = path_of(&written).expect(&written);
                assert_eq!(path.left_out, 3);
                assert_eq!(path.steps[0].zone.as_deref(), Some("com."));
                let answered = serde_json::to_value(&path).unwrap();
                let expected: serde_json::Value = serde_json::from_str(&written).unwrap();
                assert_eq!(answered, expected);
            }
        }
    }

    /// A step of the forwarding mode has no zone, and answers with none rather than `null`.
    /// Break: drop the `skip_serializing_if` of `zone`, and it answers `null`.
    #[test]
    fn a_step_with_no_zone_answers_none() {
        let written = r#"{"steps":[{"server":"[2001:db8::1]:853","protocol":"tls",
            "name":"example.com.","qtype":1,"answer":"SERVFAIL","queries":1,"elapsed_us":5,
            "for":"answer"}],"left_out":0}"#;
        let path = path_of(written).unwrap();
        assert_eq!(path.steps[0].zone, None);
        let answered = serde_json::to_value(&path).unwrap();
        assert!(answered["steps"][0].get("zone").is_none(), "{answered}");
    }

    /// The document names the path of a row, with `for` under its own name, and the words of
    /// `protocol` and `for` as enums, so a console generates its types from them. Break: leave
    /// `QueryStepPurpose` out of the components, and its reference has nothing to point at.
    #[test]
    fn the_document_names_the_path_and_its_words() {
        use utoipa::OpenApi as _;
        let document = serde_json::to_value(super::super::ApiDoc::openapi()).unwrap();
        let schemas = &document["components"]["schemas"];
        let path = &schemas["Query"]["properties"]["path"];
        assert!(
            path["oneOf"]
                .as_array()
                .unwrap()
                .iter()
                .any(|one| one["$ref"] == "#/components/schemas/QueryPath"),
            "{path}"
        );
        let step = &schemas["QueryStep"];
        assert_eq!(
            step["properties"]["for"]["$ref"], "#/components/schemas/QueryStepPurpose",
            "{step}"
        );
        assert!(
            !step["required"]
                .as_array()
                .unwrap()
                .contains(&"zone".into()),
            "{step}"
        );
        assert_eq!(
            schemas["QueryStepProtocol"]["enum"],
            serde_json::json!(["udp", "tcp", "tls", "https", "quic", "h3"])
        );
        assert_eq!(
            schemas["QueryStepPurpose"]["enum"],
            serde_json::json!(["answer", "lookup", "chain", "probe"])
        );
    }

    /// Text that does not read is absent, and not an error: garbage, a cut text, a word that this
    /// build does not know, and a list in place of the object. Break: parse into a
    /// `serde_json::Value`, and the unknown word reads.
    #[test]
    fn text_that_does_not_read_is_absent() {
        let whole = text("udp", "answer");
        for written in [
            String::from("not json"),
            whole[..whole.len() / 2].to_owned(),
            text("carrier-pigeon", "answer"),
            text("udp", "curiosity"),
            String::from(r#"["192.0.2.1:53"]"#),
            String::from(r#"{"steps":[]}"#),
        ] {
            assert!(path_of(&written).is_none(), "{written}");
        }
    }
}
