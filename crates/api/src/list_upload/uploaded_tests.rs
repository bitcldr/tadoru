//! `uploaded` on the rows of the sources (`11-console-parity/02-allow-and-block-lists.md`,
//! "`uploaded`", review AB-A-002).

#![allow(clippy::unwrap_used, clippy::expect_used)]

use axum::http::StatusCode;

use super::testing::{call, get, server};

/// `uploaded` is true where the source reads `blocklists/<id>.txt`, written by hand or with `./`,
/// and false for a URL, for another path, and for the place of another id.
#[tokio::test]
async fn uploaded_names_the_place_of_an_upload_whoever_wrote_the_source() {
    let text = "[[source]]\nid = \"web\"\nurl = \"https://lists.example/web.txt\"\n\n\
                [[source]]\nid = \"elsewhere\"\npath = \"lists/elsewhere.txt\"\n\n\
                [[source]]\nid = \"mine\"\npath = \"blocklists/mine.txt\"\n\n\
                [[source]]\nid = \"dotted\"\npath = \"./blocklists/dotted.txt\"\n\n\
                [[source]]\nid = \"borrowed\"\npath = \"blocklists/mine.txt\"\n";
    let server = server(text, &[]);
    let (status, rows) = call(&server.router, get("/api/blocking/sources")).await;
    assert_eq!(status, StatusCode::OK, "{rows}");
    let uploaded: Vec<(String, bool)> = rows
        .as_array()
        .unwrap()
        .iter()
        .map(|row| {
            (
                row["id"].as_str().unwrap().to_owned(),
                row["uploaded"].as_bool().unwrap(),
            )
        })
        .collect();
    let expected = [
        ("web", false),
        ("elsewhere", false),
        ("mine", true),
        ("dotted", true),
        ("borrowed", false),
    ];
    assert_eq!(
        uploaded,
        expected
            .iter()
            .map(|(id, flag)| (String::from(*id), *flag))
            .collect::<Vec<_>>()
    );
}

/// The `report` of a refresh of every source carries it too, through the same `report_of`.
#[tokio::test]
async fn the_report_of_a_refresh_of_every_source_carries_uploaded() {
    let server = server(
        "[[source]]\nid = \"mine\"\npath = \"blocklists/mine.txt\"\n",
        &[("blocklists/mine.txt", "a.example\n")],
    );
    let request = axum::http::Request::builder()
        .method("POST")
        .uri("/api/blocking/refresh")
        .header("authorization", format!("Bearer {}", crate::testing::TOKEN))
        .body(axum::body::Body::empty())
        .unwrap();
    let (status, body) = call(&server.router, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["sources"][0]["report"]["uploaded"], true, "{body}");
}
