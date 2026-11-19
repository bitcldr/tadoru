//! The entry of a certificate in the health report, as `GET /api/health` answers it.

/// The `certificates` list of a GET of `/api/health` on the socket door, where the binary
/// published `reports`.
async fn certificates_of(reports: Vec<tadoru_core::CertificateReport>) -> serde_json::Value {
    let (_dir, state, _manager, _viewer) = crate::testing::served_as(tadoru_core::Role::Viewer);
    let state = crate::ApiState {
        certificates: Some(std::sync::Arc::new(arc_swap::ArcSwap::from_pointee(
            reports,
        ))),
        ..state
    };
    let router = crate::testing::router(state, crate::Door::Socket);
    let request = axum::http::Request::builder()
        .uri("/api/health")
        .body(axum::body::Body::empty())
        .unwrap();
    let (status, _, body) = crate::zones::tests::call(&router, request).await;
    assert_eq!(status, axum::http::StatusCode::OK, "{body}");
    let health: serde_json::Value = serde_json::from_str(&body).unwrap();
    health["certificates"].clone()
}

/// A slot of a PKCS #12 file that waits for its first read answers `waiting_for_files`, and
/// `reload_failed` with the refusal once a read was refused. Neither has an expiry, and neither
/// is a state of ACME (PS-Y-003).
/// Break: give a report of files with no validity the states of ACME in `CertificateReport::state`.
#[tokio::test]
async fn a_files_slot_that_waits_answers_the_states_of_files() {
    let waiting = tadoru_core::CertificateReport {
        origin: tadoru_core::CertificateOrigin::Files,
        file: std::path::PathBuf::from("/etc/tadoru/dns.p12"),
        validity: None,
        problem: None,
        fingerprints: None,
    };
    assert_eq!(
        certificates_of(vec![waiting.clone()]).await,
        serde_json::json!([{
            "ok": false,
            "state": "waiting_for_files",
            "file": "/etc/tadoru/dns.p12",
        }])
    );
    let refused = tadoru_core::CertificateReport {
        problem: Some(String::from("the key is not the key of its leaf")),
        ..waiting
    };
    assert_eq!(
        certificates_of(vec![refused]).await,
        serde_json::json!([{
            "ok": false,
            "state": "reload_failed",
            "file": "/etc/tadoru/dns.p12",
            "problem": "the key is not the key of its leaf",
        }])
    );
}
