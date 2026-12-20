//! The row of a secondary whose primaries are encrypted: each primary in its written form, from
//! the snapshot of the request, also where the read of the settings found no free place. So a
//! client that sends the list back makes the same zone, never a plain one at port 853.

use super::*;

/// The `zone.toml` of `copy.test` with two encrypted primaries.
const ENCRYPTED_META: &str = "name = \"copy.test\"\nkind = \"secondary\"\n\
     primaries = [\"tls://ns1.copy.test (192.0.2.53)\", \"quic://192.0.2.54:8853\"]\n";

/// The primaries of the row of `copy-test` that `served` answers.
async fn primaries_of(served: &Served) -> Value {
    let (status, _, text) = call(&served.router(), get("/api/zones/copy-test")).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let row: Value = serde_json::from_str(&text).unwrap();
    row["secondary"]["primaries"].clone()
}

/// The row lists each encrypted primary as it is written, with the settings read, and with the
/// read refused because no place is free. A plain zone lists its addresses in both cases. Breaks:
/// the row takes the transport from the settings alone; the row shows the addresses.
#[tokio::test]
async fn the_row_keeps_the_transport_of_each_primary() {
    let written = json!(["tls://ns1.copy.test (192.0.2.53)", "quic://192.0.2.54:8853"]);
    let served = served_with(Role::Viewer, &[("copy-test", ENCRYPTED_META)]);
    assert_eq!(primaries_of(&served).await, written);
    // Every place of a read of the settings taken, so the read gives up at once.
    let places = served.state.looking.available_permits();
    let held = Arc::clone(&served.state.looking)
        .try_acquire_many_owned(u32::try_from(places).unwrap())
        .unwrap();
    assert_eq!(primaries_of(&served).await, written);
    drop(held);
    let plain = served_with(Role::Viewer, &[("copy-test", PLAIN_META)]);
    assert_eq!(primaries_of(&plain).await, json!(["192.0.2.53:53"]));
    let places = plain.state.looking.available_permits();
    let held = Arc::clone(&plain.state.looking)
        .try_acquire_many_owned(u32::try_from(places).unwrap())
        .unwrap();
    assert_eq!(primaries_of(&plain).await, json!(["192.0.2.53:53"]));
    drop(held);
}
