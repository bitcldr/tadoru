//! The size of the future that the transport spawns for each query of a stream.

#![allow(clippy::unwrap_used)]

use super::*;

/// The bytes that the future of one query of a stream may take. It holds the future of
/// `handle_stream` (3,392 bytes with the signer of a signed answer), the future that streams a zone
/// transfer, the state of the answer and the facts of a TLS session, and measures 3,744. The budget
/// was the measure of 3,664 with a margin of about 7 percent, and keeps 5 percent over the measure
/// now.
const QUERY_FUTURE_BUDGET: usize = 3_936;

/// Each query of a connection spawns this future, so its size is reserved for each query in
/// flight.
#[tokio::test]
async fn the_future_of_a_query_of_a_stream_stays_within_its_budget() {
    let client = pipeline::PeerAddress::new(SocketAddr::from(([192, 168, 0, 1], 53535))).unwrap();
    let closing = Arc::new(tokio::sync::Notify::new());
    let gate = Arc::new(pipeline::ConnectionGate::default());
    let streams = Arc::new(transfer::Streams::new(
        Arc::clone(&gate),
        Arc::clone(&closing),
        Duration::from_secs(1),
    ));
    let (responses, _pending) = mpsc::channel::<Outgoing>(1);
    let slot = responses.reserve_owned().await.unwrap();
    let task = answer_query(QueryTask {
        service: DnsService::new(),
        closing,
        gate,
        streams,
        relayed: Relayed::default(),
        client,
        arrived_on: SocketAddr::from(([192, 0, 2, 53], 53)),
        transport: Transport::Tcp,
        max_udp_payload: 1232,
        transfers: Transfers::Streamed,
        session: None,
        query: vec![0; 12],
        slot,
    });
    let size = std::mem::size_of_val(&task);
    println!("future of a query of a stream: {size} bytes, budget {QUERY_FUTURE_BUDGET}");
    assert!(
        size <= QUERY_FUTURE_BUDGET,
        "the future of a query of a stream is {size} bytes, over its budget of \
         {QUERY_FUTURE_BUDGET}: a large value now lives across an await of the task of every \
         query"
    );
}
