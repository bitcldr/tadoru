//! The read of the local root through the API of a server of the test: `GET /api/zones/{id}` over
//! the socket, with the end of the refresh that the binary makes and the look of the slot that
//! `Refresh::of` attaches. And the look of the slot itself.

use super::*;

impl Rig {
    /// The state of an API over the manager, the live state and the end of the refresh of this
    /// server, with an auth store of its own and nothing else behind it.
    fn api_state(&self) -> api::ApiState {
        let auth = state::testing::auth_store(&self.roots().state.path).unwrap();
        api::ApiState {
            config: Arc::clone(&self.manager),
            live: Arc::clone(&self.live),
            auth: Arc::new(auth),
            seal_key: None,
            attempts: Arc::default(),
            auth_reads: Arc::default(),
            waits: api::Waits::SERVER,
            writing: Arc::new(tokio::sync::Semaphore::new(api::WRITING_AT_ONCE)),
            checking: Arc::new(tokio::sync::Semaphore::new(api::CHECKING_AT_ONCE)),
            looking: Arc::new(tokio::sync::Semaphore::new(api::LOOKING_AT_ONCE)),
            signing_reads: Arc::new(tokio::sync::Semaphore::new(api::SIGNING_READS_AT_ONCE)),
            hashing: Arc::new(tokio::sync::Semaphore::new(api::HASHING_AT_ONCE)),
            comparing: api::difference::places(),
            narrowing: api::difference::places(),
            scanning: Arc::new(tokio::sync::Semaphore::new(api::SCANNING_AT_ONCE)),
            bodies: Arc::default(),
            queries: None,
            blocking: None,
            switch: Arc::new(arc_swap::ArcSwap::from_pointee(tadoru_core::Switch::On)),
            cache: None,
            upstreams: None,
            search: None,
            dns_client: None,
            signatures: None,
            clock: Some(Arc::clone(&self.gate)),
            zone_clock: None,
            expiry: None,
            signing: None,
            signing_looks: None,
            lifted: Arc::default(),
            anchors: None,
            debug_report: None,
            certificates: None,
            discovery: None,
            secrets: None,
            tsig_keys: None,
            sign_in: None,
            listener_devices: None,
            node_secrets: None,
            transfer_identity: None,
            tsig_control: None,
            stubs_in_force: api::Published::default(),
            stub_refresh: None,
            secondary_refresh: self.copies.clone(),
            anames: api::Published::default(),
            info: None,
            serving: None,
            logs: None,
        }
    }

    /// `GET /api/zones/root` over the socket of an API served for this read, as the uid of the
    /// test, which is the server's own uid: its object `local_root`.
    pub(super) async fn local_root_read(&self) -> serde_json::Value {
        use http_body_util::BodyExt as _;
        let dir = tempfile::tempdir().unwrap();
        let runtime_dir = dir.path().join("run");
        std::fs::create_dir(&runtime_dir).unwrap();
        std::fs::set_permissions(
            &runtime_dir,
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        let socket = runtime_dir.join(api::SOCKET);
        let state = self.api_state();
        let served_dir = runtime_dir.clone();
        let serving = tokio::spawn(async move { api::serve(&served_dir, state).await });
        let bound = Duration::from_secs(10);
        let read = tokio::time::timeout(bound, async {
            while !socket.exists() {
                assert!(
                    !serving.is_finished(),
                    "the socket of the API did not serve"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            let stream = tokio::net::UnixStream::connect(&socket).await.unwrap();
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
                    .await
                    .unwrap();
            tokio::spawn(connection);
            let request = hyper::Request::builder()
                .uri("/api/zones/root")
                .header("host", "localhost")
                .body(http_body_util::Empty::<hyper::body::Bytes>::new())
                .unwrap();
            let answer = sender.send_request(request).await.unwrap();
            let status = answer.status().as_u16();
            let bytes = answer.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(status, 200, "{bytes:?}");
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()
        })
        .await
        .expect("an answer within the bound");
        serving.abort();
        read["local_root"].clone()
    }

    /// Wait until the read of the local root says `reason`, at most `most` of real time, and give
    /// the last read.
    pub(super) async fn until_read(
        &self,
        most: Duration,
        reason: Option<&str>,
    ) -> serde_json::Value {
        let end = std::time::Instant::now() + most;
        loop {
            let read = self.local_root_read().await;
            let said = read.get("reason").and_then(serde_json::Value::as_str);
            if said == reason || std::time::Instant::now() >= end {
                return read;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

/// The look of the slot of the binary is a timed look: a slot with no copy, looked at once at
/// `t1`, says it is out of use since `t1`, and a second look keeps `t1` and counts the time since
/// it. A look under another token of the use starts the count again, and a look off or idle counts
/// nothing. Each reason of the slot has the word of the read. Breaks: `SlotLook` that asks the
/// pure report, which counts no time; the token of the use not passed to the slot.
#[test]
fn the_look_of_the_slot_counts_the_time_out_of_use() {
    use api::LocalRootLook as _;
    let slot = resolver::LocalRoot::new();
    let anchors = Arc::new(resolver::Anchors::new(resolver::TrustAnchors::built_in(
        SystemTime::now(),
    )));
    let look = crate::local_root::SlotLook::new(Arc::clone(&slot), anchors, trusted());
    let t1 = SystemTime::now();
    let first = look.look(t1, Some(1));
    assert_eq!(first.unused, Some(api::LocalRootReason::Unloaded));
    assert_eq!(first.out_of_use.map(|out| out.since), Some(t1));
    std::thread::sleep(Duration::from_millis(20));
    let second = look.look(t1 + Duration::from_secs(1), Some(1));
    let out = second.out_of_use.unwrap();
    assert_eq!(out.since, t1);
    assert!(out.lasted >= Duration::from_millis(20), "{out:?}");
    // The root turned off and on again moves the token of the use, with no look between, as a
    // closed queue leaves it: the count starts again at the next look.
    let t2 = t1 + Duration::from_secs(3_600);
    let again = look.look(t2, Some(3)).out_of_use.unwrap();
    assert_eq!(again.since, t2);
    // Off or idle counts nothing.
    assert_eq!(look.look(t2, None).out_of_use, None);
    for (unused, word) in [
        (Unused::Off, "off"),
        (Unused::Forwarding, "forwarding"),
        (Unused::NotValidating, "not-validating"),
        (Unused::Unloaded, "unloaded"),
        (Unused::Expired, "expired"),
        (Unused::Withdrawn, "withdrawn"),
        (Unused::NoAnchor, "no-anchor"),
        (Unused::Clock, "clock"),
    ] {
        assert_eq!(unused.label(), word);
        let reason = crate::local_root::reason_of(unused);
        assert_eq!(serde_json::to_value(reason).unwrap(), word);
    }
}
