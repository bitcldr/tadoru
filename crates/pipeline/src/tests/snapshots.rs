use super::*;

fn upstream_at(port: u16) -> Upstream {
    Upstream::udp([SocketAddr::from(([192, 0, 2, 1], port))])
}

fn forwarding_to(upstream: Upstream) -> Settings {
    Settings {
        forwarding: Forwarding::to(vec![upstream]),
        ..settings()
    }
}

/// The same settings give the same bytes, and each setting the identity holds changes them.
#[test]
fn the_identity_is_the_settings_an_answer_depends_on() {
    let one = identity::AnswerIdentity::of(&forwarding_to(upstream_at(53)));
    let again = identity::AnswerIdentity::of(&forwarding_to(upstream_at(53)));
    assert_eq!(one.to_bytes(), again.to_bytes());
    let other = identity::AnswerIdentity::of(&forwarding_to(upstream_at(54)));
    assert_ne!(one.to_bytes(), other.to_bytes(), "another upstream");
    let sending = identity::AnswerIdentity::of(&Settings {
        subnets: tadoru_core::SubnetPolicy::new(
            Some(tadoru_core::SendBits { v4: 24, v6: 56 }),
            false,
            Vec::new(),
        ),
        ..forwarding_to(upstream_at(53))
    });
    assert_ne!(one.to_bytes(), sending.to_bytes(), "a subnet goes out");
    let later = identity::AnswerIdentity::of(&Settings {
        deadline: Duration::from_secs(9),
        failure_ttl: Ttl::new(5).unwrap(),
        ..forwarding_to(upstream_at(53))
    });
    assert_eq!(
        one.to_bytes(),
        later.to_bytes(),
        "a deadline decides no answer"
    );

    // Each other field, and each order rule. Found by review.
    let base = forwarding_to(upstream_at(53));
    let bytes = |settings: &Settings| identity::AnswerIdentity::of(settings).to_bytes();
    let walk = |hints: Vec<std::net::IpAddr>, mode| {
        resolver::Iteration::new(
            resolver::UpstreamClient::new(),
            Arc::new(resolver::Delegations::default()),
            resolver::Limits::default(),
        )
        .with_hints(hints)
        .with_minimiser(resolver::Minimiser::new(mode))
    };
    let hint = |last: u8| std::net::IpAddr::from([192, 0, 2, last]);
    let recursing = |hints, mode| Settings {
        walk: Some(WalkBase::Root(walk(hints, mode))),
        ..base.clone()
    };
    let relaxed = bytes(&recursing(vec![hint(1), hint(2)], resolver::Mode::Relaxed));
    assert_ne!(relaxed, bytes(&base), "the recursive mode");
    assert_ne!(
        relaxed,
        bytes(&recursing(vec![hint(2), hint(1)], resolver::Mode::Relaxed)),
        "the hints keep their order"
    );
    assert_ne!(
        relaxed,
        bytes(&recursing(vec![hint(1), hint(2)], resolver::Mode::Strict)),
        "the minimisation mode"
    );
    // The walk for the stub zones alone shapes the answers of a stub as the walk from the
    // root shapes the rest, so its settings decide answers too. Review found it left out.
    let stubs_alone = |mode| Settings {
        walk: Some(WalkBase::Stubs(walk(Vec::new(), mode))),
        ..base.clone()
    };
    let alone = bytes(&stubs_alone(resolver::Mode::Relaxed));
    assert_ne!(alone, bytes(&base), "the walk for the stub zones alone");
    assert_ne!(
        alone,
        bytes(&stubs_alone(resolver::Mode::Strict)),
        "the minimisation mode of the walk for the stub zones"
    );
    assert_ne!(
        alone,
        bytes(&recursing(Vec::new(), resolver::Mode::Relaxed)),
        "the walk for the stub zones is not the walk from the root"
    );
    assert!(
        !identity::AnswerIdentity::of(&stubs_alone(resolver::Mode::Relaxed)).answers_as(
            &identity::AnswerIdentity::of(&stubs_alone(resolver::Mode::Strict))
        ),
        "the live rule"
    );
    let router = |port| SocketAddr::from(([192, 168, 1, 1], port));
    let forwarding = |forwards: Vec<tadoru_core::Forward>| Settings {
        forwards: tadoru_core::Forwards::of(forwards),
        ..base.clone()
    };
    let two = bytes(&forwarding(vec![
        forward_to("home.lan", router(53)),
        forward_to("iot.lan", router(54)),
    ]));
    assert_eq!(
        two,
        bytes(&forwarding(vec![
            forward_to("iot.lan", router(54)),
            forward_to("home.lan", router(53)),
        ])),
        "the map of forwards, in any order"
    );
    assert_ne!(
        two,
        bytes(&forwarding(vec![
            forward_to("home.lan", router(55)),
            forward_to("iot.lan", router(54)),
        ])),
        "a destination"
    );
    let off = Settings {
        rebinding: tadoru_core::Rebinding::new(false, Vec::new(), Vec::new(), Vec::new()),
        ..base.clone()
    };
    assert_ne!(bytes(&base), bytes(&off), "the rebinding switch");
}

/// A snapshot load drops every name at or below a `[[negative_trust_anchor]]` of the file,
/// an ended entry too, and keeps the names beside it. The list stays out of the identity,
/// so the file loads.
#[tokio::test]
async fn a_snapshot_load_drops_the_tree_of_each_negative_anchor() {
    let filled = DnsService::new();
    for name in ["broken.example", "www.broken.example", "fine.example"] {
        let set = RecordSet::new(vec![Record {
            name: Name::from_text(name).unwrap(),
            class: Class::IN,
            ttl: Ttl::new(300).unwrap(),
            rdata: RData::A([192, 0, 2, 7].into()),
        }])
        .unwrap();
        filled.cache().insert(
            filled.cache_generation(),
            set,
            tadoru_core::Kept::UNCHECKED,
            Instant::now(),
        );
    }
    let bytes = filled.cache_snapshot().expect("store_names is on");
    let ended = std::time::UNIX_EPOCH + Duration::from_secs(1);
    let settings = Settings {
        negative_anchors: tadoru_core::NegativeAnchors::new(vec![
            tadoru_core::NegativeAnchor::new(
                Name::from_text("broken.example").unwrap(),
                ended,
                None,
                true,
            ),
        ]),
        ..Settings::default()
    };
    assert_eq!(
        identity::AnswerIdentity::of(&settings).to_bytes(),
        identity::AnswerIdentity::of(&Settings::default()).to_bytes(),
        "the flushes do the work, so the list decides no identity"
    );
    let service = DnsService::new().built_with(settings);
    let restored = service.restore_cache(bytes, || true).unwrap();
    assert_eq!(restored.negative_dropped, 2);
    assert_eq!(restored.restored.filed, 1);
    let generation = service.cache_generation();
    let at = |name: &str| {
        service.cache().get(
            &tadoru_core::CacheKey::new(Name::from_text(name).unwrap(), Class::IN, generation),
            RecordType::A,
            Instant::now(),
        )
    };
    assert!(at("fine.example").is_some());
    assert!(at("www.broken.example").is_none());
}

/// A forward that goes from `insecure` to `validate` moves the cache generation, and a
/// snapshot written under the first refuses to load under the second. An answer of that
/// suffix stored without validation has no state to serve to a validating route. The note
/// changes no answer, so a new note moves nothing. Found by review.
#[tokio::test]
async fn the_dnssec_word_of_a_forward_decides_the_answers() {
    let router = SocketAddr::from(([192, 168, 1, 1], 53));
    let with = |dnssec: tadoru_core::Dnssec| Settings {
        forwards: tadoru_core::Forwards::of(vec![tadoru_core::Forward::new(
            Name::from_text("home.lan").unwrap(),
            tadoru_core::Forwarder::Plain(router),
            Vec::new(),
            dnssec,
            true,
        )]),
        dnssec: Some(validating(resolver::TrustAnchors::built_in(
            std::time::SystemTime::now(),
        ))),
        ..forwarding_to(upstream_at(53))
    };
    let insecure = with(tadoru_core::Dnssec::Insecure { note: None });
    let service = DnsService::new().built_with(insecure.clone());
    let before = service.cache_generation();
    let bytes = service.cache_snapshot().expect("store_names is on");

    let noted = with(tadoru_core::Dnssec::Insecure {
        note: Some("a local zone".to_owned()),
    });
    assert_eq!(
        identity::AnswerIdentity::of(&noted).to_bytes(),
        identity::AnswerIdentity::of(&insecure).to_bytes(),
        "the note stays out of the snapshot"
    );
    service.reload(Revision::new(2), noted);
    assert_eq!(
        service.cache_generation(),
        before,
        "a note decides no answer"
    );

    let validate = with(tadoru_core::Dnssec::Validate);
    service.reload(Revision::new(3), validate.clone());
    let validated = service.cache_generation();
    assert_ne!(validated, before, "insecure to validate");
    // The reverse too: a state judged under `validate` is not an answer for `insecure`.
    service.reload(Revision::new(4), insecure.clone());
    assert_ne!(
        service.cache_generation(),
        validated,
        "validate to insecure"
    );

    let other = DnsService::new().built_with(validate.clone());
    assert_eq!(
        other.restore_cache(bytes.clone(), || true),
        Err(RestoreProblem::OtherConfiguration)
    );
    let same = DnsService::new().built_with(insecure);
    assert!(same.restore_cache(bytes, || true).is_ok());
    let back = other.cache_snapshot().expect("store_names is on");
    assert_eq!(
        same.restore_cache(back, || true),
        Err(RestoreProblem::OtherConfiguration),
        "a snapshot written under validate"
    );

    // The word stays with its suffix. Two forwards that swap their words are another map.
    let two = |first: tadoru_core::Dnssec, second: tadoru_core::Dnssec| {
        let forward = |suffix: &str, dnssec| {
            tadoru_core::Forward::new(
                Name::from_text(suffix).unwrap(),
                tadoru_core::Forwarder::Plain(router),
                Vec::new(),
                dnssec,
                true,
            )
        };
        identity::AnswerIdentity::of(&Settings {
            forwards: tadoru_core::Forwards::of(vec![
                forward("home.lan", first),
                forward("iot.lan", second),
            ]),
            ..validate.clone()
        })
        .to_bytes()
    };
    let insecure_word = || tadoru_core::Dnssec::Insecure { note: None };
    assert_ne!(
        two(insecure_word(), tadoru_core::Dnssec::Validate),
        two(tadoru_core::Dnssec::Validate, insecure_word()),
        "the words swap between two suffixes"
    );
}

/// `dnssec_sha1` decides the answers of a zone signed with SHA-1: Secure under one word,
/// Insecure under the other. So a change of the word moves the generation both ways, and a
/// snapshot written under one word does not load under the other. A new validator with the
/// same word moves no generation. A validating forward keeps its store of links
/// under the same word and the same store of the ordinary route, and starts a new one under
/// the other word, because a link proved under
/// `validate` is not a link under `insecure`. Found by review.
#[tokio::test]
async fn the_sha1_word_decides_the_answers() {
    let router = SocketAddr::from(([192, 168, 1, 1], 53));
    let under = |sha1: resolver::Sha1| Settings {
        dnssec: Some(Arc::new(resolver::Validator {
            support: resolver::Support::new(sha1),
            ..(*validating(resolver::TrustAnchors::built_in(
                std::time::SystemTime::now(),
            )))
            .clone()
        })),
        forwards: tadoru_core::Forwards::of(vec![forward_to("corp.example", router)]),
        ..forwarding_to(upstream_at(53))
    };
    let links = |service: &DnsService| {
        let policy = service.inner.policy.load_full();
        Arc::clone(&policy.by_suffix[0].1.validator.as_ref().unwrap().chain)
    };
    let insecure = under(resolver::Sha1::Insecure);
    let service = DnsService::new().built_with(insecure.clone());
    let before = service.cache_generation();
    let bytes = service.cache_snapshot().expect("store_names is on");
    let first = links(&service);

    // A new validator with the same word moves no generation. The binary keeps the chain
    // store of the ordinary route where the generation stays, as `insecure` does here, and
    // then the forward keeps its links too. A new store of the ordinary route gives the
    // forward a new one (`renew_chains`).
    service.reload(Revision::new(2), insecure.clone());
    assert_eq!(service.cache_generation(), before, "the same word");
    assert!(Arc::ptr_eq(&links(&service), &first), "the same word");
    let renewed = under(resolver::Sha1::Insecure);
    assert_eq!(
        Policy::cache_generation_after(&service.inner.policy.load_full(), &renewed),
        before,
        "a new validator with the same word"
    );
    let validate = under(resolver::Sha1::Validate);
    service.reload(Revision::new(3), validate.clone());
    let validated = service.cache_generation();
    assert_ne!(validated, before, "insecure to validate");
    let proved = links(&service);
    assert!(!Arc::ptr_eq(&proved, &first), "insecure to validate");
    service.reload(Revision::new(4), insecure.clone());
    assert_ne!(
        service.cache_generation(),
        validated,
        "validate to insecure"
    );
    assert!(
        !Arc::ptr_eq(&links(&service), &proved),
        "validate to insecure"
    );

    let other = DnsService::new().built_with(validate);
    assert_eq!(
        other.restore_cache(bytes.clone(), || true),
        Err(RestoreProblem::OtherConfiguration)
    );
    let same = DnsService::new().built_with(insecure);
    assert!(same.restore_cache(bytes, || true).is_ok());
    let back = other.cache_snapshot().expect("store_names is on");
    assert_eq!(
        same.restore_cache(back, || true),
        Err(RestoreProblem::OtherConfiguration),
        "a snapshot written under validate"
    );
}

/// A snapshot written under KSK-2017 alone does not load under both keys, and it loads
/// under KSK-2017 alone. A snapshot that starts inside a change of the anchors writes
/// nothing, and a restore inside one files nothing.
#[tokio::test]
async fn a_snapshot_refuses_other_anchors() {
    let before_2024 = std::time::UNIX_EPOCH + Duration::from_secs(1_721_260_800 - 1);
    let now = std::time::UNIX_EPOCH + Duration::from_secs(1_790_000_000);
    let under = |validator: &Arc<resolver::Validator>| Settings {
        dnssec: Some(Arc::clone(validator)),
        ..forwarding_to(upstream_at(53))
    };
    let alone = validating(resolver::TrustAnchors::built_in(before_2024));
    assert_eq!(alone.anchors.load().tags(), [20326]);
    let bytes = DnsService::new()
        .built_with(under(&alone))
        .cache_snapshot()
        .expect("store_names is on");

    let both = validating(resolver::TrustAnchors::built_in(now));
    let service = DnsService::new().built_with(under(&both));
    assert_eq!(
        service.restore_cache(bytes.clone(), || true),
        Err(RestoreProblem::OtherAnchors)
    );
    let same = DnsService::new().built_with(under(&validating(resolver::TrustAnchors::built_in(
        before_2024,
    ))));
    assert!(same.restore_cache(bytes, || true).is_ok());

    let under_both = service.cache_snapshot().expect("no change runs");
    let change = both.anchors.change();
    assert!(service.cache_snapshot().is_none(), "a change runs");
    assert_eq!(
        service.restore_cache(under_both, || true),
        Err(RestoreProblem::OtherAnchors),
        "the anchors the change ends with are not known yet"
    );
    change.store(resolver::TrustAnchors::built_in(before_2024));
    change.finish();
    let after = service.cache_snapshot().expect("the change ended");
    assert!(
        same.restore_cache(after, || true).is_ok(),
        "written under the anchors the change put in place"
    );
}

/// A snapshot restores into a new service with the same configuration, which then answers
/// from it, and a service with another configuration refuses it. The upstream gives a
/// lifetime of 300 seconds, because the write and the restore round the time to whole
/// seconds, and a lifetime of two left the restored answer a second or less on a loaded
/// machine.
#[tokio::test]
async fn a_snapshot_restores_under_the_same_configuration_alone() {
    let (upstream, asked) = counting_upstream([192, 0, 2, 7]).await;
    let first = DnsService::new().built_with(forwarding_to(upstream.clone()));
    let mut out = Vec::new();
    let query = query_for(b"\x03www\x07example\x03com\x00", RecordType::A);
    first
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    let bytes = first.cache_snapshot().expect("store_names is on");

    let second = DnsService::new().built_with(forwarding_to(upstream.clone()));
    let restored = second
        .restore_cache(bytes.clone(), || true)
        .expect("the same configuration");
    assert_eq!(restored.restored.filed, 1, "{restored:?}");
    let mut out = Vec::new();
    second
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
    assert_eq!(
        asked.load(Ordering::SeqCst),
        1,
        "answered from the restored cache"
    );

    let elsewhere = DnsService::new().built_with(forwarding_to(upstream_at(99)));
    assert_eq!(
        elsewhere.restore_cache(bytes, || true),
        Err(RestoreProblem::OtherConfiguration)
    );
}

/// A snapshot of the build before the form of the identity moved to 9 is refused. Such a file can
/// hold the chain that the walk from the root followed into a name of a `[[forward]]`, with the
/// data of the public tree at that name, which the cache would answer in place of the forward. The
/// test takes a snapshot of today, writes the form 8 into the first byte of its identity, and
/// encodes it again. The restore under the same settings refuses it, and the file of today
/// restores.
/// Break: keep the form 8, and the file with the form 8 restores.
#[tokio::test]
async fn a_snapshot_of_the_form_before_is_refused() {
    let (upstream, _asked) = counting_upstream([192, 0, 2, 7]).await;
    let first = DnsService::new().built_with(forwarding_to(upstream.clone()));
    let mut out = Vec::new();
    let query = query_for(b"\x03www\x07example\x03com\x00", RecordType::A);
    first
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let bytes = first.cache_snapshot().expect("store_names is on");
    let mut older = cache::snapshot::decode(&bytes).expect("a snapshot of today");
    older.identity[0] = 8;
    let older = cache::snapshot::encode(&older);

    let second = DnsService::new().built_with(forwarding_to(upstream));
    assert_eq!(
        second.restore_cache(older, || true),
        Err(RestoreProblem::OtherConfiguration),
        "the form 8"
    );
    let restored = second
        .restore_cache(bytes, || true)
        .expect("the file of today");
    assert_eq!(restored.restored.filed, 1, "{restored:?}");
}

/// An answer that arrived while `store_names` was off never reaches a snapshot. With the
/// switch off there is no snapshot, and after a reload turns it on the name stays out. A
/// name asked after that reaches the next one.
#[tokio::test]
async fn an_answer_from_while_names_were_off_stays_out_of_the_snapshot() {
    let (upstream, asked) = prefetching::counting(usize::MAX).await;
    let on = forwarding_to(upstream);
    let off = Settings {
        privacy: query_log::Privacy {
            store_names: false,
            ..query_log::Privacy::STORE_ALL
        },
        ..on.clone()
    };
    let service = DnsService::new().built_with(on.clone());
    service.reload(Revision::new(1), off);
    let query = query_for(b"\x03www\x07example\x03com\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    assert!(
        service.cache_snapshot().is_none(),
        "a snapshot with names off"
    );

    service.reload(Revision::new(2), on);
    assert_eq!(service.names_turned_off(), 1);
    let bytes = service.cache_snapshot().expect("store_names is on");
    let read = cache::snapshot::decode(&bytes).expect("a snapshot");
    assert!(read.blocks.is_empty(), "{} names", read.blocks.len());

    let later = query_for(b"\x05later\x07example\x03com\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&later, context(Transport::Udp), &mut out)
        .await;
    let bytes = service.cache_snapshot().expect("store_names is on");
    let read = cache::snapshot::decode(&bytes).expect("a snapshot");
    let names: Vec<String> = read
        .blocks
        .iter()
        .map(|block| block.name.to_string())
        .collect();
    assert_eq!(names, ["later.example.com."], "{names:?}");
}

/// A fetch that started with `store_names` off and outlives its query stores its answer
/// after a reload turned the switch on. No snapshot is written while it runs, and the one
/// after it ends leaves its name out.
#[tokio::test]
async fn a_fetch_from_while_names_were_off_that_ends_late_stays_out() {
    let (upstream, asked) = super::slow_upstream(Duration::from_millis(600), [192, 0, 2, 1]).await;
    let on = forwarding_to(upstream);
    let off = Settings {
        privacy: query_log::Privacy {
            store_names: false,
            ..query_log::Privacy::STORE_ALL
        },
        deadline: Duration::from_millis(100),
        ..on.clone()
    };
    let service = DnsService::new().built_with(on.clone());
    service.reload(Revision::new(1), off);
    let query = query_for(b"\x04late\x07example\x03com\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    service.reload(Revision::new(2), on);
    assert!(
        service.cache_snapshot().is_none(),
        "a snapshot while the fetch runs"
    );

    let began = Instant::now();
    let mut bytes = None;
    while bytes.is_none() && began.elapsed() < Duration::from_secs(5) {
        tokio::time::sleep(Duration::from_millis(20)).await;
        bytes = service.cache_snapshot();
    }
    let read = cache::snapshot::decode(&bytes.expect("a snapshot once the fetch ended"))
        .expect("a snapshot");
    assert!(read.blocks.is_empty(), "{} names", read.blocks.len());

    // The late answer is in the cache, so the snapshot left it out rather than missed it.
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
    assert_eq!(asked.load(Ordering::SeqCst), 1, "answered from the cache");
}

/// A fetch that started with `store_names` off holds the token of its policy, and
/// `reload_zones` hands that token to the policy it makes. So after a reload turns the
/// switch on, no snapshot is written while the fetch runs, though the policy that
/// `reload_zones` made is gone.
#[tokio::test]
async fn a_fetch_from_while_names_were_off_outlives_reload_zones() {
    let (upstream, asked) = super::slow_upstream(Duration::from_millis(600), [192, 0, 2, 1]).await;
    let on = forwarding_to(upstream);
    let off = Settings {
        privacy: query_log::Privacy {
            store_names: false,
            ..query_log::Privacy::STORE_ALL
        },
        deadline: Duration::from_millis(100),
        ..on.clone()
    };
    let service = DnsService::new().built_with(on.clone());
    service.reload(Revision::new(1), off);
    let query = query_for(b"\x04late\x07example\x03com\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    service.reload_zones(service.settings().zones, None);
    service.reload(Revision::new(2), on);
    assert!(
        service.cache_snapshot().is_none(),
        "a snapshot while the fetch runs"
    );
}

/// A builder between a fetch that started with `store_names` off and a reload that turns the
/// switch on keeps that fetch in view: no snapshot is written while it runs, though the
/// policy the builder made is gone.
#[tokio::test]
async fn a_fetch_from_while_names_were_off_outlives_a_builder() {
    let (upstream, asked) = super::slow_upstream(Duration::from_millis(600), [192, 0, 2, 1]).await;
    let on = forwarding_to(upstream);
    let off = Settings {
        privacy: query_log::Privacy {
            store_names: false,
            ..query_log::Privacy::STORE_ALL
        },
        deadline: Duration::from_millis(100),
        ..on.clone()
    };
    let service = DnsService::new().built_with(on.clone());
    service.reload(Revision::new(1), off);
    let query = query_for(b"\x04late\x07example\x03com\x00", RecordType::A);
    let mut out = Vec::new();
    service
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    let zones = service.settings().zones;
    let built = service.with_zones(zones);
    built.reload(Revision::new(2), on);
    assert!(
        built.cache_snapshot().is_none(),
        "a snapshot while the fetch runs"
    );
}

/// Two clones that a builder split share the cache. While one of them runs with
/// `store_names` off, a snapshot from the other is not written, and after it turns the
/// switch on, the snapshot holds no answer from before. A name asked after that reaches it.
#[tokio::test]
async fn a_clone_with_names_off_keeps_the_other_from_a_snapshot() {
    let (upstream, _) = prefetching::counting(usize::MAX).await;
    let on = forwarding_to(upstream);
    let first = DnsService::new().built_with(on.clone());
    let second = first.clone().with_zones(first.settings().zones);
    second.reload(
        Revision::new(1),
        Settings {
            privacy: query_log::Privacy {
                store_names: false,
                ..query_log::Privacy::STORE_ALL
            },
            ..on.clone()
        },
    );
    let ask = |service: &DnsService, name: &'static [u8]| {
        let service = service.clone();
        async move {
            let mut out = Vec::new();
            service
                .handle(
                    &query_for(name, RecordType::A),
                    context(Transport::Udp),
                    &mut out,
                )
                .await;
            assert_eq!(Message::parse(&out).unwrap().rcode(), Rcode::NOERROR);
        }
    };
    ask(&second, b"\x03www\x07example\x03com\x00").await;
    assert!(
        first.cache_snapshot().is_none(),
        "a snapshot while the clone runs with names off"
    );
    second.reload(Revision::new(2), on);
    let bytes = first
        .cache_snapshot()
        .expect("no policy runs with names off");
    let read = cache::snapshot::decode(&bytes).expect("a snapshot");
    assert!(read.blocks.is_empty(), "{} names", read.blocks.len());

    ask(&first, b"\x05later\x07example\x03com\x00").await;
    let bytes = first
        .cache_snapshot()
        .expect("no policy runs with names off");
    let read = cache::snapshot::decode(&bytes).expect("a snapshot");
    let names: Vec<String> = read
        .blocks
        .iter()
        .map(|block| block.name.to_string())
        .collect();
    assert_eq!(names, ["later.example.com."], "{names:?}");
}

/// While a policy that ran with `store_names` off is still held, as a fetch task holds the
/// one it started under, no snapshot is written. The first snapshot after the last holder
/// lets go starts the moment from there.
#[test]
fn a_held_off_policy_keeps_every_answer_out() {
    let service = DnsService::new();
    let off = service.inner.policy.load_full();
    let mut names = NamesKept::default();
    names.off.push(Arc::downgrade(&off.names_epoch));
    let first = Instant::now();
    assert_eq!(names.settle(first), Kept::Waiting);
    assert_eq!(names.since, None);
    drop(off);
    drop(service);
    let second = first + Duration::from_secs(1);
    assert_eq!(names.settle(second), Kept::From(Some(second)));
    assert_eq!(
        names.settle(second + Duration::from_secs(5)),
        Kept::From(Some(second))
    );
}

/// In the recursive mode a denial of a whole name is dropped, because the store of zone
/// cuts starts empty and the denial would reach below a cut nobody knows.
#[test]
fn the_recursive_mode_drops_denials_of_a_name() {
    let walk = resolver::Iteration::new(
        resolver::UpstreamClient::new(),
        Arc::new(resolver::Delegations::default()),
        resolver::Limits::default(),
    );
    let recursing = Settings {
        walk: Some(WalkBase::Root(walk)),
        ..settings()
    };
    let first = DnsService::new().built_with(recursing.clone());
    let generation = first.cache_generation();
    let soa = Record::new(
        Name::from_text("example.com").unwrap(),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::Soa(dns_proto::Soa {
            mname: Name::from_text("ns.example.com").unwrap(),
            rname: Name::from_text("root.example.com").unwrap(),
            serial: dns_proto::Serial::new(1),
            refresh: 7200,
            retry: 3600,
            expire: 604_800,
            minimum: 300,
        }),
    );
    let now = Instant::now();
    let denial = |name: &str, rtype| tadoru_core::NegativeAnswer {
        name: Name::from_text(name).unwrap(),
        class: Class::IN,
        rtype,
        denial: tadoru_core::Denial::new(soa.clone()),
        ttl: Ttl::new(300).unwrap(),
    };
    assert!(first.inner.cache.deny(
        generation,
        &denial("gone.example.com", None),
        tadoru_core::Kept::UNCHECKED,
        now
    ));
    // A NODATA and a positive answer, which the restore keeps. Found by review.
    assert!(first.inner.cache.deny(
        generation,
        &denial("www.example.com", Some(RecordType::MX)),
        tadoru_core::Kept::UNCHECKED,
        now
    ));
    let set = RecordSet::new(vec![Record::new(
        Name::from_text("www.example.com").unwrap(),
        Class::IN,
        Ttl::new(300).unwrap(),
        RData::A([192, 0, 2, 9].into()),
    )])
    .unwrap();
    assert!(
        first
            .inner
            .cache
            .insert(generation, set, tadoru_core::Kept::UNCHECKED, now)
    );
    let bytes = first.cache_snapshot().expect("store_names is on");
    let second = DnsService::new().built_with(recursing);
    let restored = second
        .restore_cache(bytes, || true)
        .expect("the same configuration");
    assert_eq!(restored.denials_dropped, 1, "{restored:?}");
    assert_eq!(
        restored.restored.filed, 1,
        "the name with the set and the NODATA"
    );
    let key = tadoru_core::CacheKey::new(
        Name::from_text("www.example.com").unwrap(),
        Class::IN,
        second.cache_generation(),
    );
    let later = Instant::now();
    assert!(second.inner.cache.get(&key, RecordType::A, later).is_some());
    assert!(
        second
            .inner
            .cache
            .get(&key, RecordType::MX, later)
            .is_some()
    );
}

/// A reload that moves the generation during a restore leaves the restored names under the
/// old one, where no lookup finds them, as for any old generation. Found by review. A flush
/// during the load stops it before the next name, so no name the flush removed comes back
/// from the file, and the count says the rest were flushed.
#[tokio::test]
async fn a_flush_during_a_restore_stops_it() {
    let (upstream, _) = prefetching::counting(usize::MAX).await;
    let first = DnsService::new().built_with(forwarding_to(upstream.clone()));
    for wire in [
        &b"\x03www\x07example\x03com\x00"[..],
        b"\x04mail\x07example\x03com\x00",
    ] {
        let mut out = Vec::new();
        first
            .handle(
                &query_for(wire, RecordType::A),
                context(Transport::Udp),
                &mut out,
            )
            .await;
    }
    let bytes = first.cache_snapshot().expect("store_names is on");

    let second = DnsService::new().built_with(forwarding_to(upstream));
    let mut flushed = false;
    let restored = second
        .restore_cache(bytes, || {
            if !flushed {
                flushed = true;
                second.flush(&cached::Flush::All);
            }
            true
        })
        .expect("the same configuration");
    assert_eq!(restored.restored.filed, 0, "{restored:?}");
    assert_eq!(restored.restored.flushed, 2, "{restored:?}");
    assert!(second.inner.cache.is_empty());
}

#[tokio::test]
async fn a_reload_during_a_restore_leaves_it_under_the_old_generation() {
    let (upstream, asked) = prefetching::counting(usize::MAX).await;
    let first = DnsService::new().built_with(forwarding_to(upstream.clone()));
    let query = query_for(b"\x03www\x07example\x03com\x00", RecordType::A);
    let mut out = Vec::new();
    first
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    let bytes = first.cache_snapshot().expect("store_names is on");

    let second = DnsService::new().built_with(forwarding_to(upstream.clone()));
    let mut reloaded = false;
    second
        .restore_cache(bytes, || {
            if !reloaded {
                reloaded = true;
                second.reload(
                    Revision::new(2),
                    Settings {
                        forwarding: Forwarding::to(vec![upstream.clone(), upstream_at(7)]),
                        ..settings_of(&second)
                    },
                );
            }
            true
        })
        .expect("the configuration matched when the restore began");
    let before = asked.load(Ordering::SeqCst);
    let mut out = Vec::new();
    second
        .handle(&query, context(Transport::Udp), &mut out)
        .await;
    assert_eq!(
        asked.load(Ordering::SeqCst),
        before + 1,
        "the restored answer was under the old generation"
    );
}
