//! Tests of the health line of `tadoru health`.

/// The line names the clock only where the grace policy applies, and in the place the manual
/// shows. A server with no `clock` object, which is an older build, gets no part.
#[test]
fn the_health_line_names_the_clock_only_under_grace() {
    let with = |state: &str| {
        serde_json::json!({
            "blocking": { "serving": 3, "sources": 3 },
            "clock": { "state": state },
        })
    };
    assert_eq!(
        super::health_line(12, &with("unconfirmed")),
        "ok, revision 12, 3 of 3 blocklists serving, clock unconfirmed: time servers answer \
         unvalidated"
    );
    assert_eq!(
        super::health_line(12, &with("wrong")),
        "ok, revision 12, 3 of 3 blocklists serving, clock wrong: signed names fail, and time \
         servers answer unvalidated"
    );
    for quiet in ["synchronized", "assumed"] {
        assert_eq!(
            super::health_line(12, &with(quiet)),
            "ok, revision 12, 3 of 3 blocklists serving",
            "{quiet} is the normal case"
        );
    }
    assert_eq!(
        super::health_line(12, &serde_json::json!({})),
        "ok, revision 12"
    );
}

/// The line gives a certificate that the server made with its state and its two
/// fingerprints, as the health route writes them, its state alone before its first
/// certificate, and nothing for a certificate of files. Break: a wrong key of the object, the
/// part dropped, or the part only where fingerprints are.
#[test]
fn the_health_line_names_a_self_signed_certificate() {
    let entry = |fingerprints: Option<api::routes::CertificateFingerprints>| {
        serde_json::to_value(api::routes::CertificateHealth {
            ok: false,
            state: api::routes::CertificateHealthState::from(
                tadoru_core::CertificateState::RenewalFailing,
            ),
            file: String::from("pki/self-signed/current"),
            expires_at: Some(tadoru_core::UnixSeconds::new(1_800_000_000)),
            problem: Some(String::from("the store is busy")),
            fingerprints,
        })
        .unwrap()
    };
    let fingerprints = api::routes::CertificateFingerprints {
        certificate_sha256: String::from("AB:CD"),
        public_key_sha256: String::from("q83vEjRWeJA="),
    };
    let health = serde_json::json!({ "certificates": [entry(Some(fingerprints))] });
    assert_eq!(
        super::health_line(12, &health),
        "ok, revision 12, self-signed certificate renewal_failing, SHA-256 AB:CD, key SHA-256 \
         q83vEjRWeJA="
    );
    // Before the first certificate serves: the state alone.
    let first = serde_json::json!({ "certificates": [entry(None)] });
    assert_eq!(
        super::health_line(12, &first),
        "ok, revision 12, self-signed certificate renewal_failing, and none serves yet"
    );
    let mut files = entry(None);
    files["file"] = serde_json::json!("/etc/tadoru/tls/chain.pem");
    let files = serde_json::json!({ "certificates": [files] });
    assert_eq!(super::health_line(12, &files), "ok, revision 12");
}

/// The line reads the zones as the health route writes them: a `Health` of the route,
/// serialized, with each state of `api::routes::ZoneHealthState`, is counted in its parts.
#[test]
fn the_health_line_reads_the_states_the_route_writes() {
    let zone = |state: api::routes::ZoneHealthState| api::routes::ZoneHealth {
        zone: String::from("z"),
        state,
        reason: String::from("r"),
        witness_stop: None,
        key_change: None,
        note: (state == api::routes::ZoneHealthState::Frozen).then(|| String::from("n")),
    };
    let health = serde_json::to_value(api::routes::Health {
        live: true,
        revision: tadoru_core::Revision::new(12),
        listen: Vec::new(),
        upstreams: Some(0),
        last_failure: None,
        blocking: None,
        blocking_disabled: None,
        dnssec: None,
        clock: None,
        certificates: Vec::new(),
        discovery: None,
        secrets: Vec::new(),
        tsig_keys: None,
        sign_in: None,
        transfer_identity: None,
        listener_devices: Vec::new(),
        query_log: api::routes::QueryLogHealth::Ready,
        telemetry: None,
        zones: vec![
            zone(api::routes::ZoneHealthState::Off),
            zone(api::routes::ZoneHealthState::Stopped),
            zone(api::routes::ZoneHealthState::AtFiles),
            zone(api::routes::ZoneHealthState::Unsettled),
            zone(api::routes::ZoneHealthState::ZonemdOff),
            zone(api::routes::ZoneHealthState::SignaturesEndSoon),
            zone(api::routes::ZoneHealthState::SignaturesEnded),
            zone(api::routes::ZoneHealthState::ZoneSignaturesEnded),
            zone(api::routes::ZoneHealthState::SignaturesFromTheFuture),
            zone(api::routes::ZoneHealthState::RenewalFailing),
            zone(api::routes::ZoneHealthState::NotRenewed),
            zone(api::routes::ZoneHealthState::ExpireTooLong),
            zone(api::routes::ZoneHealthState::NoRoomForRollover),
            zone(api::routes::ZoneHealthState::RolloverWaits),
            zone(api::routes::ZoneHealthState::KeyChangeWaits),
            zone(api::routes::ZoneHealthState::Frozen),
        ],
        local_root: None,
        expiry: None,
        withheld_names: vec![api::signing_health::WithheldName {
            name: String::from("gone.test."),
            reason: api::zone_signing::SigningStopCode::SigningLost,
        }],
        signing_clock: Some(api::signing_health::SigningClockHealth {
            state: api::signing_health::SigningClockState::NoTimeWitness,
            way_out: String::from("w"),
        }),
        catalogs: Vec::new(),
        exposure: Vec::new(),
        guessed_accounts: Vec::new(),
        tokens_ending_soon: None,
        tokens_resting_soon: Vec::new(),
        guessed_codes: Vec::new(),
    })
    .unwrap();
    assert_eq!(
        super::health_line(12, &health),
        "ok, revision 12, query log ready, 1 zone turned off, 1 zone stopped, 1 zone serving \
         files and taking no update, 1 zone unsettled and taking no update, 1 zone with a \
         signed copy that nothing checked, 1 zone with a signed copy whose signatures end \
         soon, 1 zone with a signed copy whose signatures ended, 1 zone whose own signatures \
         ended, 1 zone with signatures that begin later, 1 zone late with new signatures, 1 zone \
         whose signatures nothing renews, 1 zone with an EXPIRE too long for the \
         signatures, 1 zone with no room for a change of the key, 1 zone whose ZSK waits for its \
         change, 1 zone whose change of a key needs a person, 1 zone frozen, 1 for more than a day, 1 name held back with no zone turned on there, the signing waits for a proof of the time"
    );
}

/// The line says the state of the query log as the route writes it, for each of the three
/// states: a `Health` of the route, serialized, is read back. Break: a state that the line
/// words as another.
#[test]
fn the_health_line_says_the_state_of_the_query_log() {
    for (state, said) in [
        (api::routes::QueryLogHealth::Opening, "opening"),
        (api::routes::QueryLogHealth::Ready, "ready"),
        (api::routes::QueryLogHealth::Off, "off"),
    ] {
        let health = serde_json::to_value(api::routes::Health {
            live: true,
            revision: tadoru_core::Revision::new(12),
            listen: Vec::new(),
            upstreams: Some(0),
            last_failure: None,
            blocking: None,
            blocking_disabled: None,
            dnssec: None,
            clock: None,
            certificates: Vec::new(),
            discovery: None,
            secrets: Vec::new(),
            tsig_keys: None,
            sign_in: None,
            transfer_identity: None,
            listener_devices: Vec::new(),
            zones: Vec::new(),
            local_root: None,
            expiry: None,
            withheld_names: Vec::new(),
            signing_clock: None,
            catalogs: Vec::new(),
            query_log: state,
            telemetry: None,
            exposure: Vec::new(),
            guessed_accounts: Vec::new(),
            tokens_ending_soon: None,
            tokens_resting_soon: Vec::new(),
            guessed_codes: Vec::new(),
        })
        .unwrap();
        assert_eq!(
            super::health_line(12, &health),
            format!("ok, revision 12, query log {said}")
        );
    }
}

/// The parts come in the order of the manual: blocklists, query log, clock, zones. Break: the
/// query log pushed after the clock or the zones.
#[test]
fn the_health_line_keeps_the_order_of_the_manual() {
    let line = |health: serde_json::Value| super::health_line(12, &health);
    // The two samples of `docs/server/cli.md`, word for word.
    assert_eq!(
        line(serde_json::json!({
            "blocking": {"serving": 3, "sources": 3},
            "query_log": "ready",
            "clock": {"state": "unconfirmed"},
        })),
        "ok, revision 12, 3 of 3 blocklists serving, query log ready, clock unconfirmed: \
         time servers answer unvalidated"
    );
    assert_eq!(
        line(serde_json::json!({
            "blocking": {"serving": 3, "sources": 3},
            "query_log": "ready",
            "zones": [{"zone": "z", "state": "stopped", "reason": "r"}],
        })),
        "ok, revision 12, 3 of 3 blocklists serving, query log ready, 1 zone stopped"
    );
    // And all of them at once: the log still comes before the clock and the zones.
    assert_eq!(
        line(serde_json::json!({
            "blocking": {"serving": 3, "sources": 3},
            "query_log": "ready",
            "clock": {"state": "unconfirmed"},
            "zones": [{"zone": "z", "state": "stopped", "reason": "r"}],
        })),
        "ok, revision 12, 3 of 3 blocklists serving, query log ready, clock unconfirmed: \
         time servers answer unvalidated, 1 zone stopped"
    );
}

/// The line names a query log in memory, the reason of a log that is off, a full log, a log whose
/// writes stopped, a damaged log and an old copy, as `docs/server/cli.md` gives them. Breaks:
/// leave the place out of the line; leave the writes that stopped out of the line.
#[test]
fn the_health_line_names_the_place_of_the_query_log() {
    let line = |health: serde_json::Value| super::health_line(12, &health);
    assert_eq!(
        line(serde_json::json!({
            "blocking": {"serving": 3, "sources": 3},
            "query_log": "ready",
            "telemetry": {"requested": {"storage": "memory", "memory_mib": 64},
                          "effective": {"storage": "memory", "directory": "/run/tadoru/t",
                                        "memory_mib": 64}},
        })),
        "ok, revision 12, 3 of 3 blocklists serving, query log ready in memory"
    );
    assert_eq!(
        line(serde_json::json!({
            "blocking": {"serving": 3, "sources": 3},
            "query_log": "off",
            "telemetry": {"requested": {"storage": "memory", "memory_mib": 64},
                          "off": {"reason": "not_memory", "problem": "p"}},
        })),
        "ok, revision 12, 3 of 3 blocklists serving, query log off: not_memory"
    );
    assert_eq!(
        line(serde_json::json!({
            "query_log": "ready",
            "telemetry": {"requested": {"storage": "memory", "memory_mib": 64},
                          "effective": {"storage": "memory", "directory": "/run/tadoru/t",
                                        "memory_mib": 64},
                          "full": {"reason": "mount", "problem": "p"}},
        })),
        "ok, revision 12, query log ready in memory, query log full"
    );
    assert_eq!(
        line(serde_json::json!({
            "query_log": "ready",
            "telemetry": {"requested": {"storage": "disk", "memory_mib": 64},
                          "effective": {"storage": "disk", "directory": "/var/lib/tadoru"},
                          "old_copy": {"state": "left", "storage": "memory",
                                       "directory": "/run/tadoru/telemetry-x",
                                       "files": 2, "bytes": 9}},
        })),
        "ok, revision 12, query log ready, an old copy of the query log at \
         /run/tadoru/telemetry-x"
    );
    assert_eq!(
        line(serde_json::json!({
            "query_log": "ready",
            "telemetry": {"requested": {"storage": "disk", "memory_mib": 64},
                          "effective": {"storage": "disk", "directory": "/var/lib/tadoru"}},
        })),
        "ok, revision 12, query log ready",
        "the disk says nothing more"
    );
    // A store in memory that cannot measure its room.
    assert_eq!(
        line(serde_json::json!({
            "query_log": "ready",
            "telemetry": {"requested": {"storage": "memory", "memory_mib": 64},
                          "effective": {"storage": "memory", "directory": "/run/tadoru/t",
                                        "memory_mib": 64},
                          "unmeasured": {"call": "statvfs", "problem": "p"}},
        })),
        "ok, revision 12, query log ready in memory, query log unmeasured"
    );
    // A log whose writes stopped, and one with damage, which `--json` names.
    assert_eq!(
        line(serde_json::json!({
            "query_log": "ready",
            "telemetry": {"requested": {"storage": "disk", "memory_mib": 128},
                          "effective": {"storage": "disk", "directory": "/var/lib/tadoru"},
                          "full": {"reason": "log_room", "problem": "p"},
                          "writes_stopped": {"problem": "p"},
                          "damaged": [{"path": "log/2026/12/02/001.seg", "kind": "frame",
                                       "place": 0}]},
        })),
        "ok, revision 12, query log ready, query log full, query log writes stopped, query log \
         damaged"
    );
    assert_eq!(
        line(serde_json::json!({
            "query_log": "ready",
            "telemetry": {"requested": {"storage": "disk", "memory_mib": 128},
                          "effective": {"storage": "disk", "directory": "/var/lib/tadoru"},
                          "damaged_more": {"count": 2, "may_repeat": false}},
        })),
        "ok, revision 12, query log ready, query log damaged"
    );
    // Words of a later server read as other.
    assert_eq!(
        line(serde_json::json!({
            "query_log": "off",
            "telemetry": {"requested": {"storage": "memory", "memory_mib": 64},
                          "off": {"reason": "a_later_reason", "problem": "p"},
                          "old_copy": {"state": "a_later_state"}},
        })),
        "ok, revision 12, query log off: other, an old copy of the query log: other"
    );
    assert_eq!(
        line(serde_json::json!({
            "query_log": "ready",
            "telemetry": {"requested": {"storage": "memory", "memory_mib": 64},
                          "effective": {"storage": "a_later_storage", "directory": "/x"}},
        })),
        "ok, revision 12, query log ready in other storage"
    );
}

/// The line names what the flow of the query log reports in every state: a log that opens names
/// its room and its damage too, and each wait and stop of the counts and of a redaction has its
/// words, as `docs/server/cli.md` gives them. A month of a later server that is no month stays
/// out. Breaks: name the flow only for a log that is ready; leave the stop of a redaction out of
/// the line; leave the wait of a seal out of the line.
#[test]
fn the_health_line_names_each_wait_and_stop_of_the_flow() {
    let line = |health: serde_json::Value| super::health_line(12, &health);
    assert_eq!(
        line(serde_json::json!({
            "query_log": "opening",
            "telemetry": {"requested": {"storage": "disk", "memory_mib": 128},
                          "full": {"reason": "log_room", "problem": "p"},
                          "damaged": [{"path": "log/2026/12/02/001.seg", "kind": "frame"}]},
        })),
        "ok, revision 12, query log opening, query log full, query log damaged"
    );
    assert_eq!(
        line(serde_json::json!({
            "query_log": "ready",
            "telemetry": {"requested": {"storage": "memory", "memory_mib": 128},
                          "effective": {"storage": "memory", "directory": "/run/tadoru/t",
                                        "memory_mib": 128},
                          "rollups_waits": {"problem": "p"},
                          "rollups_stopped": {"problem": "p"},
                          "rollups_from": "2026-11",
                          "redaction_waits": {"problem": "p"},
                          "redaction_stopped": {"problem": "p"},
                          "redaction_restarts": 5},
        })),
        "ok, revision 12, query log ready in memory, query log counts wait, query log counts \
         stopped, query log counts from 2026-11, query log redaction waits, query log redaction \
         stopped, query log redaction restarted 5 times"
    );
    assert_eq!(
        line(serde_json::json!({
            "query_log": "ready",
            "telemetry": {"requested": {"storage": "disk", "memory_mib": 128},
                          "rollups_from": "a later word"},
        })),
        "ok, revision 12, query log ready"
    );
}

/// The words of `off` that the line knows are the words of the API enum, each once, so a reason
/// of this build never reads as other. Break: add a reason to the enum alone.
#[test]
fn the_line_knows_every_reason_of_the_api() {
    let words: Vec<String> = api::telemetry_health::OffReason::ALL
        .iter()
        .map(|reason| {
            serde_json::to_value(reason)
                .ok()
                .and_then(|word| word.as_str().map(str::to_owned))
                .unwrap_or_default()
        })
        .collect();
    assert_eq!(words, super::OFF_WORDS);
}

/// The line counts the listeners whose sockets do not hold the device of their name, by what
/// the sockets show: a listener with sockets in several states counts once in each part that
/// applies, and once only in a part where two of its states apply. A state
/// of a later server counts apart. Control: no field, no part.
/// Break: count the states in place of the listeners.
#[test]
fn the_health_line_counts_the_listeners_that_lose_their_device() {
    let listener = |states: &[&str]| {
        let states: Vec<serde_json::Value> = states
            .iter()
            .map(|state| serde_json::json!({"state": state, "index": 7}))
            .collect();
        serde_json::json!({"listener": "192.0.2.1:53@wg0", "setting": "listen",
                           "sockets": {"udp": 2, "tcp": 1}, "states": states})
    };
    let line = |listeners: Vec<serde_json::Value>| {
        super::health_line(12, &serde_json::json!({ "listener_devices": listeners }))
    };
    assert_eq!(
        line(vec![listener(&["gone", "made_again"])]),
        "ok, revision 12, 1 listener with sockets on a device index that no device has now"
    );
    assert_eq!(
        line(vec![
            listener(&["gone", "renamed"]),
            listener(&["made_again"]),
            listener(&["renamed", "a_later_state"]),
        ]),
        "ok, revision 12, 2 listeners with sockets on a device index that no device has now, \
         2 listeners whose device has another name now, 1 listener in another device state"
    );
    assert_eq!(
        line(vec![listener(&["renamed"])]),
        "ok, revision 12, 1 listener whose device has another name now"
    );
    assert_eq!(
        super::health_line(12, &serde_json::json!({})),
        "ok, revision 12"
    );
}

/// The states that the line knows are the words of the API enum, each once, so a state of
/// this build never counts as another. Break: add a state to the enum alone.
#[test]
fn the_line_knows_every_device_state_of_the_api() {
    let words: Vec<String> = api::listener_device_health::ListenerDeviceState::ALL
        .iter()
        .map(|state| {
            serde_json::to_value(state)
                .ok()
                .and_then(|word| word.as_str().map(str::to_owned))
                .unwrap_or_default()
        })
        .collect();
    assert_eq!(words, super::DEVICE_WORDS);
}

/// The line counts the zones by what they answer, each part only where it has a zone.
#[test]
fn the_health_line_counts_the_zones_that_take_no_update() {
    let zones = |states: &[&str]| {
        let list: Vec<serde_json::Value> = states
            .iter()
            .map(|state| serde_json::json!({"zone": "z", "state": state, "reason": "r"}))
            .collect();
        serde_json::json!({ "zones": list })
    };
    assert_eq!(
        super::health_line(12, &zones(&["stopped"])),
        "ok, revision 12, 1 zone stopped"
    );
    assert_eq!(
        super::health_line(12, &zones(&["stopped", "stopped", "at_files"])),
        "ok, revision 12, 2 zones stopped, 1 zone serving files and taking no update"
    );
    assert_eq!(
        super::health_line(12, &zones(&["at_files", "at_files"])),
        "ok, revision 12, 2 zones serving files and taking no update"
    );
}

/// The line says what blocks the expiry sweep, from `expiry` alone with no other problem: each
/// state of the zone clock, a failed write of `aging.clock`, the gate, and the count of the
/// refused and the failed zones apart. No `expiry` says nothing.
#[test]
fn the_health_line_says_what_blocks_the_expiry_sweep() {
    let line = |expiry: serde_json::Value| {
        super::health_line(12, &serde_json::json!({ "expiry": expiry }))
    };
    let clock = |state: &str, ends: Option<&str>| {
        let mut clock = serde_json::json!({"state": state, "way_out": "w"});
        if let Some(ends) = ends {
            clock["ends"] = serde_json::json!(ends);
        }
        serde_json::json!({ "clock": clock })
    };
    for (state, ends, said) in [
        ("held", Some("quiet"), "zone clock held for a quiet hour"),
        ("held", Some("resume"), "zone clock held until the resume"),
        (
            "outage",
            None,
            "zone clock in the outage of the stop: records of it wait",
        ),
        ("broken", None, "zone clock broken until a restart"),
        ("ended", None, "expiry sweep ended until a restart"),
        ("stopped", None, "zone clock stopped"),
        ("unsampled", None, "host clocks gave no coherent reading"),
    ] {
        assert_eq!(line(clock(state, ends)), format!("ok, revision 12, {said}"));
    }
    assert_eq!(
        line(serde_json::json!({
            "clock": {"state": "running", "unwritten": "directory-sync", "way_out": "w"},
            "gate": "wrong",
            "zones": [
                {"zone": "a", "blocked": "rule"},
                {"zone": "b", "blocked": "cross-file"},
                {"zone": "c", "blocked": "failed"}
            ]
        })),
        "ok, revision 12, aging.clock not written (directory-sync): put the state root on a \
         file system that syncs a directory, then run `tadoru zone clock resume`, record \
         expiry held by the clock gate (wrong), 2 zones with a refused expiry sweep, 1 zone \
         with a failed expiry sweep"
    );
    assert!(
        line(serde_json::json!({
            "clock": {"state": "running", "unwritten": "before-rename", "way_out": "w"}
        }))
        .ends_with(
            "aging.clock not written (before-rename): make sure that the state root takes \
             writes, then run `tadoru zone clock resume`"
        )
    );
    assert_eq!(
        super::health_line(12, &serde_json::json!({})),
        "ok, revision 12"
    );
}

/// The line counts the frozen zones, and how many of them have been frozen for more than a
/// day, which the health route notes.
#[test]
fn the_health_line_counts_the_frozen_zones() {
    let frozen = |note: bool| {
        let mut zone = serde_json::json!({"zone": "z", "state": "frozen", "reason": "r"});
        if note {
            zone["note"] = serde_json::json!("frozen for more than a day");
        }
        zone
    };
    assert_eq!(
        super::health_line(12, &serde_json::json!({ "zones": [frozen(false)] })),
        "ok, revision 12, 1 zone frozen"
    );
    assert_eq!(
        super::health_line(
            12,
            &serde_json::json!({ "zones": [frozen(true), frozen(false), frozen(true)] })
        ),
        "ok, revision 12, 3 zones frozen, 2 for more than a day"
    );
    // A zone turned off that is frozen too, with the note in its entry.
    let off = serde_json::json!({"zone": "z", "state": "off", "reason": "r", "note": "n"});
    assert_eq!(
        super::health_line(12, &serde_json::json!({ "zones": [off] })),
        "ok, revision 12, 1 zone turned off, 1 zone frozen, 1 for more than a day"
    );
}
