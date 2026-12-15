//! The log line of each copy of the root that a check refused: `a copy of the root did not pass
//! its checks`, with the source, the serial, the step and the reason. A refusal for another
//! reason logs no such line.

use crate::aname::testing::Kept;

use super::*;

/// The message of the line.
const LINE: &str = "a copy of the root did not pass its checks";

/// The lines of `text` that are the line of a refused copy.
fn lines(text: &str) -> Vec<&str> {
    text.lines().filter(|line| line.contains(LINE)).collect()
}

/// The fields that the line of a copy from `source` at `serial`, refused at `step`, holds.
fn fields(source: &Source, serial: u32, step: &str) -> String {
    format!(
        "source={} serial={serial} step=\"{step}\" reason=\"",
        source.address
    )
}

/// A try of a copy at 11 with `fault` from two sources, under a capture of the log: one line for
/// each source, at the level `warn`, with the step and the start of the reason.
async fn each_source_logs(fault: Fault, step: &str, reason: &str) {
    let (rooted, first, second) = loaded_from_two().await;
    let broken = rooted.scratch.zone(11, fault);
    first.serve(broken.clone(), None);
    second.serve(broken, None);
    let kept = Kept::default();
    let tried = {
        let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::INFO));
        rooted.tried().await
    };
    assert_eq!(tried.tried.outcome, CopyOutcome::Failed);
    let text = kept.text();
    let lines = lines(&text);
    assert_eq!(lines.len(), 2, "{text}");
    for (line, source) in lines.iter().zip([&first, &second]) {
        assert!(line.contains(" WARN "), "{line}");
        let fields = format!("{}{reason}", fields(source, 11, step));
        assert!(line.contains(&fields), "{fields} in {line}");
    }
}

/// A glue address changed after the digest: the step `zonemd`. Break: no line at a refused
/// build.
#[tokio::test(start_paused = true)]
async fn a_wrong_digest_logs_the_step_zonemd() {
    each_source_logs(Fault::Glue, "zonemd", "digest, ").await;
}

/// No ZONEMD where the signed NSEC of the apex names one: the step `apex`. Break: `apex` out of
/// the list of the steps.
#[tokio::test(start_paused = true)]
async fn a_stripped_zonemd_logs_the_step_apex() {
    each_source_logs(Fault::NoZonemd, "apex", "missing, ").await;
}

/// A CNAME at a cut: the step `shape`. Break: `shape` out of the list of the steps.
#[tokio::test(start_paused = true)]
async fn a_root_of_a_wrong_shape_logs_the_step_shape() {
    each_source_logs(Fault::Alias, "shape", "").await;
}

/// A CNAME at a cut that comes by IXFR: the differences apply, and the shape of the records is
/// refused, with their serial, which no SOA of a whole transfer gives. The AXFR after it is
/// refused the same way. Break: no serial in a build that stopped at its shape.
#[tokio::test(start_paused = true)]
async fn a_wrong_shape_by_ixfr_logs_the_serial_of_the_records() {
    let source = Source::new().await;
    let rooted = rooted(&[&source]);
    let old = rooted.scratch.zone(10, Fault::None);
    source.serve(old.clone(), None);
    rooted.loads(10).await;
    source.forget();
    let alias = rooted.scratch.zone(11, Fault::Alias);
    source.serve(alias.clone(), Some(ixfr(&old, &alias)));
    let kept = Kept::default();
    let tried = {
        let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::INFO));
        rooted.tried().await
    };
    assert_eq!(tried.tried.outcome, CopyOutcome::Failed);
    assert_eq!(
        source.asked(),
        [
            ("udp", RecordType::SOA),
            ("tcp", RecordType::IXFR),
            ("tcp", RecordType::AXFR)
        ]
    );
    let text = kept.text();
    let lines = lines(&text);
    assert_eq!(lines.len(), 2, "{text}");
    let fields = fields(&source, 11, "shape");
    for line in lines {
        assert!(line.contains(&fields), "{fields} in {line}");
    }
}

/// An NSEC3PARAM record, which `RootRecords::whole` refuses before any build: the step
/// `root_nsec3`, with the serial of the SOA of the transfer. Break: no serial from the SOA of a
/// whole transfer.
#[tokio::test(start_paused = true)]
async fn a_root_with_nsec3_logs_the_step_root_nsec3() {
    each_source_logs(Fault::Nsec3, "root_nsec3", "").await;
}

/// The serial witness refuses a root past its bound: the step `witness`, from the load. A copy
/// that loads logs no such line. Break: no line at a refused load.
#[tokio::test(start_paused = true)]
async fn the_serial_witness_logs_the_step_witness() {
    let source = Source::new().await;
    let rooted = rooted(&[&source]);
    let kept = Kept::default();
    let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::INFO));
    for serial in [1, (1 << 30) + 1] {
        source.serve(rooted.scratch.zone(serial, Fault::None), None);
        rooted.loads(serial).await;
    }
    assert_eq!(lines(&kept.text()), Vec::<&str>::new());
    let serial = (1 << 31) + 1;
    source.serve(rooted.scratch.zone(serial, Fault::None), None);
    let tried = rooted.tried().await;
    assert_eq!(tried.tried.outcome, CopyOutcome::Failed);
    let text = kept.text();
    let lines = lines(&text);
    assert_eq!(lines.len(), 1, "{text}");
    let fields = fields(&source, serial, "witness");
    assert!(lines[0].contains(&fields), "{fields} in {text}");
}

/// A whole copy that an operator asked for, at a serial behind the copy of the book, is a replay
/// that the serial witness refuses: the step `witness`, with the words of the refusal. Break: no
/// line for a whole transfer behind the copy.
#[tokio::test(start_paused = true)]
async fn a_replay_behind_the_copy_logs_the_step_witness() {
    let source = Source::new().await;
    let rooted = rooted(&[&source]);
    source.serve(rooted.scratch.zone(10, Fault::None), None);
    rooted.loads(10).await;
    source.serve(rooted.scratch.zone(9, Fault::None), None);
    let kept = Kept::default();
    let tried = {
        let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::INFO));
        rooted
            .tried_with(Way::Whole, trusted(), rooted.scratch.anchors(), &[])
            .await
    };
    assert_eq!(tried.tried.outcome, CopyOutcome::Failed);
    let text = kept.text();
    let lines = lines(&text);
    assert_eq!(lines.len(), 1, "{text}");
    let fields = format!("{}behind 9 < 10", fields(&source, 9, "witness"));
    assert!(lines[0].contains(&fields), "{fields} in {text}");
}

/// A whole copy that an operator asked for, at the serial of the copy of the book with other
/// records, passes its checks, and the applier refuses it as a change at the same serial: the step
/// `witness`, with the words of the refusal. Break: the same serial with other records out of the
/// refusals of the witness.
#[tokio::test(start_paused = true)]
async fn a_copy_at_the_same_serial_with_other_records_logs_the_step_witness() {
    let source = Source::new().await;
    let rooted = rooted(&[&source]);
    source.serve(rooted.scratch.zone(10, Fault::None), None);
    rooted.loads(10).await;
    source.serve(rooted.scratch.zone(10, Fault::OtherGlue), None);
    let kept = Kept::default();
    let tried = {
        let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::INFO));
        rooted
            .tried_with(Way::Whole, trusted(), rooted.scratch.anchors(), &[])
            .await
    };
    assert_eq!(
        tried.tried.outcome,
        CopyOutcome::Failed,
        "{}",
        tried.tried.detail()
    );
    let text = kept.text();
    let lines = lines(&text);
    assert_eq!(lines.len(), 1, "{text}");
    let fields = format!(
        "{}kept serial 10 with other records",
        fields(&source, 10, "witness")
    );
    assert!(lines[0].contains(&fields), "{fields} in {text}");
}

/// The differences of an IXFR that do not apply fail no check of the copy, so they log no line
/// of a refused copy, and the AXFR after them loads and logs none either. Break: a line for every
/// refusal of a build, with no step.
#[tokio::test(start_paused = true)]
async fn an_ixfr_that_does_not_apply_logs_no_refused_copy() {
    let source = Source::new().await;
    let rooted = rooted(&[&source]);
    let old = rooted.scratch.zone(10, Fault::None);
    source.serve(old.clone(), None);
    rooted.loads(10).await;
    // The differences delete a record that the copy does not hold.
    let mut wrong_base = old;
    wrong_base.push(super::super::source::record(
        "x.com.",
        300,
        dns_proto::RData::A(std::net::Ipv4Addr::new(192, 0, 2, 99)),
    ));
    let new = rooted.scratch.zone(11, Fault::None);
    source.serve(new.clone(), Some(ixfr(&wrong_base, &new)));
    let kept = Kept::default();
    let tried = {
        let _log = tracing::subscriber::set_default(kept.subscriber(tracing::Level::INFO));
        rooted.tried().await
    };
    assert_eq!(tried.tried.outcome, CopyOutcome::Loaded);
    assert_eq!(tried.tried.transfer, CopyTransferKind::Axfr);
    assert_eq!(lines(&kept.text()), Vec::<&str>::new(), "{}", kept.text());
}
