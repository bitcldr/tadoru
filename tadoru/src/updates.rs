//! The binary's end of the channel of RFC 2136 updates (`09-authoritative-zones/05-dynamic-updates.md`).
//!
//! The query path sends each update that the policy of its zone lets in. The command applier takes
//! one as a command of origin `DynamicUpdate`, which is a later task of the feature. Until then this
//! end answers each update NOTIMP, the answer of a server that takes no update.

use dns_proto::Rcode;
use pipeline::UpdateRequest;
use tokio::sync::mpsc;

/// Answer each update until the query path's end of the channel is gone. An update that nobody
/// waits for any more is dropped: its deadline passed and the query path answered SERVFAIL, or its
/// query is gone.
pub(crate) async fn answer(mut requests: mpsc::UnboundedReceiver<UpdateRequest>) {
    while let Some(request) = requests.recv().await {
        if request.is_abandoned() {
            continue;
        }
        let _ = request.reply.send(Rcode::NOTIMP);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use dns_proto::Update;
    use tokio::sync::oneshot;

    /// An update with no record, to `home.arpa`.
    fn request(deadline: tokio::time::Instant) -> (UpdateRequest, oneshot::Receiver<Rcode>) {
        let mut bytes = vec![0x12, 0x34, 0x28, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
        bytes.extend_from_slice(b"\x04home\x04arpa\x00\x00\x06\x00\x01");
        UpdateRequest::new(
            zone::ZoneId::new("home-arpa").unwrap(),
            Update::parse(&bytes).unwrap().into_owned(),
            "192.0.2.1".parse().unwrap(),
            pipeline::Transport::Tcp,
            deadline,
        )
    }

    /// Until the command applier takes updates, each one is answered NOTIMP, and one whose
    /// deadline passed is dropped unanswered.
    #[tokio::test]
    async fn an_update_is_answered_notimp_and_a_late_one_dropped() {
        let (channel, requests) = mpsc::unbounded_channel();
        let task = tokio::spawn(answer(requests));
        let now = tokio::time::Instant::now();
        let (late, late_answer) = request(now);
        let (timely, timely_answer) = request(now + std::time::Duration::from_secs(5));
        channel.send(late).unwrap();
        channel.send(timely).unwrap();
        assert_eq!(timely_answer.await.unwrap(), Rcode::NOTIMP);
        assert!(late_answer.await.is_err(), "dropped unanswered");
        drop(channel);
        task.await.unwrap();
    }
}
