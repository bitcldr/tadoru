//! The task that answers `GET /api/stats/upstreams` of the API.
//!
//! The API holds one end of a channel and the query path is at the other, as for the cache routes.
//! The API lets one read in at a time, so the loop answers one after another. Each read runs on a
//! blocking thread, so a read that panics is logged, frees its permit and drops its answer, which
//! the route reads as 503, and the next read still runs.

use std::time::SystemTime;

use api::upstreams::UpstreamsAsk;
use tokio::sync::mpsc;

/// Answer each read from the query path until the API's end of the channel is gone.
pub(crate) async fn answer(service: pipeline::DnsService, asks: mpsc::Receiver<UpstreamsAsk>) {
    let read = move || service.upstream_report(tokio::time::Instant::now(), SystemTime::now());
    answer_with(asks, read).await;
}

/// The same, with the read given, so a test can give one that panics.
async fn answer_with<F>(mut asks: mpsc::Receiver<UpstreamsAsk>, read: F)
where
    F: Fn() -> tadoru_core::upstream_report::UpstreamReport + Clone + Send + 'static,
{
    while let Some(UpstreamsAsk { reply, permit }) = asks.recv().await {
        let report = tokio::task::spawn_blocking(read.clone()).await;
        // The permit goes before the answer, so a caller who asks again the moment it is answered
        // is not refused as though this read still ran.
        drop(permit);
        match report {
            Ok(report) => {
                // An error is a caller that stopped waiting, and there is nothing to tell it.
                let _ = reply.send(report);
            }
            Err(error) => {
                tracing::error!(error = %crate::ended(&error), "a read of the upstreams failed")
            }
        }
    }
    tracing::debug!("the task that answers for the upstreams stopped");
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::task::{Context, Wake, Waker};
    use std::time::Duration;

    use tadoru_core::upstream_report::UpstreamReport;
    use tokio::sync::{Semaphore, oneshot};

    use super::*;

    /// Ask with the one permit of `permits`, and give the end that the answer comes to.
    async fn send(
        asks: &mpsc::Sender<UpstreamsAsk>,
        permits: &Arc<Semaphore>,
    ) -> oneshot::Receiver<UpstreamReport> {
        let permit = Arc::clone(permits)
            .try_acquire_owned()
            .expect("the permit is free");
        let (reply, answer) = oneshot::channel();
        asks.send(UpstreamsAsk { reply, permit }).await.unwrap();
        answer
    }

    /// A waker that says how many places were free when it was woken. The send of an answer wakes the
    /// reader before it returns, so this is what a reader finds at the earliest.
    struct AtSend {
        permits: Arc<Semaphore>,
        free: mpsc::UnboundedSender<usize>,
    }

    impl Wake for AtSend {
        fn wake(self: Arc<Self>) {
            let _ = self.free.send(self.permits.available_permits());
        }
    }

    async fn within<F: Future>(future: F) -> F::Output {
        tokio::time::timeout(Duration::from_secs(60), future)
            .await
            .expect("an end in a minute")
    }

    /// The query path answers, and the place is free at the moment that the answer goes. The read
    /// waits until the reader waits. Break: send the reply before the permit goes.
    #[tokio::test]
    async fn an_answer_goes_after_its_place_is_free() {
        let (asks, received) = mpsc::channel(1);
        let service = pipeline::DnsService::new();
        let (go, held) = std::sync::mpsc::channel();
        let held = Arc::new(Mutex::new(held));
        tokio::spawn(answer_with(received, move || {
            let wait = Duration::from_secs(60);
            held.lock().unwrap().recv_timeout(wait).unwrap();
            service.upstream_report(tokio::time::Instant::now(), SystemTime::now())
        }));
        let permits = Arc::new(Semaphore::new(1));
        let mut answer = send(&asks, &permits).await;
        let (free, mut seen) = mpsc::unbounded_channel();
        let waker = Waker::from(Arc::new(AtSend {
            permits: Arc::clone(&permits),
            free,
        }));
        let first = Pin::new(&mut answer).poll(&mut Context::from_waker(&waker));
        assert!(first.is_pending(), "the read is held");
        go.send(()).unwrap();
        assert_eq!(within(seen.recv()).await, Some(1), "the place was taken");
        let report = within(answer).await.expect("an answer");
        assert_eq!(report.window, Duration::from_secs(3600));
        assert_eq!(report.upstreams, [], "a service that forwards nothing");
    }

    /// A read that panics gives no answer, frees its place, and the next read is answered. The task
    /// ends with the end of the API. Break: run the read in the loop itself.
    #[tokio::test]
    async fn a_read_that_panics_leaves_the_task_and_the_place() {
        let (asks, received) = mpsc::channel(1);
        let failed = Arc::new(AtomicBool::new(false));
        let service = pipeline::DnsService::new();
        let task = tokio::spawn(answer_with(received, move || {
            assert!(failed.swap(true, Ordering::SeqCst), "the first read fails");
            service.upstream_report(tokio::time::Instant::now(), SystemTime::now())
        }));
        let permits = Arc::new(Semaphore::new(1));
        assert!(within(send(&asks, &permits).await).await.is_err());
        assert_eq!(permits.available_permits(), 1);
        assert!(within(send(&asks, &permits).await).await.is_ok());
        drop(asks);
        within(task).await.unwrap();
    }
}
