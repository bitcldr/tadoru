//! The task that answers the cache routes of the API.
//!
//! The API holds one end of a channel and the query path is at the other. Each request runs on a
//! blocking thread, because a browse and a flush of everything take each shard's lock in turn. A
//! flush then waits for the snapshot task to delete the file, so no later start loads what it
//! removed. The permit each request carries is dropped when its work ends, and not before.

use api::cache::names::SearchAsk;
use api::cache::{CacheAsk, FlushAsk, FlushOutcome, OnDisk, SurveyAsk};
use tadoru_core::cached::Flush;
use tokio::sync::mpsc;

use tasks::snapshots::Deleter;

/// Answer each request until the API's end of the channel is gone.
pub(crate) async fn answer(
    service: pipeline::DnsService,
    deleter: Deleter,
    mut asks: mpsc::Receiver<CacheAsk>,
) {
    while let Some(asked) = asks.recv().await {
        match asked {
            CacheAsk::Survey(SurveyAsk {
                name,
                page,
                reply,
                permit,
            }) => {
                let service = service.clone();
                // Spawned, so a slow browse does not hold up a flush behind it.
                tokio::spawn(async move {
                    let survey = tokio::task::spawn_blocking(move || {
                        service.survey(&name, &page, std::time::Instant::now())
                    })
                    .await;
                    // The permit goes before the answer, so a caller who asks again the moment it
                    // is answered is not refused as though this browse still ran. Found by review.
                    drop(permit);
                    match survey {
                        Ok(survey) => {
                            let _ = reply.send(survey);
                        }
                        Err(error) => {
                            tracing::error!(error = %crate::ended(&error), "a cache browse failed")
                        }
                    }
                });
            }
            CacheAsk::Search(SearchAsk {
                search,
                reply,
                permit,
            }) => {
                let service = service.clone();
                tokio::spawn(async move {
                    let found = tokio::task::spawn_blocking(move || {
                        service.cached_names(&search, std::time::Instant::now())
                    })
                    .await;
                    // Before the answer, as for a browse.
                    drop(permit);
                    match found {
                        Ok(found) => {
                            let _ = reply.send(found);
                        }
                        Err(error) => {
                            tracing::error!(error = %crate::ended(&error), "a search of the cache failed")
                        }
                    }
                });
            }
            CacheAsk::Flush(FlushAsk {
                flush,
                reply,
                permit,
            }) => {
                let (service, deleter) = (service.clone(), deleter.clone());
                tokio::spawn(async move {
                    let reach = match &flush {
                        Flush::Name(_) => "name",
                        Flush::Below(_) => "below",
                        Flush::All => "all",
                    };
                    let flushed = tokio::task::spawn_blocking(move || service.flush(&flush)).await;
                    // Deleted whatever the flush did. A flush that failed part way removed some
                    // entries, and the file must not bring them back. Found by review.
                    let on_disk = match deleter.delete().await {
                        true => OnDisk::Removed,
                        false => OnDisk::Unconfirmed,
                    };
                    drop(permit);
                    let flushed = match flushed {
                        Ok(flushed) => flushed,
                        Err(error) => {
                            // No answer, so the caller is told the outcome is unknown.
                            tracing::error!(error = %crate::ended(&error), reach, "a cache flush failed part way");
                            return;
                        }
                    };
                    if reply.send(FlushOutcome { flushed, on_disk }).is_err() {
                        // The caller stopped waiting, so its handler logged no counts. They go
                        // here, without the name, because nothing here reads `store_names`.
                        tracing::warn!(
                            reach,
                            answers = flushed.answers,
                            tailored = flushed.tailored,
                            delegations = flushed.delegations,
                            "a cache flush finished after its caller stopped waiting"
                        );
                    }
                });
            }
        }
    }
}
