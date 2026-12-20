//! The bounds of the forwards of updates: the listeners of this server, which no forward goes to.

use std::sync::{Arc, OnceLock};

use tadoru_core::destination::DnsListener;
use tokio::sync::watch;

use crate::DnsService;

/// The bounds of the forwards of one service, shared by every clone and kept across a reload.
#[derive(Debug, Clone, Default)]
pub(crate) struct Forwards {
    listeners: Arc<OnceLock<watch::Receiver<Arc<[DnsListener]>>>>,
}

impl DnsService {
    /// Know every DNS listener of this service, which the binary publishes after each bind and
    /// each close, for the forward of an update. Once for the service: a second call keeps the
    /// first list.
    pub fn know_listeners(&self, listeners: watch::Receiver<Arc<[DnsListener]>>) {
        let _ = self.inner.forwards.listeners.set(listeners);
    }
}
