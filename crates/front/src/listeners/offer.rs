//! The offer of a client certificate of the listeners of DoT and DoQ: what a revision asks for,
//! the templates of both offers that each build of a certificate makes, and the turn of the offer.
//!
//! The listeners ask each client for a certificate while the revision in force holds a rule of
//! zone transfers that names a pin. A build of a certificate makes the configurations of DoT, DoQ
//! and DoH3 for both offers, and that build is the one step that can fail. A change of the offer
//! then takes the templates of the certificate that serves, with a new store of sessions and new
//! ticket keys, so it cannot fail, and no session or ticket of before resumes after it. DoH and
//! the doors of the API keep what they serve, because they never ask.

use std::sync::Arc;

use config::Snapshot;
use server::quic::Protocol;
use server::tls::ClientOffer;

use super::{Configurations, Served};

/// The offer that `snapshot` asks for: `On` where a rule of `[zones]`, or of any zone of the
/// revision, names a pin. A rule of `[zones]` counts where every zone names rules of its own, and
/// a zone counts whether it is on or off. A member of a secondary catalog is a zone of the set,
/// with the rules that it takes from its catalog. A rule of `encrypted` with no pin does not count.
pub(super) fn of(snapshot: &Snapshot) -> ClientOffer {
    let pinned = |rules: &zone::TransferRules| {
        rules
            .rules()
            .iter()
            .any(|rule| !rule.client_keys().is_empty())
    };
    let asks = pinned(snapshot.server.zone_defaults().transfer())
        || snapshot
            .zones
            .iter()
            .filter_map(|zone| zone.overrides().transfer())
            .any(pinned);
    match asks {
        true => ClientOffer::On,
        false => ClientOffer::Off,
    }
}

/// The configurations of DoT, DoQ and DoH3 of one certificate, for both offers, as a build of the
/// certificate made them. No handshake runs on them: [`Templates::serve`] gives copies with a
/// state of their own.
pub(super) struct Templates {
    dot_off: server::tls::Config,
    dot_on: server::tls::Config,
    doq_off: Arc<server::quic::Crypto>,
    doq_on: Arc<server::quic::Crypto>,
    http3: Arc<server::quic::Crypto>,
}

impl Templates {
    /// The templates of `key`. What fails here is rustls or quinn, as for every configuration of a
    /// certificate.
    pub(super) fn of(key: &rustls::sign::CertifiedKey) -> Result<Self, String> {
        let failed = |error: rustls::Error| format!("cannot build the TLS configuration: {error}");
        let quic_failed = |error: server::quic::ConfigError| {
            format!("cannot build the QUIC TLS configuration: {error}")
        };
        // The keys of the templates seal no ticket: `serve` gives each copy keys of its own.
        let keys = server::quic::TicketKeys::new();
        let quic = |protocol, offer| {
            server::quic::crypto_with(key.clone(), protocol, &keys, offer).map_err(quic_failed)
        };
        let dot = |offer| server::tls::server_config(key.clone(), offer).map_err(failed);
        let dot_on = dot(ClientOffer::On);
        #[cfg(test)]
        let dot_on = tests::failing(dot_on);
        Ok(Self {
            dot_off: dot(ClientOffer::Off)?,
            dot_on: dot_on?,
            doq_off: quic(Protocol::Doq, ClientOffer::Off)?,
            doq_on: quic(Protocol::Doq, ClientOffer::On)?,
            http3: quic(Protocol::Http3, ClientOffer::Off)?,
        })
    }

    /// The configurations of `offer`, with a new store of sessions for DoT and new ticket keys for
    /// DoQ and DoH3. With the offer off, DoQ and DoH3 share one ticketer of the keys. With it on,
    /// each takes a ticketer of its own, so no ticket of one resumes on the other. Nothing here can
    /// fail.
    pub(super) fn serve(&self, offer: ClientOffer) -> Offered {
        let keys = server::quic::TicketKeys::new();
        let (dot, doq) = match offer {
            ClientOffer::Off => (&self.dot_off, &self.doq_off),
            ClientOffer::On => (&self.dot_on, &self.doq_on),
        };
        Offered {
            offer,
            dot: Arc::new(dot.fresh()),
            doq: doq.with_keys(&keys),
            http3: self.http3.with_keys(&keys),
        }
    }
}

/// The configurations of DoT, DoQ and DoH3 that serve one offer.
pub(super) struct Offered {
    pub(super) offer: ClientOffer,
    pub(super) dot: Arc<server::tls::Config>,
    pub(super) doq: Arc<server::quic::Crypto>,
    pub(super) http3: Arc<server::quic::Crypto>,
}

/// The templates of the certificate that serves, and the offer that serves.
pub(super) struct Keyed {
    pub(super) templates: Arc<Templates>,
    pub(super) offer: ClientOffer,
}

/// Where `configurations` were built with another offer than `offer`, serve the templates of
/// their certificate with `offer` in their place. `true` where it changed them.
pub(super) fn resolve(configurations: &mut Configurations, offer: ClientOffer) -> bool {
    if configurations.offer == offer {
        return false;
    }
    let offered = configurations.templates.serve(offer);
    configurations.offer = offer;
    configurations.dot = offered.dot;
    configurations.quic.doq = offered.doq;
    configurations.quic.http3 = offered.http3;
    true
}

/// Serve `offered` on DoT, DoQ and DoH3, in the order of [`Served::store`], and leave DoH, the
/// doors of the API and the UDP doors of the console as they are.
fn install_offered(served: &mut Served, offered: Offered) {
    offered.dot.serve();
    served.lives.dot.store(Some(offered.dot));
    if let Some(quic) = served.quic.as_mut() {
        quic.doq = offered.doq;
        quic.http3 = offered.http3;
    }
    served.install_endpoints();
    if let Some(built) = served.built.as_mut() {
        built.offer = offered.offer;
    }
}

/// The turn of the offer at the commit of a revision: where a certificate serves with another
/// offer than `offer`, serve its templates with `offer`. Nothing here can fail.
pub(super) fn reoffer(served: &mut Option<Served>, offer: ClientOffer) {
    let Some(served) = served.as_mut() else {
        return;
    };
    let Some(offered) = served
        .built
        .as_ref()
        .filter(|built| built.offer != offer)
        .map(|built| built.templates.serve(offer))
    else {
        return;
    };
    #[cfg(test)]
    {
        served.turns += 1;
    }
    install_offered(served, offered);
}

#[cfg(test)]
pub(super) mod tests {
    //! The seam of the tests of the offer.

    use std::cell::Cell;

    thread_local! {
        /// Set by a test so that the next build of the templates on this thread fails its
        /// template of `On`.
        static FAIL_ON: Cell<bool> = const { Cell::new(false) };
    }

    /// Make the next build of the templates on this thread fail its template of `On`.
    pub(crate) fn fail_next_on() {
        FAIL_ON.with(|fail| fail.set(true));
    }

    /// `built`, or a failure where a test asked for one.
    pub(super) fn failing<T>(built: Result<T, String>) -> Result<T, String> {
        match FAIL_ON.with(|fail| fail.replace(false)) {
            true => Err(String::from("a test failed the template of On")),
            false => built,
        }
    }
}
