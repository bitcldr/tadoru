//! The budget that one client question shares across the routes that its aliases cross.

/// The work that one client question can still do across the routes that its aliases cross: one
/// deadline, and the chain questions and the crypto budget that its chases share. Without
/// it, each crossing had a deadline, 24 questions and a crypto budget of its own, so eight crossings
/// gave nine of each. The halves of a chase run one after another, so the share moves from one
/// chase to the next. The first half resolves as any question does: only a later half is bound by
/// the deadline. A half that joins the flight of another question spends nothing of it.
#[derive(Debug)]
pub struct Spend {
    pub deadline: tokio::time::Instant,
    /// Whether a half of the question began, so the next one is a later half.
    begun: std::sync::atomic::AtomicBool,
    /// The share, `None` while a chase holds it.
    left: std::sync::Mutex<Option<crate::Share>>,
    /// The size that the datagrams of the question offer, on every route it crosses: once a
    /// datagram of one half that offered more than 1232 bytes was lost, every half after it offers
    /// 1232.
    offer: crate::Offer,
}

impl Spend {
    /// The whole budget, until `deadline`.
    pub fn until(deadline: tokio::time::Instant) -> Self {
        Self {
            deadline,
            begun: std::sync::atomic::AtomicBool::new(false),
            left: std::sync::Mutex::new(Some(crate::Share::default())),
            offer: crate::Offer::default(),
        }
    }

    /// The offer of the question, which each half shares.
    fn offer(&self) -> &crate::Offer {
        &self.offer
    }

    /// Whether an earlier half spent any of the share. A later half that runs out of a share that
    /// nobody reduced ran out of a whole budget, which is a failure of the name, as for any
    /// question. A share that a chase holds now reads as reduced.
    pub fn reduced(&self) -> bool {
        self.left
            .lock()
            .ok()
            .and_then(|left| left.as_ref().map(crate::Share::is_reduced))
            .unwrap_or(true)
    }

    /// Note that the chase follows the alias of the first half, so every resolution under this
    /// spend from now on is a later half. Only the chase calls it, as it follows: a refresh of the
    /// first half that runs behind a stale answer is still the first half. Review found a stale
    /// answer that made its own refresh a later half.
    pub fn follow(&self) {
        self.begun.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether a resolution under this spend is a later half, which the deadline binds.
    pub fn later(&self) -> bool {
        self.begun.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The share, for one chase. A second chase of the same question at the same moment, which a
    /// question does not start, gets nothing.
    pub fn take(&self) -> crate::Share {
        self.left
            .lock()
            .ok()
            .and_then(|mut left| left.take())
            .unwrap_or_else(Self::spent)
    }

    /// What `chase` left, or nothing where the chase was lost at its deadline.
    pub fn give_back(&self, chase: Option<crate::Chase>) {
        self.give_share(match chase {
            Some(chase) => crate::Share {
                asked: chase.asked(),
                budget: chase.into_budget(),
            },
            None => Self::spent(),
        });
    }

    /// What a chase or a walk left of the share.
    pub fn give_share(&self, left: crate::Share) {
        if let Ok(mut held) = self.left.lock() {
            *held = Some(left);
        }
    }

    /// A share with nothing left.
    pub fn spent() -> crate::Share {
        crate::Share {
            asked: crate::MOST_QUESTIONS,
            budget: crate::CryptoBudget::spent(),
        }
    }
}

/// The offer of a question: that of `spend` where the question crosses routes, so each half
/// shares its state of the size, else a fresh one. Where `waited` is false, nobody waits on the
/// question, and the offer says so to each walk of it.
pub fn offer_of(spend: Option<&Spend>, waited: bool) -> crate::Offer {
    let offer = spend.map_or_else(crate::Offer::default, |spend| spend.offer().clone());
    match waited {
        true => offer,
        false => offer.unwaited(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests;
