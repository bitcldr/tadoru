//! The branch of opcode 5: the path of the applier, and the BADKEY of an update signed by a key
//! that this server does not hold, which the TSIG step hands to this path.

use tokio::time::Instant;

use super::{Logged, Verdict};
use crate::policy::Policy;
use crate::{DnsService, QueryContext, Response, Streamed, stop, tsig};

impl DnsService {
    /// The branch of opcode 5. `wire` is the update as it came, and `query` the view of the TSIG
    /// step.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn updated(
        &self,
        wire: &[u8],
        query: &[u8],
        verdict: &tsig::Verdict,
        ctx: &QueryContext,
        policy: &Policy,
        (clock, deadline): (&stop::Clock, Instant),
        out: &mut Vec<u8>,
    ) -> Streamed {
        match verdict {
            tsig::Verdict::Foreign(_) => {
                self.foreign_refused(wire, verdict, ctx, policy, false, out)
            }
            _ => {
                self.applied(query, ctx, policy, (clock, deadline), out)
                    .await
            }
        }
    }

    /// The path of the applier: the read, the verdict and the ask, then the answer.
    async fn applied(
        &self,
        query: &[u8],
        ctx: &QueryContext,
        policy: &Policy,
        (clock, deadline): (&stop::Clock, Instant),
        out: &mut Vec<u8>,
    ) -> Streamed {
        let (read, mut verdict, asking) = self.update_judged(query, ctx, policy, clock);
        // Whether the command applier counts the update, which it does where the deadline
        // passed while it held the request (`update::Pending`).
        let mut counted_later = false;
        // The row of an update that entered the ask is the row of its arrival.
        let mut logged = Logged::NotAsked;
        if let Some(asking) = asking {
            let asked = asking.ask(ctx.transport(), deadline).await;
            verdict = Verdict::Applied(asked.answer);
            counted_later = asked.counted_later;
            logged = Logged::Asked(asked.row);
        }
        let done = (verdict, counted_later, logged, false);
        self.update_written(query, &read, done, ctx, policy, out)
    }

    /// The BADKEY of a foreign update, as the TSIG step wrote it before this path took the update:
    /// the same octets, size rule, table of strangers, row and counts. `charged` says whether the
    /// table of strangers charged it already, which it then does not charge again.
    fn foreign_refused(
        &self,
        wire: &[u8],
        verdict: &tsig::Verdict,
        ctx: &QueryContext,
        policy: &Policy,
        charged: bool,
        out: &mut Vec<u8>,
    ) -> Streamed {
        let tsig::Verdict::Foreign(foreign) = verdict else {
            return Streamed::Once(Response::Drop);
        };
        self.inner
            .tsig
            .lines
            .note(&foreign.refusal, &foreign.keys, ctx);
        // The writer of a refusal charges a client outside the recursion list. A charged update
        // reads as inside it, so it pays once.
        let uncharged = policy.settings.resolves_for(ctx) || charged;
        Streamed::Once(self.tsig_refused(wire, &foreign.refusal, ctx, policy, uncharged, out))
    }
}
