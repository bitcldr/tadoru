// The ask of the DNS client, with its one more try after a busy answer. The server runs one query
// of the DNS client at a time, for every account, and answers a second one with a 429 of type
// `dns-client-busy` and `Retry-After: 1`. The design is in docs/07-parity/04-tools.md, under
// "The ask".
import type { Result } from "../../lib/api/client.ts"
import type { DnsClientQuery, DnsClientReply } from "../../lib/api/dns-client.ts"
import type { Problem } from "../../lib/api/problem.ts"
import { busyRetryMs } from "../../lib/busy-retry.ts"

// The problem type of a 429 of another query. The limit of 60 queries a minute and the guard of
// the credentials answer 429 too, with other types, and a second try at once helps neither.
const CLIENT_BUSY = "/problems/dns-client-busy"

export function isClientBusy(problem: Problem): boolean {
  return problem.status === 429 && problem.type === CLIENT_BUSY
}

export type AskOptions = {
  ask: (query: DnsClientQuery, signal?: AbortSignal) => Promise<Result<DnsClientReply>>
  // Waits the time, or less where the signal aborts first.
  wait?: (ms: number, signal?: AbortSignal) => Promise<void>
  signal?: AbortSignal
}

// Asks once. After the first dns-client-busy, it waits the second that the server asks for, and
// asks once more (busyRetryMs). A second busy answer, and every other answer, come back as they
// are. An abort in the wait asks nothing more and gives the first answer.
export async function askWithRetry(
  query: DnsClientQuery,
  { ask, wait = sleep, signal }: AskOptions,
): Promise<Result<DnsClientReply>> {
  const first = await ask(query, signal)
  if (first.ok || !isClientBusy(first.problem)) return first
  const delay = busyRetryMs(first.problem, 0)
  if (delay === null) return first
  await wait(delay, signal)
  if (signal?.aborted === true) return first
  return ask(query, signal)
}

// A wait of ms, which ends at once where the signal aborts, also where it aborted before.
function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted === true) return Promise.resolve()
  return new Promise((resolve) => {
    const timer = setTimeout(done, ms)
    function done() {
      clearTimeout(timer)
      signal?.removeEventListener("abort", done)
      resolve()
    }
    signal?.addEventListener("abort", done, { once: true })
  })
}

// The words of the server about the limit of the minute, as one sentence, then the note of the
// page. The server writes its detail with no final period.
export function withNote(detail: string | undefined, note: string): string {
  const words = detail?.trim() ?? ""
  if (words === "") return note
  return `${/[.!?]$/.test(words) ? words : `${words}.`} ${note}`
}
