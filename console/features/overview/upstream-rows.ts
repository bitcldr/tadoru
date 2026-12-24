// The rows of the panel "Upstream servers", from the answer of GET /api/stats/upstreams. This file
// gives numbers, bands of time and keys of common.json, and the component formats them.
import type { Attempts, UpstreamRow, Upstreams } from "../../lib/api/stats.ts"
import type { Phrase } from "../../lib/phrase.ts"
import type { Panel } from "../../lib/polling/panel.ts"

// A code with the words of its tip. A code of a newer server is its own word.
export type Tipped = { word: Phrase | string; info: Phrase }

// One row: an upstream, or the walk, which adds up every name server that this server asked from the
// root down. The walk has no address, no transport and no state.
export type UpstreamView = {
  // The place in the answer. The settings can list one upstream twice, so no field names a row.
  id: string
  // The address and the port, or null for the walk.
  server: string | null
  // The suffix of a forward, or null for all other names.
  names: string | null
  transport: Tipped | null
  state: (Tipped & { ochre: boolean }) | null
  attempts: Attempts
}

export type UpstreamsView = {
  rows: UpstreamView[]
  // What the title row says of the time that the rows cover: the last hour, or the one start of all
  // the rows where a restart was less than an hour ago. Null where every row starts less than an hour
  // ago, at a time of its own, and where no row is there.
  covers: "hour" | { since: number } | null
  // The columns that show only where they say something.
  shows: {
    // Some names go to upstreams of their own.
    names: boolean
    // The transport and the state, which the walk alone does not have.
    upstreams: boolean
    // An attempt lost a race. A forwarder drops none where the server asks one at a time. The walk
    // asks a second name server where the first is slow, so it can drop some with the defaults.
    dropped: boolean
    // The rows start at different times, and one of them less than an hour ago.
    since: boolean
  }
}

// The route of the upstreams that take each name with no forward of its own.
const ORDINARY = "ordinary"

// Starts that are less than this apart are one start. A restart starts the rows a moment apart, and
// the screen gives a start to the minute.
const ONE_START_MS = 60_000

// How far a row can be under the window and still count as the last hour. The start of a full row
// comes from the clock of the server and moves in steps of 5 minutes, so just after a step it is
// 60 minutes old with no margin. Without this, a browser whose clock is a little behind reads each
// such step as a restart.
const CLOCK_TOLERANCE_MS = 2 * 60_000

// The words of each transport, which the donut of the transports has too.
const TRANSPORTS = new Set<string>(["udp", "tcp", "tls", "https", "h3", "quic"])

function transportOf(protocol: string): Tipped {
  const known = TRANSPORTS.has(protocol)
  return {
    word: known ? { key: `overview.transportParts.${protocol}.label`, values: {} } : protocol,
    info: { key: `overview.transportParts.${known ? protocol : "other"}.meaning`, values: {} },
  }
}

// The words of each state. An upstream that was silent or that rests needs attention, so both take
// ochre. The row alone does not say how bad it is: the others take the questions of a resting one,
// but where all the upstreams of a route rest, each question that the cache cannot answer fails.
const STATES = new Map<string, { name: string; ochre: boolean }>([
  ["in-use", { name: "inUse", ochre: false }],
  ["suspect", { name: "suspect", ochre: true }],
  ["resting", { name: "resting", ochre: true }],
])

function stateOf(state: string): Tipped & { ochre: boolean } {
  const known = STATES.get(state)
  if (!known) return { word: state, info: { key: "overview.upstreams.otherStateInfo", values: {} }, ochre: false }
  return {
    word: { key: `overview.upstreams.${known.name}`, values: {} },
    info: { key: `overview.upstreams.${known.name}Info`, values: {} },
    ochre: known.ochre,
  }
}

function viewOf(row: UpstreamRow, at: number): UpstreamView {
  return {
    id: String(at),
    server: row.upstream,
    names: row.route === ORDINARY ? null : row.route,
    transport: transportOf(row.protocol),
    state: stateOf(row.state),
    attempts: row,
  }
}

// `readAt` is the time that the answer arrived. A row covers the whole window where it starts about
// that long before. A start of the server, and a change of one upstream, start its counts again, so
// its row starts later.
export function upstreamsView({ upstreams, walk, window_seconds }: Upstreams, readAt: number): UpstreamsView {
  const rows = upstreams.map(viewOf)
  if (walk) rows.push({ id: "walk", server: null, names: null, transport: null, state: null, attempts: walk })
  const starts = rows.map((row) => row.attempts.since)
  const short = starts.filter((start) => readAt - start < window_seconds * 1000 - CLOCK_TOLERANCE_MS)
  const full = short.length < rows.length
  const first = Math.min(...starts)
  const together = !full && rows.length > 0 && Math.max(...starts) - first < ONE_START_MS
  return {
    rows,
    covers: full ? "hour" : together ? { since: first } : null,
    shows: {
      names: rows.some((row) => row.names !== null),
      upstreams: upstreams.length > 0,
      dropped: rows.some((row) => row.attempts.dropped > 0),
      since: short.length > 0 && !together,
    },
  }
}

// The panel. `panel` is that of the query, which keeps the last answer after a failed read, and
// `readAt` the time of that answer.
export function upstreamsPanel(panel: Panel<Upstreams>, readAt: number): Panel<UpstreamsView> {
  return { data: panel.data && upstreamsView(panel.data, readAt), problem: panel.problem }
}
