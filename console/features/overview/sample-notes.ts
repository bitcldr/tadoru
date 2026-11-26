// The notes that say a figure rests on a sample of the query log, which `keep_one_row_in` makes.
// The counts of the hours stay exact, so only the top lists and the devices of an hour carry them.
import type { Kept, TopRanks } from "../../lib/api/stats.ts"
import type { Phrase } from "../../lib/phrase.ts"

// How the rows behind a list or an hour were kept, as the server says it. A read of a server that
// leaves the fields out counts as `all`.
export type Sampled = Partial<Pick<TopRanks, "kept" | "one_in">>

// The note under the rows of a list whose rows stand for more than themselves: `one_in` names N,
// and `mixed` names none, because the rows of the range were kept under more than one N. A
// `one_in` with no N is a defect of the server, and gets the line with no cause. `all` and
// `counts_alone` give none: with no row there is nothing to estimate (`aloneNote` covers it).
export function sampleNote({ kept, one_in }: Sampled): Phrase | null {
  if (kept === "mixed") return { key: "overview.sample.mixed", values: {} }
  if (kept !== "one_in") return null
  if (one_in === undefined) return { key: "overview.sample.unknown", values: {} }
  return { key: "overview.sample.one", values: { n: one_in } }
}

// The note of a list that no row of the range names, because the log kept none. It is a note of
// loss, so it shows only where no note of the hours does, and it can show beside the rows that a
// transfer or an update leaves.
export function aloneNote({ kept }: Sampled): Phrase | null {
  return kept === "counts_alone" ? { key: "overview.sample.alone", values: {} } : null
}

// An hour whose devices rest on kept rows: it has a count, and its rows were not all of its queries.
export function isSampledHour(kept: Kept | undefined, devices: number | null): boolean {
  return kept !== undefined && kept !== "all" && devices !== null
}
