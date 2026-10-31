// The entry of a list of tables that a refusal of the server names by its
// place, such as source[2].url or regex[0].pattern. The server names a place
// only where its parser refuses a key or a value. A rule of the server names
// the member alone, such as url, or the list alone, such as source. Those
// give null here, and the screen shows them above the list with the words of
// the server (ADR-040.6). The design is in docs/03-filter/02-blocklists.md,
// under "Change the sources".

import type { Problem } from "../api/problem.ts"
import type { Keyed } from "./list-changes.ts"

export type ProblemEntry = { list: string; key: string; member: string | null }

const PLACE = /^([a-z_]+)\[(\d+)\](?:\.([a-z0-9_]+))?$/

// The entry at the place of the refusal, in the list that the save or the
// check sent. A removed row is not in that list, so it does not count. Only
// a list that the screen sent counts, and only a problem of blocking.toml or
// of no file.
export function entryOfProblem(
  problem: Pick<Problem, "setting" | "file">,
  sent: Readonly<Record<string, readonly Keyed[]>>,
): ProblemEntry | null {
  const { setting, file } = problem
  if (setting === undefined) return null
  if (file !== undefined && file.split("/").pop() !== "blocking.toml") return null
  const match = PLACE.exec(setting)
  if (match === null) return null
  const [, list = "", place = "", member] = match
  const entry = Object.hasOwn(sent, list) ? sent[list]?.[Number(place)] : undefined
  return entry === undefined ? null : { list, key: entry.key, member: member ?? null }
}
