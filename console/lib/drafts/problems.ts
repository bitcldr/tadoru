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

// One labelled value of where a refusal points: the key of its label in
// common.json, and the value as the server gave it.
export type ProblemPlace = { label: string; value: string }

// The file and the setting that a refusal names, in that order, each with its
// label. A refusal of clients.toml, such as a group that still names a removed
// source, then shows `clients.toml` and `group.kids.sources`, because the
// detail of the server names no group. The server sends the full path of the
// file, and the line gives its name alone, as the user knows it. A field that
// the server leaves out or leaves empty gives no line.
export function placeOfProblem(problem: Pick<Problem, "setting" | "file">): ProblemPlace[] {
  const places: ProblemPlace[] = []
  const file = problem.file?.split("/").pop()
  if (file) places.push({ label: "settings.list.file", value: file })
  if (problem.setting) places.push({ label: "settings.list.setting", value: problem.setting })
  return places
}
