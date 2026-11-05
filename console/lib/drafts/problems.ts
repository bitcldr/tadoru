// The entry of a list of tables that a refusal of the server names, in
// blocking.toml or in clients.toml. A place names the entry at that place of
// the sent list, such as source[2].url or client[1].subnets. The server names
// a place only where its parser refuses a key or a value. A group of
// clients.toml can also go by its name, such as group.kids.sources, and the
// name is unique in the list (ADR-062). A rule of the server names the member
// alone, such as url, or the list alone, such as source. Those give null
// here, and the screen shows them above the list with the words of the
// server (ADR-040.6). The design is in docs/03-filter/02-blocklists.md, under
// "Change the sources", and in docs/03-filter/03-devices.md.

import type { Problem } from "../api/problem.ts"
import type { Keyed } from "./list-changes.ts"

export type ProblemEntry = { list: string; key: string; member: string | null }

const PLACE = /^([a-z_]+)\[(\d+)\](?:\.([a-z0-9_]+))?$/

// group.<name>.<member>: the name has the alphabet of the schema ClientsGroup.
// The member is the rest, as the server wrote it, and can be absent.
const GROUP_NAME = /^group\.([a-z0-9-]+)(?:\.(.+))?$/

// The entry that the refusal names, in the list that the save or the check
// sent. A removed row is not in that list, so it does not count. Only a list
// that the screen sent counts, and only a problem of `file`, such as
// "blocking.toml", or of no file.
export function entryOfProblem(
  problem: Pick<Problem, "setting" | "file">,
  sent: Readonly<Record<string, readonly Keyed[]>>,
  file: string,
): ProblemEntry | null {
  const { setting } = problem
  if (setting === undefined) return null
  if (problem.file !== undefined && problem.file.split("/").pop() !== file) return null
  const place = PLACE.exec(setting)
  if (place !== null) {
    const [, list = "", at = "", member] = place
    const entry = Object.hasOwn(sent, list) ? sent[list]?.[Number(at)] : undefined
    return entry === undefined ? null : { list, key: entry.key, member: member ?? null }
  }
  const named = GROUP_NAME.exec(setting)
  if (named === null || !Object.hasOwn(sent, "group")) return null
  const [, name, member] = named
  const entry = sent.group?.find((each) => each.entry.name === name)
  return entry === undefined ? null : { list: "group", key: entry.key, member: member ?? null }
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
