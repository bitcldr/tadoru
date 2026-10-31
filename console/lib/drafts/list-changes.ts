// The entries of a list of tables in a draft, each with a key of the console,
// and the changes of a list for the review: an add, a change, a move and a
// removal. The key is set at the read or at the add and never goes to the
// server. The review matches the entries of the read and of the draft by it,
// so a removal of the first entry does not read as a change of each entry
// after it (ADR-040.3, ADR-041). The design is in docs/03-filter/02-blocklists.md,
// under "Change the sources".

export type Entry = Readonly<Record<string, unknown>>

export type Keyed = { key: string; entry: Entry }

export type ListChange =
  | { kind: "add"; key: string; name: string }
  | { kind: "change"; key: string; name: string; members: string[] }
  // `from` is the place among the entries of the read that stay, and `to`
  // the place among the sent entries that stay, both counted from 1
  // (ADR-041).
  | { kind: "move"; key: string; name: string; from: number; to: number }
  | { kind: "remove"; key: string; name: string }

// The keys of one list: "source-1", "source-2", and so on.
export function keyMaker(prefix: string): () => string {
  let count = 0
  return () => {
    count += 1
    return `${prefix}-${count}`
  }
}

export function keyedOf(entries: readonly Entry[], next: () => string): Keyed[] {
  return entries.map((entry) => ({ key: next(), entry }))
}

// The entries to send, with no key.
export function plainEntries(list: readonly Keyed[]): Entry[] {
  return list.map((item) => item.entry)
}

// Two lists are the same where each entry has the same members, in the same
// order of entries. A member that is null is the same as a member left out,
// because the server reads both as the default.
export function sameEntries(a: readonly Entry[], b: readonly Entry[]): boolean {
  return a.length === b.length && a.every((entry, index) => sameEntry(entry, b[index] ?? {}))
}

// The list of a new read. Where it equals the old base by value, it keeps
// the keys of the old base, so a 409 or a read during the review does not
// show each entry as removed and added again. Else each entry takes a new
// key.
export function rekeyed(base: readonly Keyed[], read: readonly Entry[], next: () => string): Keyed[] {
  if (sameEntries(plainEntries(base), read)) {
    return read.map((entry, index) => ({ key: base[index]?.key ?? next(), entry }))
  }
  return keyedOf(read, next)
}

// `moves: false` is for a list that the console never reorders: block,
// allow and regex. It gives no move line and runs no search for moves.
export type ListOptions = { moves: boolean }

// The changes from the list of the read to the list of the draft. The lines
// follow the draft: for each entry, its move, then its change, and an add for
// a new entry. The removals come last, in the order of the read. A move is a
// change of order among the entries that stay: the entries outside the
// longest common subsequence of the keys. Its `from` is the place among the
// entries of the read that stay, and its `to` the place among the sent
// entries that stay. `moved` holds the keys that "Move up" and "Move down"
// moved. Where more than one subsequence is longest, the review takes one
// that leaves out those entries, so it keeps the order of the entries that
// the user did not move. The search runs only on the part between the keys
// that both orders share at their start and at their end.
export function listChanges(
  before: readonly Keyed[],
  after: readonly Keyed[],
  moved: ReadonlySet<string>,
  nameOf: (entry: Entry) => string,
  options: ListOptions = { moves: true },
): ListChange[] {
  const old = new Map(before.map((item) => [item.key, item]))
  const kept = new Set(after.map((item) => item.key))
  const stay = after.filter((item) => old.has(item.key)).map((item) => item.key)
  const order = before.filter((item) => kept.has(item.key)).map((item) => item.key)
  const from = new Map(order.map((key, index) => [key, index + 1]))
  const to = new Map(stay.map((key, index) => [key, index + 1]))
  const shifted = options.moves ? movedKeys(order, stay, moved) : new Set<string>()
  const lines: ListChange[] = []
  for (const item of after) {
    const name = nameOf(item.entry)
    const was = old.get(item.key)
    if (was === undefined) {
      lines.push({ kind: "add", key: item.key, name })
      continue
    }
    const place = { from: from.get(item.key) ?? 0, to: to.get(item.key) ?? 0 }
    // A move that ends at its own place shows no line.
    if (shifted.has(item.key) && place.from !== place.to) {
      lines.push({ kind: "move", key: item.key, name, ...place })
    }
    const members = changedMembers(was.entry, item.entry)
    if (members.length > 0) lines.push({ kind: "change", key: item.key, name, members })
  }
  for (const item of before) {
    if (!kept.has(item.key)) lines.push({ kind: "remove", key: item.key, name: nameOf(item.entry) })
  }
  return lines
}

// The keys outside a longest common subsequence of two orders of the same
// keys. The keys that both orders share at their start and at their end stay
// out of the search, so a list with no move costs one pass.
function movedKeys(a: readonly string[], b: readonly string[], moved: ReadonlySet<string>): Set<string> {
  let start = 0
  while (start < a.length && a[start] === b[start]) start += 1
  let end = 0
  while (end < a.length - start && a[a.length - 1 - end] === b[b.length - 1 - end]) end += 1
  const middleA = a.slice(start, a.length - end)
  const middleB = b.slice(start, b.length - end)
  if (middleA.length === 0) return new Set()
  const still = longestCommon(middleA, middleB, moved)
  return new Set(middleB.filter((key) => !still.has(key)))
}

// The keys of a longest common subsequence of two orders of the same keys.
// Among the longest, it takes one with the most keys outside `moved`.
function longestCommon(a: readonly string[], b: readonly string[], moved: ReadonlySet<string>): Set<string> {
  type Score = [number, number]
  const better = (x: Score, y: Score) => x[0] > y[0] || (x[0] === y[0] && x[1] > y[1])
  const table: Score[][] = Array.from({ length: a.length + 1 }, () =>
    Array.from({ length: b.length + 1 }, (): Score => [0, 0]),
  )
  for (let i = a.length - 1; i >= 0; i -= 1) {
    for (let j = b.length - 1; j >= 0; j -= 1) {
      const skipA = table[i + 1]?.[j] ?? [0, 0]
      const skipB = table[i]?.[j + 1] ?? [0, 0]
      let best: Score = better(skipB, skipA) ? skipB : skipA
      if (a[i] === b[j]) {
        const next = table[i + 1]?.[j + 1] ?? [0, 0]
        const take: Score = [next[0] + 1, next[1] + (moved.has(a[i] ?? "") ? 0 : 1)]
        if (!better(best, take)) best = take
      }
      const row = table[i]
      if (row !== undefined) row[j] = best
    }
  }
  const keys = new Set<string>()
  let i = 0
  let j = 0
  while (i < a.length && j < b.length) {
    const here = table[i]?.[j] ?? [0, 0]
    const next = table[i + 1]?.[j + 1] ?? [0, 0]
    const key = a[i] ?? ""
    if (key === b[j] && here[0] === next[0] + 1 && here[1] === next[1] + (moved.has(key) ? 0 : 1)) {
      keys.add(key)
      i += 1
      j += 1
    } else if (same(table[i + 1]?.[j], here)) {
      i += 1
    } else {
      j += 1
    }
  }
  return keys
}

function same(x: readonly number[] | undefined, y: readonly number[]): boolean {
  return x !== undefined && x[0] === y[0] && x[1] === y[1]
}

// The members whose values differ, in the order of the entry of the draft,
// then the members that it took out.
function changedMembers(old: Entry, now: Entry): string[] {
  const names = [...Object.keys(now), ...Object.keys(old).filter((name) => !Object.hasOwn(now, name))]
  return names.filter((name) => !sameValue(old[name], now[name]))
}

function sameEntry(a: Entry, b: Entry): boolean {
  const names = new Set([...Object.keys(a), ...Object.keys(b)])
  return [...names].every((name) => sameValue(a[name], b[name]))
}

function sameValue(a: unknown, b: unknown): boolean {
  return JSON.stringify(a ?? null) === JSON.stringify(b ?? null)
}
