import { sameValue } from "../../lib/drafts/values.ts"

export type ListDiff<Entry> = { added: readonly Entry[]; removed: readonly Entry[] }

// What a new list has more and less than the list of now. An entry that comes twice counts twice.
export function listDiff<Entry>(old: readonly Entry[], next: readonly Entry[]): ListDiff<Entry> {
  return { added: without(next, old), removed: without(old, next) }
}

function without<Entry>(list: readonly Entry[], taken: readonly Entry[]): Entry[] {
  const left = [...taken]
  return list.filter((entry) => {
    const at = left.findIndex((other) => sameValue(other, entry))
    if (at === -1) return true
    left.splice(at, 1)
    return false
  })
}
