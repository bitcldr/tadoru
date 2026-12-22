import assert from "node:assert/strict"
import { test } from "node:test"

import { unnamedRows } from "../../../features/devices/seen.ts"
import { keyMaker } from "../../../lib/drafts/list-changes.ts"
import { addEntry, initialLists, removeEntry, withListsRead } from "../../../lib/drafts/lists-draft.ts"
import { listsOfRead } from "../../../lib/drafts/lists-read.ts"
import { DEVICE_LISTS } from "../../../features/devices/view.ts"

const SEEN = [
  { address: "192.0.2.10", queries: 90 },
  { address: "192.0.2.30", queries: 40 },
  { address: "2001:db8::30", queries: 7 },
]
const next = keyMaker("n")
const draft = () => {
  const file = { client: [{ name: "laptop", addresses: ["192.0.2.10"] }], group: [] }
  return withListsRead(initialLists(DEVICE_LISTS, "clients"), listsOfRead(DEVICE_LISTS, file), '"3.1"', keyMaker("d"))
    .state
}

test("the addresses that no device of the draft has, busiest first", () => {
  assert.deepEqual(unnamedRows(SEEN, draft()), SEEN.slice(1))
})

// A user names one address after the other, so a name that waits for the save counts.
test("a new device of the draft takes its address off the list, and a removal gives it back", () => {
  const named = addEntry(draft(), "client", { name: "tv", addresses: ["192.0.2.30"], subnets: ["2001:db8::/64"] }, next)
  assert.deepEqual(unnamedRows(SEEN, named), [])
  assert.deepEqual(unnamedRows(SEEN, removeEntry(named, "client", "d-1")), SEEN.slice(0, 1))
})
