// The zones table of features/zones/table.tsx on DataTable, rendered (task 12 of
// docs/07-parity/07-audit-fixes.md). The page makes a new onRemove at each render, and an open
// menu of a row stays open when the table draws again, as the menus of the devices tables do.
import assert from "node:assert/strict"

import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import type { ReactNode } from "react"
import { test, vi } from "vitest"

import { ZoneTable } from "@/features/zones/table"
import type { ZoneListRow } from "@/features/zones/view"
import type { Role } from "@/lib/session/store"

vi.mock("@/components/nav/link", () => ({
  NavLink: ({ children, className }: { children: ReactNode; className?: string }) => (
    <a href="/zones/" className={className}>
      {children}
    </a>
  ),
}))

const word = (key: string) => ({ key, values: {} })

// The role of the session. A viewer sees no menu, and an admin sees the menu of each row.
const VIEWER: Role = "viewer"
const ADMIN: Role = "admin"

const ROWS: ZoneListRow[] = [
  {
    id: "home",
    name: "home.arpa",
    kind: word("zones.kindWord.primary"),
    state: { word: word("zones.stateWord.dynamic"), color: "pine" },
    records: 42,
    serial: 2026112001,
    reason: null,
    forgottenFreeze: null,
    rawKind: "primary",
    rawState: "dynamic",
  },
  {
    id: "lab",
    name: "lab.example",
    kind: word("zones.kindWord.primary"),
    state: { word: word("zones.stateWord.atFiles"), color: "crimson" },
    records: null,
    serial: null,
    reason: "The journal of the zone could not be written.",
    forgottenFreeze: null,
    rawKind: "primary",
    rawState: "static",
  },
]

test("each zone is a row with its cells, and the words of the server under its row", () => {
  render(<ZoneTable rows={ROWS} role={VIEWER} onRemove={() => undefined} />)
  const table = screen.getByRole("table", { name: "Zones" })
  const heads = within(table)
    .getAllByRole("columnheader")
    .map((head) => head.textContent)
  assert.deepEqual(heads, ["Name", "Kind", "State", "Records", "Serial"])
  // The group of the header row, then one group for each zone.
  const [, home, lab, ...more] = within(table).getAllByRole("rowgroup")
  assert.ok(home && lab)
  assert.equal(more.length, 0)
  assert.equal(within(home).getAllByRole("row").length, 1)
  const labRows = within(lab).getAllByRole("row")
  assert.equal(labRows.length, 2)
  assert.equal(labRows[1]?.textContent, "The journal of the zone could not be written.")
})

test("an open menu of a row stays open when the page draws the table again", async () => {
  const user = userEvent.setup()
  const removed: string[] = []
  const view = render(<ZoneTable rows={ROWS} role={ADMIN} onRemove={(row) => removed.push(`first ${row.id}`)} />)
  await user.click(screen.getByRole("button", { name: "More actions for home.arpa" }))
  await screen.findByRole("menuitem", { name: "Remove zone" })
  // The page draws again, as after a read, with a new function.
  view.rerender(<ZoneTable rows={ROWS} role={ADMIN} onRemove={(row) => removed.push(`second ${row.id}`)} />)
  assert.equal(screen.queryAllByRole("menuitem", { name: "Remove zone" }).length, 1, "the menu closed")
  await user.click(screen.getByRole("menuitem", { name: "Remove zone" }))
  assert.deepEqual(removed, ["second home"])
})
