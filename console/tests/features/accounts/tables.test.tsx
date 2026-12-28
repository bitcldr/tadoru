// The accounts and tokens tables of features/accounts/table.tsx and tokens.tsx on DataTable,
// rendered. The page makes the actions of the rows
// anew when a read or a change starts or ends. An open menu of a row then stays open, as the menus of the
// devices tables do.
import assert from "node:assert/strict"

import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import type { ReactNode } from "react"
import { test, vi } from "vitest"

import { AccountTable, type RowActions } from "@/features/accounts/table"
import { TokenTable } from "@/features/accounts/tokens"
import type { AccountViewRow, TokenViewRow } from "@/features/accounts/view"

vi.mock("@/components/nav/link", () => ({
  NavLink: ({ children, className }: { children: ReactNode; className?: string }) => (
    <a href="/account/" className={className}>
      {children}
    </a>
  ),
}))

const role = (key: string) => ({ key, values: {} })

const ACCOUNTS: AccountViewRow[] = [
  {
    id: "a1",
    name: "ada",
    label: "ada",
    mine: true,
    display: null,
    role: role("role.admin"),
    password: role("accounts.passwordSet"),
    off: false,
    factor: false,
    changed: "11-20 12:04",
  },
  {
    id: "a2",
    name: "grace",
    label: "grace",
    mine: false,
    display: "Grace Hopper",
    role: role("role.operator"),
    password: role("accounts.passwordSet"),
    off: false,
    factor: false,
    changed: "11-20 11:02",
  },
]

const TOKEN: TokenViewRow = {
  id: "tk_7f3a9c",
  label: "Backups",
  account: "ada",
  made: "2026-11-20 12:04",
  ends: role("tokens.noEnd"),
  mark: null,
  lastUsed: role("tokens.notUsed"),
  madeBy: role("tokens.madeByItself"),
  detail: { made: "2026-11-20 12:04:00", ends: role("tokens.noEnd"), lastUsed: role("tokens.notUsed") },
}
const TOKENS: TokenViewRow[] = [TOKEN, { ...TOKEN, id: "tk_19be02", label: null, account: "grace" }]

function actions(log: string[], name: string, waiting = false): RowActions {
  return {
    onEdit: (id) => log.push(`${name} edit ${id}`),
    onRights: (id) => log.push(`${name} edit ${id}`),
    onPassword: (id) => log.push(`${name} password ${id}`),
    onRemoveFactor: (id) => log.push(`${name} factor ${id}`),
    onNewToken: (id) => log.push(`${name} token ${id}`),
    onSessions: (id) => log.push(`${name} sessions ${id}`),
    sessionsTab: { current: null },
    onEndSessions: (id) => log.push(`${name} end sessions ${id}`),
    onSwitch: (id, off) => log.push(`${name} switch ${id} ${off}`),
    onRemove: (id) => log.push(`${name} remove ${id}`),
    waiting,
  }
}

test("an open menu of an account stays open when the page gives new actions", async () => {
  const user = userEvent.setup()
  const log: string[] = []
  const view = render(<AccountTable rows={ACCOUNTS} actions={actions(log, "first")} />)
  // The header row, then one row for each account.
  assert.equal(within(screen.getByRole("table", { name: "Accounts" })).getAllByRole("row").length, 3)
  await user.click(screen.getByRole("button", { name: "Actions for grace" }))
  await screen.findByRole("menuitem", { name: "Edit" })
  view.rerender(<AccountTable rows={ACCOUNTS} actions={actions(log, "second")} />)
  assert.equal(screen.queryAllByRole("menuitem", { name: "Edit" }).length, 1, "the menu closed")
  await user.click(screen.getByRole("menuitem", { name: "Edit" }))
  assert.deepEqual(log, ["second edit a2"])
})

test("the menu of a token stays mounted while a read runs and ends, and revokes with the newest action", async () => {
  const user = userEvent.setup()
  const revoked: string[] = []
  const table = (name: string, waiting: boolean) => (
    <TokenTable rows={TOKENS} onRevoke={(row) => revoked.push(`${name} ${row.id}`)} waiting={waiting} />
  )
  const view = render(table("first", false))
  const button = screen.getByRole<HTMLButtonElement>("button", { name: "Actions for the token tk_19be02" })
  // A button that mounts again is a new element, and the old one leaves the page. Then the focus
  // that the question gives back after it closes finds no button.
  view.rerender(table("second", true))
  assert.equal(button.isConnected, true, "the button of the row mounted again")
  assert.equal(button.disabled, true)
  view.rerender(table("third", false))
  assert.equal(button.isConnected, true, "the button of the row mounted again")
  await user.click(button)
  await screen.findByRole("menuitem", { name: "Revoke" })
  view.rerender(table("fourth", false))
  await user.click(screen.getByRole("menuitem", { name: "Revoke" }))
  assert.deepEqual(revoked, ["fourth tk_19be02"])
})

test("a click on the row of another account opens its form, and the row of the user opens nothing", async () => {
  const user = userEvent.setup()
  const log: string[] = []
  const view = render(<AccountTable rows={ACCOUNTS} actions={actions(log, "page")} />)
  await user.click(screen.getByRole("cell", { name: "Grace Hopper" }))
  assert.deepEqual(log, ["page edit a2"])
  assert.equal(screen.queryByRole("button", { name: "Edit ada" }) === null, true)
  view.rerender(<AccountTable rows={ACCOUNTS} actions={actions(log, "page", true)} />)
  await user.click(screen.getByRole("cell", { name: "Grace Hopper" }))
  assert.deepEqual(log, ["page edit a2"], "a row opens while the page reads")
})
