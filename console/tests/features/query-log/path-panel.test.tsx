// The menu "Actions" of the path panel, PathPanel of features/query-log/path-panel.tsx: what each role
// and each row gets in it, its links, and the form of a rule, which gives the focus back to the menu.
// The rules are pure functions with their own tests. Each assert compares a text or a boolean.
import assert from "node:assert/strict"

import { QueryClientProvider } from "@tanstack/react-query"
import { render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { createRef } from "react"
import { beforeEach, test, vi } from "vitest"

import { PathPanel } from "@/features/query-log/path-panel"
import i18n from "@/i18n"
import type { Query } from "@/lib/api/queries"
import { makeQueryClient } from "@/lib/api/query-client"

import { json, problem } from "../../helpers.ts"
import { serve, session } from "../../page-mocks.tsx"

vi.mock("@tanstack/react-router", async (original) => (await import("../../page-mocks.tsx")).router(await original()))
vi.mock("@/components/nav/link", () => import("../../page-mocks.tsx"))
vi.mock("@/contexts/session", () => import("../../page-mocks.tsx"))
vi.mock("@/contexts/unsaved", () => import("../../page-mocks.tsx"))

const words = (key: string) => i18n.t(key)

const ROW: Query = {
  at: Date.UTC(2026, 10, 20, 12, 4, 31),
  id: 1,
  kind: "query",
  name: "example.com",
  qtype: 1,
  rcode: 0,
  answers: 2,
  elapsed_us: 14_213,
  source: "forwarded",
  policy: "applied",
  client: "192.0.2.30",
  client_name: "default",
  extended_errors: [],
}

beforeEach(() => void (session.role = "admin"))

function mount(row: Partial<Query> = {}) {
  serve(({ url }) => {
    if (url === "/api/clients") return json({ clients: [], groups: [], file: { client: [], group: [] } })
    return problem(404, { type: "about:blank", title: "Not Found" })
  })
  render(
    <QueryClientProvider client={makeQueryClient()}>
      <PathPanel
        row={{ ...ROW, ...row }}
        openedAt={ROW.at}
        range="1h"
        sort={{ sort: "time", order: "desc" }}
        onClose={() => undefined}
        opener={createRef<HTMLElement>()}
      />
    </QueryClientProvider>,
  )
}

const trigger = () => screen.getByRole("button", { name: words("queries.path.actions") })
async function items(user: ReturnType<typeof userEvent.setup>) {
  await user.click(trigger())
  return (await screen.findAllByRole("menuitem")).map((item) => item.textContent)
}

test("one menu holds what a user can do with the name and with the device", async () => {
  const user = userEvent.setup()
  mount()
  await waitFor(async () => {
    const texts = await items(user)
    if (texts.length < 4) await user.keyboard("{Escape}")
    assert.deepEqual(texts, [
      words("queries.rule.block"),
      words("queries.path.searchLists"),
      words("queries.path.nameDevice"),
      words("queries.path.byDevice"),
    ])
  })
  assert.equal(
    screen.getByRole("menuitem", { name: words("queries.path.nameDevice") }).getAttribute("href"),
    "/devices/?add=192.0.2.30",
  )
  assert.equal(
    screen.getByRole("menuitem", { name: words("queries.path.byDevice") }).getAttribute("href"),
    "/queries/?device=192.0.2.30",
  )
})

test("a viewer gets only what changes nothing", async () => {
  session.role = "viewer"
  mount()
  assert.deepEqual(await items(userEvent.setup()), [words("queries.path.searchLists"), words("queries.path.byDevice")])
})

test("a row with no name and no address has no menu", async () => {
  mount({ name: null, client: null })
  await screen.findByRole("dialog")
  assert.equal(screen.queryByRole("button", { name: words("queries.path.actions") }) === null, true)
})

test("the form of a rule opens from the menu, and gives the focus back to the menu", async () => {
  const user = userEvent.setup()
  mount()
  await user.click(trigger())
  await user.click(await screen.findByRole("menuitem", { name: words("queries.rule.block") }))
  await screen.findByRole("dialog", { name: words("queries.rule.block") })
  await user.keyboard("{Escape}")
  await waitFor(() => assert.equal(document.activeElement === trigger(), true))
})
