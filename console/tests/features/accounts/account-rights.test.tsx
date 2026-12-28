// "Rights" of an account on the Accounts page, the tab "Rights" of Your account, and the role "Limited" in the
// forms, rendered at their routes. The rules of the sum have their tests in rights-view.test.ts, and the form
// of the rights in groups.test.tsx. Each assert compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { cleanup, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeEach, test, vi } from "vitest"

import { Accounts } from "@/features/accounts/page"
import { YourAccount } from "@/features/accounts/your-account"
import i18n from "@/i18n"
import type { AccountRights } from "@/lib/api/accounts"

import { json, problem } from "../../helpers.ts"
import { callsTo, renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})
type User = ReturnType<typeof userEvent.setup>

const toasts: [string, string][] = []
vi.mock("@/lib/feedback/toast", async (original) => ({
  ...(await original<typeof import("@/lib/feedback/toast")>()),
  saved: (message: string) => toasts.push(["saved", message]),
  info: (message: string) => toasts.push(["info", message]),
}))
beforeEach(() => {
  toasts.length = 0
})

const AT = Date.UTC(2026, 11, 28, 12) / 1000
const account = (id: string, name: string, role: string) => ({
  id,
  name,
  role,
  can_log_in: true,
  created_at: AT,
  updated_at: AT,
})
type Set = AccountRights["own"]["rights"]
const NONE: Set = { sections: [], zones: [] }
const BLOCKING: Set = { sections: [{ section: "blocking", level: "modify" }], zones: [] }
const HOME: Set = { sections: [], zones: [{ zone: "home.lan.", level: "view" }] }
const GROUP = { id: "g1", name: "dns-team", role: "limited" as const, rights: BLOCKING }
const RIGHTS: AccountRights = {
  role: "limited",
  groups: [GROUP],
  own: { rights: HOME, tag: '"t1"' },
  effective: { admin: false, sections: BLOCKING.sections, zones: HOME.zones },
}
const PATH = "/api/accounts/2/rights"

// The server holds grace with her rights. A save changes them, and `answer` can take a request before it.
function play(start: AccountRights = RIGHTS, answer?: (request: Request) => Response | undefined) {
  const held = { rights: start, accounts: [account("1", "ada", "admin"), account("2", "grace", "limited")] }
  const net = serve((request, path) => {
    if (path === "/api/accounts") return json(held.accounts)
    if (path === "/api/sessions") return json({ sessions: [] })
    if (!path.endsWith("/rights")) return json([])
    const own = answer?.(request)
    if (own) return own
    if (request.method === "GET") return json(held.rights)
    return (request.clone().json() as Promise<Set>).then((rights) => {
      const own = { rights, tag: '"t2"' }
      held.rights = {
        ...held.rights,
        own,
        effective: { ...held.rights.effective, zones: rights.zones, sections: BLOCKING.sections },
      }
      return json(own)
    })
  })
  return { ...net, held }
}

async function openRights(user: User) {
  renderPage(Accounts, { route: "settings/accounts", at: "/settings/accounts/" })
  await user.click(await screen.findByRole("button", { name: words("accounts.actions", { name: "grace" }) }))
  await user.click(await screen.findByRole("menuitem", { name: words("rights.title") }))
  return screen.findByRole("dialog", { name: words("rights.of", { name: "grace" }) })
}
async function openForm(user: User, panel: HTMLElement) {
  await user.click(await within(panel).findByRole("button", { name: words("rights.editOwn") }))
  return screen.findByRole("dialog", { name: words("rights.editOwnOf", { name: "grace" }) })
}
async function pickLevel(user: User, form: HTMLElement, label: string, level: string) {
  await user.click(within(form).getByRole("combobox", { name: label }))
  await user.click(await screen.findByRole("option", { name: level }))
}
const save = (user: User, form: HTMLElement) =>
  user.click(within(form).getByRole("button", { name: words("rights.save") }))
// The level and the givers of each row. The givers stand under the part or the zone.
const rowsOf = async (box: HTMLElement) =>
  within(await within(box).findByRole("table", { name: words("rights.title") }))
    .getAllByRole("row")
    .slice(1)
    .map((row) => {
      const [what, level] = within(row).getAllByRole("cell")
      return [level?.textContent, what?.textContent?.split(`${words("rights.from")} `)[1]]
    })

test("the panel of an account that is off says so above its rights, and the panel of another one does not", async () => {
  const user = userEvent.setup()
  const { held } = play()
  held.accounts = held.accounts.map((each) => (each.id === "2" ? { ...each, disabled_at: AT } : each))
  const panel = await openRights(user)
  const line = await within(panel).findByText(words("rights.off"))
  const table = within(panel).getByRole("table", { name: words("rights.title") })
  assert.equal(Boolean(line.compareDocumentPosition(table) & Node.DOCUMENT_POSITION_FOLLOWING), true)
  cleanup()
  play()
  const other = await openRights(user)
  assert.equal((await rowsOf(other)).length, 2)
  assert.equal(within(other).queryAllByText(words("rights.off")).length, 0)
})

test("Rights of an account shows what it can do, what gives each right, its groups and its own rights", async () => {
  const user = userEvent.setup()
  play()
  const panel = await openRights(user)
  assert.deepEqual(await rowsOf(panel), [
    ["Change", "Group dns-team"],
    ["View", "Own right"],
  ])
  assert.equal(within(panel).getAllByText("dns-team").length, 1)
  assert.equal(within(panel).getAllByText("1 zone").length, 1)
})

test("Edit own rights holds the own rights alone, and the panel comes back with the new sum", async () => {
  const user = userEvent.setup()
  const { calls } = play()
  const panel = await openRights(user)
  const form = await openForm(user, panel)
  assert.equal(within(form).getByRole("combobox", { name: "Blocking" }).textContent?.startsWith("Nothing"), true)
  await pickLevel(user, form, words("rights.levelOf", { zone: "home.lan" }), "Change")
  await save(user, form)
  await waitFor(() => assert.deepEqual(toasts, [["saved", words("rights.savedAccount", { name: "grace" })]]))
  const [put] = callsTo(calls, "PUT", PATH)
  assert.deepEqual(await new Response(put?.init.body).json(), {
    sections: [],
    zones: [{ zone: "home.lan.", level: "modify" }],
  })
  assert.equal(new Headers(put?.init.headers).get("if-match"), '"t1"')
  await waitFor(async () => assert.deepEqual((await rowsOf(panel))[1], ["Change", "Own right"]))
  await waitFor(() => assert.equal(document.activeElement?.textContent, words("rights.editOwn")))
})

test("own rights that somebody changed keep the edits, and go with the new tag", async () => {
  const user = userEvent.setup()
  let saves = 0
  const { calls, held } = play(RIGHTS, (request) =>
    request.method === "PUT" && (saves += 1) === 1
      ? problem(409, { type: "/problems/stale-rights", title: "The rights changed" })
      : undefined,
  )
  const form = await openForm(user, await openRights(user))
  await pickLevel(user, form, "Cache", "View")
  held.rights = { ...RIGHTS, own: { rights: NONE, tag: '"t7"' } }
  await save(user, form)
  await within(form).findByText(words("rights.movedTo", { what: "home.lan", level: "Nothing" }))
  await save(user, form)
  await waitFor(() => assert.equal(toasts.length, 1))
  const put = callsTo(calls, "PUT", PATH)[1]
  assert.deepEqual(await new Response(put?.init.body).json(), {
    sections: [{ section: "cache", level: "view" }],
    zones: [],
  })
  assert.equal(new Headers(put?.init.headers).get("if-match"), '"t7"')
})

test("an account that is gone says so at the save, and the form and the panel close", async () => {
  const user = userEvent.setup()
  const { held } = play(RIGHTS, (request) =>
    request.method === "PUT" ? problem(404, { type: "about:blank", title: "No account" }) : undefined,
  )
  const form = await openForm(user, await openRights(user))
  await pickLevel(user, form, "Cache", "View")
  held.accounts = held.accounts.slice(0, 1)
  await save(user, form)
  await waitFor(() => assert.deepEqual(toasts, [["info", words("accounts.gone")]]))
  await waitFor(() => assert.equal(screen.queryAllByRole("dialog").length, 0))
  await waitFor(() => assert.equal(document.activeElement?.textContent, words("accounts.title")))
})

test("rights that do not read show the words of the server, with Try again", async () => {
  const user = userEvent.setup()
  let reads = 0
  play(RIGHTS, () =>
    (reads += 1) === 1 ? problem(500, { type: "/problems/unread", title: "A right does not read" }) : undefined,
  )
  const panel = await openRights(user)
  await within(panel).findByText("A right does not read")
  assert.equal(within(panel).queryAllByRole("button", { name: words("rights.editOwn") }).length, 0)
  await user.click(within(panel).getByRole("button", { name: words("feedback.tryAgain") }))
  assert.equal((await rowsOf(panel)).length, 2)
})

test("an administrator by a group can do everything, and the panel names the group", async () => {
  const user = userEvent.setup()
  play({
    ...RIGHTS,
    groups: [{ ...GROUP, name: "root-team", role: "admin" }],
    effective: { admin: true, ...NONE },
  })
  const panel = await openRights(user)
  await within(panel).findByText(words("rights.everything", { name: "grace" }))
  assert.equal(within(panel).getAllByText("This comes from: Group root-team.").length, 1)
  assert.equal(within(panel).queryAllByRole("table").length, 0)
  const form = await openForm(user, panel)
  assert.equal(within(form).getAllByText(words("rights.roleGivesAll", { role: "Administrator" })).length, 1)
})

test("an account with no right says what to do, and a long sum has a search", async () => {
  const user = userEvent.setup()
  const { held } = play({
    ...RIGHTS,
    groups: [],
    own: { rights: NONE, tag: "t" },
    effective: { admin: false, ...NONE },
  })
  const panel = await openRights(user)
  await within(panel).findByText(words("rights.canNothing", { name: "grace" }))
  await user.keyboard("{Escape}")
  await waitFor(() => assert.equal(screen.queryAllByRole("dialog").length, 0))
  const zones = Array.from({ length: 30 }, (_, at) => ({ zone: `z${at}.lan.`, level: "view" as const }))
  held.rights = {
    ...RIGHTS,
    own: { rights: { sections: [], zones }, tag: "t" },
    effective: { ...RIGHTS.effective, zones },
  }
  await user.click(screen.getByRole("button", { name: words("accounts.actions", { name: "grace" }) }))
  await user.click(await screen.findByRole("menuitem", { name: words("rights.title") }))
  const long = await screen.findByRole("dialog", { name: words("rights.of", { name: "grace" }) })
  assert.equal((await rowsOf(long)).length, 25)
  await user.type(within(long).getByRole("searchbox", { name: words("rights.find") }), "z29")
  assert.deepEqual(await rowsOf(long), [["View", "Own right"]])
})

test("the tab Rights of Your account shows the own sum with no change, from the id of the user", async () => {
  const { calls } = play()
  renderPage(YourAccount, { route: "account", at: "/account/?tab=rights" })
  const panel = await screen.findByRole("tabpanel", { name: words("rights.title") })
  assert.equal((await rowsOf(panel)).length, 2)
  assert.equal(within(panel).queryAllByRole("button").length, 0)
  assert.equal(callsTo(calls, "GET", "/api/accounts/1/rights").length, 1)
})

test("the role Limited is a choice of a new account and of an edit, and its help says what comes next", async () => {
  const user = userEvent.setup()
  play()
  renderPage(Accounts, { route: "settings/accounts", at: "/settings/accounts/" })
  await screen.findByRole("table", { name: words("accounts.title") })
  await user.click(screen.getByRole("button", { name: words("accounts.new") }))
  const made = await screen.findByRole("dialog", { name: words("accounts.new") })
  assert.equal(within(made).queryAllByText(words("accounts.limitedHelp")).length, 0)
  await pickLevel(user, made, words("accounts.role"), words("role.limited"))
  const help = within(made).getByText(words("accounts.limitedHelp"))
  const role = within(made).getByRole("combobox", { name: words("accounts.role") })
  assert.equal(role.getAttribute("aria-describedby"), help.id)
})
