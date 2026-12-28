// The tab "Groups" of the Accounts page, rendered at its route: the list with its search, the panel of a
// group, "Add group", "Edit" and "Delete group", and each refusal at its place. The pure rules have their
// tests in group-view.test.ts. Each assert compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { beforeEach, onTestFinished, test, vi } from "vitest"

import { PageGuard } from "@/components/shell/page-guard"
import { useSession } from "@/contexts/session"
import { Accounts } from "@/features/accounts/page"
import i18n from "@/i18n"
import type { AccountGroup } from "@/lib/api/account-groups"

import { json, problem } from "../../helpers.ts"
import { callsTo, renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})

const toasts: [string, string][] = []
vi.mock("@/lib/feedback/toast", async (original) => ({
  ...(await original<typeof import("@/lib/feedback/toast")>()),
  saved: (message: string) => toasts.push(["saved", message]),
  info: (message: string) => toasts.push(["info", message]),
  failed: (refusal: { title: string }) => toasts.push(["failed", refusal.title]),
}))
beforeEach(() => {
  toasts.length = 0
})

const AT = Date.UTC(2026, 11, 28, 12) / 1000
const account = (id: string, name: string) => ({
  id,
  name,
  role: "operator",
  can_log_in: true,
  created_at: AT,
  updated_at: AT,
})
const ACCOUNTS = [{ ...account("1", "ada"), role: "admin" }, account("2", "grace"), account("3", "linus")]
const GROUP: AccountGroup = {
  id: "g1",
  name: "dns-team",
  role: "limited",
  members: [
    { id: "2", name: "grace" },
    { id: "3", name: "linus" },
  ],
  rights: { sections: [{ section: "blocking", level: "modify" }], zones: [{ zone: "home.lan.", level: "delete" }] },
  tag: '"t1"',
  created_at: AT,
  updated_at: AT,
}
const VIEWERS: AccountGroup = {
  ...GROUP,
  id: "g2",
  name: "viewers",
  role: "viewer",
  members: [],
  rights: { sections: [], zones: [] },
}

// The server holds the groups. `refuse` answers each write in place of the server.
function playGroups(start: AccountGroup[], refuse?: () => Response) {
  let groups = start
  const change = async (request: Request, id: string | undefined) => {
    const body = (await request.clone().json()) as Partial<AccountGroup>
    const made = { ...(groups.find((group) => group.id === id) ?? { ...VIEWERS, id: "g9" }), ...body }
    groups = [...groups.filter((group) => group.id !== made.id), made]
    return json(made, request.method === "POST" ? 201 : 200)
  }
  return serve((request, path) => {
    if (path === "/api/accounts") return json(ACCOUNTS)
    if (path === "/api/sessions") return json({ sessions: [] })
    if (path === "/api/tokens" || path === "/api/accounts/history") return json([])
    if (!path.startsWith("/api/account-groups")) return undefined
    if (request.method === "GET") return json(groups)
    if (refuse) return refuse()
    const [, , , id, , member] = path.split("/")
    if (member !== undefined) {
      const name = ACCOUNTS.find((each) => each.id === member)?.name ?? ""
      groups = groups.map((group) => {
        const others = group.members.filter((each) => each.id !== member)
        return { ...group, members: request.method === "PUT" ? [...others, { id: member, name }] : others }
      })
      return new Response(null, { status: 204 })
    }
    if (request.method === "DELETE") {
      groups = groups.filter((group) => group.id !== id)
      return new Response(null, { status: 204 })
    }
    return change(request, id)
  })
}

type User = ReturnType<typeof userEvent.setup>
const open = () => renderPage(Accounts, { route: "settings/accounts", at: "/settings/accounts/?tab=groups" })
const table = () => screen.findByRole("table", { name: words("groups.title") })
const namesShown = async () =>
  within(await table())
    .getAllByRole("button")
    .map((button) => button.textContent)
    .filter(Boolean)
const fieldOf = (scope: HTMLElement, key: string) => within(scope).getByLabelText<HTMLInputElement>(words(key))
const bodiesOf = (calls: Parameters<typeof callsTo>[0], method: string, path: string) =>
  Promise.all(callsTo(calls, method, path).map(async (call) => JSON.parse(String(call.init.body)) as unknown))
const activeLabel = () => document.activeElement?.getAttribute("aria-label")

async function pick(user: User, name: string, item: string) {
  await user.click(await screen.findByRole("button", { name: words("groups.actions", { name }) }))
  await user.click(await screen.findByRole("menuitem", { name: words(item) }))
}
async function openAdd(user: User) {
  await user.click(await screen.findByRole("button", { name: words("groups.add") }))
  return screen.findByRole("dialog", { name: words("groups.add") })
}
async function pickRole(user: User, form: HTMLElement, role: string) {
  await user.click(within(form).getByRole("combobox", { name: words("groups.role") }))
  await user.click(await screen.findByRole("option", { name: words(`role.${role}`) }))
}
const send = (user: User, form: HTMLElement, key: string) =>
  user.click(within(form).getByRole("button", { name: words(key) }))

test("the tab lists the groups with their role, members and rights, and the search finds a right", async () => {
  const user = userEvent.setup()
  playGroups([GROUP, VIEWERS])
  open()
  const rows = within(await table())
    .getAllByRole("row")
    .map((row) => [...row.children].slice(0, 4).map((cell) => (cell.firstChild?.firstChild ?? cell).textContent))
  assert.deepEqual(
    rows[0],
    ["name", "role", "members", "rights"].map((key) => words(`groups.${key}`)),
  )
  assert.equal(rows[1]?.[0], "dns-team")
  assert.deepEqual(rows[1]?.slice(1), [words("role.limited"), "2", "Blocking, 1 zone"])
  assert.deepEqual(rows[2]?.slice(1), [words("role.viewer"), "0", words("groups.none")])
  await user.type(screen.getByRole("searchbox", { name: words("groups.find") }), "blocking")
  assert.deepEqual(await namesShown(), ["dns-team"])
})

test("no group says what a group is for, with the button that adds one", async () => {
  const user = userEvent.setup()
  playGroups([])
  open()
  assert.equal((await screen.findByText(words("groups.empty"))).tagName, "P")
  const form = await openAdd(user)
  assert.equal(
    within(form)
      .getByRole("combobox", { name: words("groups.role") })
      .textContent?.startsWith("Limited"),
    true,
  )
  await user.type(fieldOf(form, "groups.name"), "night")
  await send(user, form, "groups.add")
  await waitFor(async () => assert.deepEqual(await namesShown(), ["night"]))
  await waitFor(() => assert.equal(document.activeElement?.textContent, words("groups.title")))
})

test("a list that does not read shows the words of the server and Try again", async () => {
  serve((_request, path) => {
    if (path === "/api/account-groups") {
      return problem(500, { type: "about:blank", title: "Internal", detail: "The group g7 does not read" })
    }
    return path === "/api/sessions" ? json({ sessions: [] }) : json(path === "/api/accounts" ? ACCOUNTS : [])
  })
  open()
  assert.equal((await screen.findByText("The group g7 does not read")).tagName, "P")
  assert.equal(screen.getAllByRole("button", { name: words("feedback.tryAgain") }).length, 1)
})

test("a row opens the group in its panel, with its members and each right", async () => {
  const user = userEvent.setup()
  playGroups([GROUP])
  open()
  await user.click(await screen.findByRole("button", { name: words("groups.open", { name: "dns-team" }) }))
  const panel = await screen.findByRole("dialog", { name: "dns-team" })
  for (const text of ["grace", "linus", "Blocking", "Change", "home.lan.", "Change and delete"]) {
    assert.equal(within(panel).getAllByText(text).length, 1, text)
  }
  assert.ok(panel.textContent?.includes(words("groups.limitedHelp")))
})

test("Add group starts with Limited, needs no password, and shows the new group", async () => {
  const user = userEvent.setup()
  const { calls } = playGroups([GROUP])
  open()
  await table()
  const form = await openAdd(user)
  assert.ok(form.textContent?.includes(words("groups.limitedHelp")))
  assert.equal(within(form).queryByLabelText(words("accounts.ownPassword")) === null, true)
  await user.type(fieldOf(form, "groups.name"), "night")
  await send(user, form, "groups.add")
  await waitFor(() => assert.deepEqual(toasts, [["saved", words("groups.added", { name: "night" })]]))
  assert.deepEqual(await bodiesOf(calls, "POST", "/api/account-groups"), [{ name: "night", role: "limited" }])
  await waitFor(async () => assert.deepEqual(await namesShown(), ["dns-team", "night"]))
})

test("a group of administrators asks for the password of the user, also after an edit", async () => {
  const user = userEvent.setup()
  const { calls } = playGroups([GROUP])
  open()
  await pick(user, "dns-team", "groups.edit")
  const form = await screen.findByRole("dialog", { name: words("groups.editTitle") })
  await pickRole(user, form, "admin")
  await user.type(fieldOf(form, "accounts.ownPassword"), "the password of ada")
  await send(user, form, "groups.save")
  await waitFor(() => assert.deepEqual(toasts, [["saved", words("groups.edited", { name: "dns-team" })]]))
  assert.deepEqual(await bodiesOf(calls, "PATCH", "/api/account-groups/g1"), [
    { role: "admin", proof: { password: "the password of ada" } },
  ])
  await waitFor(() => assert.equal(activeLabel(), words("groups.actions", { name: "dns-team" })))
})

test("an edit with no change sends nothing", async () => {
  const user = userEvent.setup()
  const { calls } = playGroups([GROUP])
  open()
  await pick(user, "dns-team", "groups.edit")
  await send(user, await screen.findByRole("dialog", { name: words("groups.editTitle") }), "groups.save")
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true))
  assert.equal(callsTo(calls, "PATCH", "/api/account-groups/g1").length, 0)
})

// Each refusal of "Add group", with the label of the field that shows its words, or null for the top.
const REFUSALS: [string, number, Record<string, string>, string, string | null][] = [
  [
    "a taken name",
    409,
    { type: "/problems/name-taken", title: "That name is taken" },
    "That name is taken",
    "groups.name",
  ],
  [
    "an invalid name",
    422,
    { type: "/problems/invalid-group", title: "No", detail: "A name has no space", setting: "name" },
    "A name has no space",
    "groups.name",
  ],
  [
    "too many groups",
    409,
    { type: "/problems/too-many-groups", title: "256 groups are the most" },
    "256 groups are the most",
    null,
  ],
  [
    "a missing proof",
    403,
    { type: "/problems/proof-needed", title: "Give your password", setting: "proof" },
    "Give your password",
    "accounts.ownPassword",
  ],
]
for (const [name, status, parts, text, field] of REFUSALS) {
  test(`${name} shows its words at its place, and the form keeps its values`, async () => {
    const user = userEvent.setup()
    playGroups([GROUP], () => problem(status, parts as { type: string; title: string }))
    open()
    await table()
    const form = await openAdd(user)
    await user.type(fieldOf(form, "groups.name"), "night")
    await send(user, form, "groups.add")
    const line = await within(form).findByText(text)
    if (field === null) {
      assert.equal(line.parentElement?.getAttribute("role"), "alert")
      await waitFor(() => assert.equal(document.activeElement === line.parentElement, true))
    } else {
      const input = fieldOf(form, field)
      const named = (input.getAttribute("aria-describedby") ?? "").split(" ")
      assert.equal(named.includes(line.id), true)
      await waitFor(() => assert.equal(document.activeElement === input, true))
    }
    assert.equal(fieldOf(form, "groups.name").value, "night")
    assert.deepEqual(toasts, [])
  })
}

test("Delete group says who loses what, takes the row away and gives the focus to the tab", async () => {
  const user = userEvent.setup()
  const { calls } = playGroups([GROUP, VIEWERS])
  open()
  await pick(user, "dns-team", "groups.delete")
  const question = await screen.findByRole("alertdialog", { name: words("groups.deleteTitle", { name: "dns-team" }) })
  assert.ok(question.textContent?.includes(words("groups.deleteText", { count: 2 })))
  await send(user, question, "groups.delete")
  await waitFor(async () => assert.deepEqual(await namesShown(), ["viewers"]))
  assert.deepEqual(toasts, [["saved", words("groups.deleted", { name: "dns-team" })]])
  assert.equal(callsTo(calls, "DELETE", "/api/account-groups/g1").length, 1)
  await waitFor(() => assert.equal(document.activeElement?.textContent, words("groups.title")))
})

test("a group that is gone says so and the list reads again, for an edit and for a delete", async () => {
  const user = userEvent.setup()
  const { calls } = playGroups([GROUP], () => problem(404, { type: "/problems/not-found", title: "No group" }))
  open()
  await pick(user, "dns-team", "groups.edit")
  const form = await screen.findByRole("dialog", { name: words("groups.editTitle") })
  await user.type(fieldOf(form, "groups.name"), "2")
  await send(user, form, "groups.save")
  await waitFor(() => assert.deepEqual(toasts, [["info", words("groups.gone")]]))
  await waitFor(() => assert.equal(callsTo(calls, "GET", "/api/account-groups").length, 2))
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true))
  await pick(user, "dns-team", "groups.delete")
  await send(user, await screen.findByRole("alertdialog"), "groups.delete")
  await waitFor(() => assert.equal(toasts.length, 2))
  await waitFor(() => assert.equal(callsTo(calls, "GET", "/api/account-groups").length, 3))
})

async function openPanel(user: User, name: string) {
  await user.click(await screen.findByRole("button", { name: words("groups.open", { name }) }))
  return screen.findByRole("dialog", { name })
}
async function openMemberForm(user: User, name: string) {
  await user.click(within(await openPanel(user, name)).getByRole("button", { name: words("groups.addMember") }))
  return screen.findByRole("dialog", { name: words("groups.addMemberTo", { name }) })
}
async function pickAccount(user: User, form: HTMLElement, name: string) {
  await user.click(await within(form).findByRole("combobox", { name: words("groups.account") }))
  await user.click(await screen.findByRole("option", { name }))
}
const membersOf = (panel: HTMLElement) =>
  within(panel)
    .getAllByRole("row")
    .slice(1)
    .map((row) => row.firstElementChild?.textContent)

test("Add member offers the accounts outside the group, and the panel comes back with the focus on it", async () => {
  const user = userEvent.setup()
  const { calls } = playGroups([{ ...GROUP, members: [{ id: "2", name: "grace" }] }])
  open()
  const form = await openMemberForm(user, "dns-team")
  assert.equal(within(form).queryByLabelText(words("accounts.ownPassword")) === null, true)
  await send(user, form, "groups.addMember")
  assert.equal((await within(form).findByText(words("groups.accountMissing"))).dataset.slot, "field-error")
  await user.click(within(form).getByRole("combobox", { name: words("groups.account") }))
  assert.deepEqual(
    (await screen.findAllByRole("option")).map((option) => option.textContent),
    ["ada", "linus"],
  )
  await user.click(await screen.findByRole("option", { name: "linus" }))
  await send(user, form, "groups.addMember")
  await waitFor(() =>
    assert.deepEqual(toasts, [["saved", words("groups.memberAdded", { account: "linus", name: "dns-team" })]]),
  )
  assert.deepEqual(await bodiesOf(calls, "PUT", "/api/account-groups/g1/members/3"), [{}])
  const panel = await screen.findByRole("dialog", { name: "dns-team" })
  await waitFor(() => assert.deepEqual(membersOf(panel), ["grace", "linus"]))
  await waitFor(() => assert.equal(document.activeElement?.textContent, words("groups.addMember")))
})

test("a group with every account says so and offers no account", async () => {
  const user = userEvent.setup()
  playGroups([{ ...GROUP, members: ACCOUNTS.map(({ id, name }) => ({ id, name })) }])
  open()
  const form = await openMemberForm(user, "dns-team")
  assert.equal((await within(form).findByText(words("groups.everyAccount"))).tagName, "P")
  assert.equal(within(form).queryByRole("button", { name: words("groups.addMember") }) === null, true)
})

test("a member of a group of administrators needs the password of the user", async () => {
  const user = userEvent.setup()
  const { calls } = playGroups([{ ...VIEWERS, role: "admin" }])
  open()
  const form = await openMemberForm(user, "viewers")
  await pickAccount(user, form, "grace")
  await user.type(fieldOf(form, "accounts.ownPassword"), "the password of ada")
  await send(user, form, "groups.addMember")
  await waitFor(() => assert.equal(toasts.length, 1))
  assert.deepEqual(await bodiesOf(calls, "PUT", "/api/account-groups/g2/members/2"), [
    { proof: { password: "the password of ada" } },
  ])
})

// Each refusal of "Add member" with the text that shows, and whether it is under "Your password".
const MEMBER_REFUSALS: [string, number, Record<string, string>, string, boolean][] = [
  [
    "too many groups",
    409,
    { type: "/problems/too-many-groups", title: "The account is in too many groups" },
    "The account is in too many groups",
    false,
  ],
  [
    "a group that does not read",
    409,
    { type: "/problems/group-unread", title: "The rights of the group do not read", detail: "this build" },
    "This server cannot read the rights of the group, so it takes no new member. Delete the group, or start the newer version of the server.",
    false,
  ],
  [
    "a missing proof",
    403,
    { type: "/problems/proof-needed", title: "Give your password", setting: "proof" },
    "Give your password",
    true,
  ],
]
for (const [name, status, parts, text, atPassword] of MEMBER_REFUSALS) {
  test(`Add member: ${name} shows its words at its place, and the account stays picked`, async () => {
    const user = userEvent.setup()
    playGroups([VIEWERS], () => problem(status, parts as { type: string; title: string }))
    open()
    const form = await openMemberForm(user, "viewers")
    await pickAccount(user, form, "grace")
    await send(user, form, "groups.addMember")
    const line = await within(form).findByText(text)
    const place = atPassword ? fieldOf(form, "accounts.ownPassword") : line.parentElement
    if (atPassword) {
      assert.equal((place?.getAttribute("aria-describedby") ?? "").split(" ").includes(line.id), true)
    } else assert.equal(place?.getAttribute("role"), "alert")
    await waitFor(() => assert.equal(document.activeElement === place, true))
    assert.equal(
      within(form)
        .getByRole("combobox", { name: words("groups.account") })
        .textContent?.startsWith("grace"),
      true,
    )
    assert.deepEqual(toasts, [])
  })
}

test("Take out asks first, takes the row away and gives the focus to Add member", async () => {
  const user = userEvent.setup()
  const { calls } = playGroups([GROUP])
  open()
  const panel = await openPanel(user, "dns-team")
  const button = within(panel).getAllByRole("button", { name: words("groups.takeOut") })[0] as HTMLElement
  await user.click(button)
  const title = { name: words("groups.takeOutTitle", { account: "grace", name: "dns-team" }) }
  await user.click(
    within(await screen.findByRole("alertdialog", title)).getByRole("button", { name: words("feedback.cancel") }),
  )
  await waitFor(() => assert.equal(document.activeElement === button, true))
  await user.click(button)
  await send(user, await screen.findByRole("alertdialog", title), "groups.takeOut")
  await waitFor(() => assert.deepEqual(membersOf(panel), ["linus"]))
  assert.equal(callsTo(calls, "DELETE", "/api/account-groups/g1/members/2").length, 1)
  assert.deepEqual(toasts, [["saved", words("groups.takenOut", { account: "grace", name: "dns-team" })]])
  await waitFor(() => assert.equal(document.activeElement?.textContent, words("groups.addMember")))
})

test("a member that is gone says so, for an add and for a Take out, and the groups read again", async () => {
  const user = userEvent.setup()
  const { calls } = playGroups([GROUP], () => problem(404, { type: "/problems/not-found", title: "Nothing" }))
  open()
  const form = await openMemberForm(user, "dns-team")
  await pickAccount(user, form, "ada")
  await send(user, form, "groups.addMember")
  await waitFor(() => assert.deepEqual(toasts, [["info", words("groups.memberGone")]]))
  await waitFor(() => assert.equal(callsTo(calls, "GET", "/api/account-groups").length, 2))
  const panel = await screen.findByRole("dialog", { name: "dns-team" })
  const takeOut = () => within(panel).getAllByRole<HTMLButtonElement>("button", { name: words("groups.takeOut") })[0]
  await waitFor(() => assert.equal(takeOut()?.disabled, false))
  await user.click(takeOut() as HTMLElement)
  await send(user, await screen.findByRole("alertdialog"), "groups.takeOut")
  await waitFor(() => assert.deepEqual(toasts[1], ["info", words("groups.notMember")]))
})

test("the search of a long list of members stays while the panel is open", async () => {
  const user = userEvent.setup()
  const members = Array.from({ length: 26 }, (_, at) => ({ id: `m${at}`, name: at < 3 ? `lab-${at}` : `user-${at}` }))
  playGroups([{ ...GROUP, members }])
  open()
  const panel = await openPanel(user, "dns-team")
  const search = () => within(panel).getByRole<HTMLInputElement>("searchbox", { name: words("groups.findMember") })
  assert.equal(membersOf(panel).length, 25)
  await user.type(search(), "lab")
  assert.deepEqual(membersOf(panel), ["lab-0", "lab-1", "lab-2"])
  await user.click(within(panel).getAllByRole("button", { name: words("groups.takeOut") })[0] as HTMLElement)
  await send(user, await screen.findByRole("alertdialog"), "groups.takeOut")
  await waitFor(() => assert.deepEqual(membersOf(panel), ["lab-1", "lab-2"]))
  assert.equal(search().value, "lab")
})

// The page behind the guard of the frame, which closes it when the account is no administrator any more.
function GuardedAccounts() {
  const session = useSession()
  return session === null ? null : (
    <PageGuard session={session}>
      <Accounts />
    </PageGuard>
  )
}

test("an administrator who leaves the last group that made them one sees the page close", async () => {
  const user = userEvent.setup()
  let admin = true
  serve((request, path) => {
    const identity = { id: "1", user: "ada", role: "viewer" }
    if (path === "/api/session") return json({ ...identity, csrf: "t", rights: { admin, sections: [], zones: [] } })
    if (!admin) return problem(403, { type: "/problems/forbidden", title: "Not allowed" })
    if (request.method === "DELETE") {
      admin = false
      return new Response(null, { status: 204 })
    }
    if (path === "/api/account-groups") return json([{ ...GROUP, role: "admin", members: [{ id: "1", name: "ada" }] }])
    if (path === "/api/sessions") return json({ sessions: [] })
    return json(path === "/api/accounts" ? ACCOUNTS : [])
  })
  renderPage(GuardedAccounts, { route: "settings/accounts", at: "/settings/accounts/?tab=groups" })
  const panel = await openPanel(user, "dns-team")
  await user.click(within(panel).getByRole("button", { name: words("groups.takeOut") }))
  await send(user, await screen.findByRole("alertdialog"), "groups.takeOut")
  assert.equal((await screen.findByText(words("accounts.adminOnly"))).textContent, words("accounts.adminOnly"))
  assert.equal(screen.queryByRole("dialog") === null, true)
  assert.deepEqual(toasts, [["saved", words("groups.takenOut", { account: "ada", name: "dns-team" })]])
})

async function openRights(user: User, name: string) {
  await user.click(within(await openPanel(user, name)).getByRole("button", { name: words("rights.edit") }))
  return screen.findByRole("dialog", { name: words("rights.editOf", { name }) })
}
async function pickLevel(user: User, form: HTMLElement, label: string, level: string) {
  await user.click(within(form).getByRole("combobox", { name: label }))
  await user.click(await screen.findByRole("option", { name: level }))
}
const levelIn = (form: HTMLElement, label: string) =>
  within(form).getByRole("combobox", { name: label }).querySelector("[data-slot=combobox-value]")?.textContent ??
  within(form).getByRole("combobox", { name: label }).textContent
const isClosed = (title: string) =>
  waitFor(() => assert.equal(screen.queryByRole("dialog", { name: title }) === null, true))

// The server holds one group with its rights and a tag. `answer` can refuse a save.
function playRights(start: AccountGroup, answer?: (attempt: number) => Response | undefined) {
  const held = { group: start }
  let attempt = 0
  const played = serve((request, path) => {
    if (path === "/api/accounts") return json(ACCOUNTS)
    if (path === "/api/sessions") return json({ sessions: [] })
    if (path === "/api/account-groups") return json([held.group])
    if (path !== "/api/account-groups/g1/rights") return json([])
    const refused = answer?.(attempt++)
    if (refused) return refused
    return (request.clone().json() as Promise<AccountGroup["rights"]>).then((rights) => {
      held.group = { ...held.group, rights, tag: '"t9"' }
      return json({ rights, tag: '"t9"' })
    })
  })
  return { ...played, held }
}
const RIGHTS_PATH = "/api/account-groups/g1/rights"
const STALE = () => problem(409, { type: "/problems/stale-rights", title: "The rights changed while you were looking" })

test("Edit rights sends the whole set with the tag, and the panel comes back with the new rights", async () => {
  const user = userEvent.setup()
  const { calls } = playRights({ ...GROUP, role: "viewer" })
  open()
  const form = await openRights(user, "dns-team")
  assert.ok(form.textContent?.includes(words("rights.roleGives", { role: "Viewer", level: "View" })))
  await pickLevel(user, form, "Query log", "View and clear")
  await pickLevel(user, form, words("rights.levelOf", { zone: "home.lan" }), "View")
  await user.click(within(form).getByRole("button", { name: words("rights.addZone") }))
  await waitFor(() => assert.equal(activeLabel(), words("rights.zoneName")))
  await user.keyboard("lab.lan{Escape}")
  await send(user, form, "rights.save")
  await waitFor(() => assert.deepEqual(toasts, [["saved", words("groups.rightsSaved", { name: "dns-team" })]]))
  assert.deepEqual(await bodiesOf(calls, "PUT", RIGHTS_PATH), [
    {
      sections: [
        { section: "blocking", level: "modify" },
        { section: "queries", level: "delete" },
      ],
      zones: [
        { zone: "home.lan.", level: "view" },
        { zone: "lab.lan", level: "view" },
      ],
    },
  ])
  assert.equal(new Headers(callsTo(calls, "PUT", RIGHTS_PATH)[0]?.init.headers).get("if-match"), '"t1"')
  const panel = await screen.findByRole("dialog", { name: "dns-team" })
  await waitFor(() => assert.equal(within(panel).getAllByText("View and clear").length, 1))
  await waitFor(() => assert.equal(document.activeElement?.textContent, words("rights.edit")))
})

test("a save with no change sends nothing, and a zone with no name stays in the form", async () => {
  const user = userEvent.setup()
  const { calls } = playRights(GROUP)
  open()
  const form = await openRights(user, "dns-team")
  await user.click(within(form).getByRole("button", { name: words("rights.addZone") }))
  await send(user, form, "rights.save")
  const line = await within(form).findByText(words("rights.zoneMissing"))
  const input = within(form).getByRole("combobox", { name: words("rights.zoneName") })
  assert.equal((input.getAttribute("aria-describedby") ?? "").split(" ").includes(line.id), true)
  await waitFor(() => assert.equal(document.activeElement === input, true))
  await user.click(
    within(form).getByRole("button", { name: words("rights.remove", { zone: words("rights.newZone") }) }),
  )
  await waitFor(() => assert.equal(document.activeElement?.textContent, words("rights.addZone")))
  await send(user, form, "rights.save")
  await isClosed(words("rights.editOf", { name: "dns-team" }))
  assert.equal(callsTo(calls, "PUT", RIGHTS_PATH).length, 0)
})

test("rights that somebody changed keep the edits, name the changes, and go with the new tag", async () => {
  const user = userEvent.setup()
  const { calls, held } = playRights(GROUP, (attempt) => (attempt === 0 ? STALE() : undefined))
  open()
  const form = await openRights(user, "dns-team")
  await pickLevel(user, form, "Blocking", "View")
  const theirs: AccountGroup["rights"] = { sections: [{ section: "cache", level: "view" }], zones: GROUP.rights.zones }
  held.group = { ...GROUP, rights: theirs, tag: '"t2"' }
  await send(user, form, "rights.save")
  const kept = words("rights.movedKept", { what: "Blocking", level: "Nothing", mine: "View" })
  const box = (await within(form).findByText(kept)).closest("[role=alert]")
  assert.ok(box?.textContent?.includes(words("rights.movedTo", { what: "Cache", level: "View" })))
  await waitFor(() => assert.equal(document.activeElement === box, true))
  assert.equal(levelIn(form, "Blocking")?.startsWith("View"), true)
  await send(user, form, "rights.save")
  await waitFor(() => assert.equal(toasts.length, 1))
  assert.deepEqual((await bodiesOf(calls, "PUT", RIGHTS_PATH))[1], {
    sections: [
      { section: "blocking", level: "view" },
      { section: "cache", level: "view" },
    ],
    zones: GROUP.rights.zones,
  })
  assert.equal(new Headers(callsTo(calls, "PUT", RIGHTS_PATH)[1]?.init.headers).get("if-match"), '"t2"')
})

test("a save whose answer got lost counts as saved at the next try", async () => {
  const user = userEvent.setup()
  const { held } = playRights(GROUP, STALE)
  open()
  const form = await openRights(user, "dns-team")
  await pickLevel(user, form, "Blocking", "Nothing")
  held.group = { ...GROUP, rights: { ...GROUP.rights, sections: [] }, tag: '"t2"' }
  await send(user, form, "rights.save")
  await waitFor(() => assert.deepEqual(toasts, [["saved", words("groups.rightsSaved", { name: "dns-team" })]]))
})

// A server whose first save lands with no answer. Each other save wants the tag of the read.
function playLostSave() {
  const held = { group: GROUP }
  let saves = 0
  const played = serve((request, path) => {
    if (path === "/api/accounts") return json(ACCOUNTS)
    if (path === "/api/sessions") return json({ sessions: [] })
    if (path === "/api/account-groups") return json([held.group])
    if (path !== RIGHTS_PATH) return json([])
    if (request.headers.get("if-match") !== held.group.tag) return STALE()
    return (request.clone().json() as Promise<AccountGroup["rights"]>).then((rights) => {
      const tag = `"s${(saves += 1)}"`
      held.group = { ...held.group, rights, tag }
      if (saves === 1) throw new TypeError("Failed to fetch")
      return json({ rights, tag })
    })
  })
  return { ...played, held }
}

test("after a save that landed with no answer, a level set back goes out again and is no change of others", async () => {
  const user = userEvent.setup()
  const { calls, held } = playLostSave()
  open()
  const form = await openRights(user, "dns-team")
  await pickLevel(user, form, "Cache", "Change")
  await send(user, form, "rights.save")
  await within(form).findByRole("alert")
  assert.equal(held.group.rights.sections.length, 2)
  await pickLevel(user, form, "Cache", "Nothing")
  await send(user, form, "rights.save")
  await waitFor(() => assert.deepEqual(toasts, [["saved", words("groups.rightsSaved", { name: "dns-team" })]]))
  const bodies = await bodiesOf(calls, "PUT", RIGHTS_PATH)
  assert.equal(bodies.length, 3)
  assert.deepEqual(bodies.at(-1), GROUP.rights)
  assert.deepEqual(held.group.rights, GROUP.rights)
})

test("a close after a save with no answer asks first, also with the levels set back", async () => {
  const user = userEvent.setup()
  playLostSave()
  open()
  const form = await openRights(user, "dns-team")
  await pickLevel(user, form, "Cache", "Change")
  await send(user, form, "rights.save")
  await within(form).findByRole("alert")
  await pickLevel(user, form, "Cache", "Nothing")
  await user.click(within(form).getByRole("button", { name: words("feedback.cancel") }))
  assert.equal(within(form).getAllByRole("button", { name: words("feedback.discardChanges") }).length, 1)
})

test("a long list of changes names each right that the form keeps, 10 others, and how many more", async () => {
  const user = userEvent.setup()
  const zones = Array.from({ length: 12 }, (_, at) => ({ zone: `z${at}.lan.`, level: "view" as const }))
  const { held } = playRights(GROUP, (attempt) => (attempt === 0 ? STALE() : undefined))
  open()
  const form = await openRights(user, "dns-team")
  await pickLevel(user, form, words("rights.levelOf", { zone: "home.lan" }), "View")
  held.group = { ...GROUP, rights: { sections: [], zones }, tag: '"t2"' }
  await send(user, form, "rights.save")
  const box = (await within(form).findByText(words("rights.changed"))).closest("[role=alert]") as HTMLElement
  const lines = within(box)
    .getAllByRole("listitem")
    .map((line) => line.textContent)
  assert.equal(lines.length, 12)
  assert.equal(lines[0], words("rights.movedKept", { what: "home.lan", level: "Nothing", mine: "View" }))
  assert.equal(lines.at(-1), words("rights.movedMore", { count: 3 }))
})

test("each refusal of the rights shows at its place, and the form keeps its values", async () => {
  const user = userEvent.setup()
  const answers = [
    problem(422, {
      type: "/problems/invalid-rights",
      title: "Those are not rights that this server can give",
      detail: "is not the name of a zone, such as home.lan",
      setting: "zones[1].zone",
    }),
    problem(409, { type: "/problems/too-many-rights", title: "The server holds too many rights on zones" }),
    problem(404, { type: "/problems/not-found", title: "No group" }),
  ]
  playRights(GROUP, (attempt) => answers[attempt])
  open()
  const form = await openRights(user, "dns-team")
  await user.click(within(form).getByRole("button", { name: words("rights.addZone") }))
  await user.keyboard("a..b{Escape}")
  const scrolls = vi.spyOn(Element.prototype, "scrollIntoView")
  onTestFinished(() => scrolls.mockRestore())
  await send(user, form, "rights.save")
  await within(form).findByText("a..b: is not the name of a zone, such as home.lan")
  const input = within(form).getByRole<HTMLInputElement>("combobox", { name: words("rights.zoneName") })
  await waitFor(() => assert.equal(document.activeElement === input, true))
  assert.equal((scrolls.mock.contexts.at(-1) as Element).textContent?.startsWith("a..b: "), true)
  await send(user, form, "rights.save")
  const line = await within(form).findByText("The server holds too many rights on zones")
  await waitFor(() => assert.equal(document.activeElement === line.parentElement, true))
  assert.equal(input.value, "a..b")
  await send(user, form, "rights.save")
  await waitFor(() => assert.deepEqual(toasts, [["info", words("groups.gone")]]))
  await isClosed(words("rights.editOf", { name: "dns-team" }))
})
