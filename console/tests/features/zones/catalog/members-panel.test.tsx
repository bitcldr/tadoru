// The panel "Members" of the page of a catalog zone, features/zones/catalog/members-panel.tsx,
// on the page of the route /zones/<id>/. The members come with the read of the zone. Each assert
// compares a text or a count, never an element: a check of the focus or of a closed drawer tests
// the element with ===, because a failed assert.equal prints the elements of happy-dom, and that
// print can take all the memory of the worker.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { ZonePage } from "@/features/zones/zone-page"
import * as session from "@/lib/session/store"

import { english, headersOf, json, problem } from "../../../helpers.ts"
import { callsTo, documentAnswer, documentSettled, renderPage, serve } from "../../../render-page.tsx"

const words = (key: string, values: Record<string, string> = {}) =>
  Object.entries(values).reduce((text, [name, value]) => text.replaceAll(`{{${name}}}`, value), String(english(key)))

type Member = {
  zone: string
  name: string
  label: string
  groups: string[]
  coo: string | null
  salt: number
  meets?: string
}

const member = (parts: Partial<Member> = {}): Member => ({
  zone: "example-com",
  name: "example.com.",
  label: "a1",
  groups: [],
  coo: null,
  salt: 0,
  ...parts,
})

// The catalog zone catalog.invalid. with its members, as GET /api/zones/catalog gives it.
function catalogZone(members: Member[], parts: Record<string, unknown> = {}) {
  return {
    id: "catalog",
    name: "catalog.invalid.",
    kind: "catalog",
    state: "static",
    enabled: true,
    serial: 3,
    replication: { transfer: { allow: [] }, notify: null },
    catalog: { members },
    ...parts,
  }
}

// The server of one catalog zone: the document, the zone and its records.
function playCatalog(zone: ReturnType<typeof catalogZone>) {
  return serve((_, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === "/api/zones") return json([zone])
    if (path === "/api/zones/catalog") return json(zone, 200, { etag: '"3.zone"' })
    if (path === "/api/zones/catalog/records") return json({ records: [], version: "v1", zone: "catalog" })
    return undefined
  })
}

async function openPanel() {
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/catalog/" })
  await documentSettled(queryClient, "loaded")
  const heading = await screen.findByRole("heading", { name: new RegExp(`^${words("zones.catalog.members")} `) })
  const panel = heading.closest("section")
  assert.ok(panel)
  return panel
}

test("the table holds each member in the order of the read, with its groups, its label and its marks", async () => {
  playCatalog(
    catalogZone([
      member({ zone: "lab", name: "lab.example.", label: "b2", groups: ["one", "two"] }),
      member({ zone: "m161296", name: "m161296.example.", label: "c3", salt: 1, meets: "m1335177.example." }),
      member({ label: "d4", coo: "other.invalid." }),
    ]),
  )
  const panel = await openPanel()
  assert.equal(within(panel).getByRole("heading").textContent, `${words("zones.catalog.members")} 3`)
  const rows = within(panel).getAllByRole("row").slice(1)
  assert.deepEqual(
    rows.map((row) =>
      within(row)
        .getAllByRole("link")
        .map((link) => link.textContent),
    ),
    [["lab.example"], ["m161296.example"], ["example.com"]],
  )
  const [lab, salted, moving] = rows
  assert.ok(lab && salted && moving)
  // The id under the name, where the name does not give it: lab.example gives lab-example.
  assert.equal(within(lab).getAllByText("lab").length, 1)
  assert.deepEqual(
    within(lab)
      .getAllByRole("listitem")
      .map((item) => item.textContent),
    ["one", "two"],
  )
  assert.equal(within(salted).getAllByText(words("zones.catalog.salt", { name: "m1335177.example" })).length, 1)
  assert.equal(within(moving).getAllByText(words("zones.catalog.moving", { name: "other.invalid" })).length, 1)
  // No group gives a dash.
  assert.equal(within(moving).getAllByText("–").length, 1)
  assert.equal(within(moving).getAllByText("d4").length, 1)
})

test("a catalog zone with no member says so", async () => {
  playCatalog(catalogZone([]))
  const panel = await openPanel()
  assert.equal(within(panel).queryAllByRole("table").length, 0)
  assert.equal(within(panel).getAllByText(words("zones.catalog.empty")).length, 1)
})

for (const [serving, key] of [
  ["off", "zones.catalog.off"],
  ["stopped", "zones.catalog.stopped"],
] as const) {
  test(`a catalog zone that is ${serving} keeps its members, with the line that no secondary can read it`, async () => {
    playCatalog(catalogZone([member()], { serving, enabled: serving !== "off" }))
    const panel = await openPanel()
    assert.equal(within(panel).getAllByText(words(key)).length, 1)
    assert.equal(within(panel).getAllByRole("link", { name: "example.com" }).length, 1)
  })
}

// The server of the writes: the catalog zone catalog.invalid. with its members, the free primaries
// (example.org. unless the test names others), the primary lab that the second catalog zone lists,
// and that catalog zone. Each change moves the revision, which the tag of each read names. `patch`
// answers each PATCH of a member before the server applies it, and `second` answers the read of the
// second catalog zone. A test that takes a primary out of `primaries` deletes that zone. As the
// server does, each row of the list names in `member_of` the catalog zone that lists the primary.
type Server = { revision: number; members: Member[]; primaries: string[]; third: boolean }

type Writes = {
  patch?: (id: string, state: Server) => Response | undefined
  second?: () => Response | undefined
  list?: () => Response | undefined
  // While true, no GET gets an answer, so the page keeps its last read.
  held?: () => boolean
  // The read of the catalog zone third.invalid., which the list holds once `third` is true.
  third?: () => Response | Promise<Response>
}

function playWrites(answers: Writes = {}, primaries = ["example.org."]) {
  const state: Server = { revision: 3, members: [member()], primaries, third: false }
  const tag = () => `"${state.revision}.zone"`
  const memberOf = (id: string) => (state.members.some((one) => one.zone === id) ? { member_of: "catalog" } : {})
  const rows = () => [
    catalogZone(state.members),
    {
      id: "example-com",
      name: "example.com.",
      kind: "primary",
      state: "dynamic",
      enabled: true,
      ...memberOf("example-com"),
    },
    ...state.primaries.map((name) => {
      const id = name.slice(0, -1).replaceAll(".", "-")
      return { id, name, kind: "primary", state: "dynamic", enabled: true, ...memberOf(id) }
    }),
    { id: "lab", name: "lab.example.", kind: "primary", state: "dynamic", enabled: true, member_of: "second" },
    { id: "frozen", name: "frozen.example.", kind: "primary", state: "frozen", enabled: true },
    { id: "second", name: "second.invalid.", kind: "catalog", state: "static", enabled: true },
    ...(state.third ? [{ id: "third", name: "third.invalid.", kind: "catalog", state: "static", enabled: true }] : []),
  ]
  const second = {
    ...catalogZone([member({ zone: "lab", name: "lab.example." })]),
    id: "second",
    name: "second.invalid.",
  }
  // A PATCH of a member: the answer of the test, or the change as the server makes it.
  async function patched(request: Request, id: string): Promise<Response> {
    const body = (await request.clone().json()) as Record<string, unknown>
    const answer = answers.patch?.(id, state)
    if (answer !== undefined) return answer
    if (request.headers.get("if-match") !== tag()) {
      return problem(409, { type: "/problems/stale-revision", title: "Conflict" })
    }
    state.revision += 1
    const row = rows().find((zone) => zone.id === id)
    if (body.catalog === null) state.members = state.members.filter((one) => one.zone !== id)
    else if (row) state.members = [...state.members, member({ zone: id, name: row.name, label: "z9" })]
    return json({ revision: state.revision, command: `c-${state.revision}` })
  }
  const { calls } = serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (request.method === "GET" && answers.held?.() === true) return new Promise<Response>(() => undefined)
    if (path === "/api/zones") return answers.list?.() ?? json(rows())
    if (path === "/api/zones/catalog") return json(catalogZone(state.members), 200, { etag: tag() })
    if (path === "/api/zones/second") return answers.second?.() ?? json(second, 200, { etag: tag() })
    if (path === "/api/zones/third" && answers.third) return answers.third()
    if (path === "/api/zones/catalog/records") return json({ records: [], version: "v1", zone: "catalog" })
    if (request.method === "PATCH") return patched(request, path.slice("/api/zones/".length))
    return undefined
  })
  return { calls, state }
}

const patches = (calls: Parameters<typeof callsTo>[0], id: string) => callsTo(calls, "PATCH", `/api/zones/${id}`)

// Opens "Add member", picks the zone, and opens the review.
async function addMember(user: ReturnType<typeof userEvent.setup>, name: string, groups = "") {
  await user.click(await screen.findByRole("button", { name: words("zones.catalog.add") }))
  const drawer = await screen.findByRole("dialog")
  await user.click(await within(drawer).findByRole("combobox", { name: words("zones.catalog.zone") }))
  await user.click(await screen.findByRole("option", { name }))
  if (groups !== "")
    await user.type(within(drawer).getByRole("textbox", { name: words("zones.catalog.groups") }), groups)
  await user.click(within(drawer).getByRole("button", { name: words("settings.review") }))
  return drawer
}

test("Add member offers each free primary, sends the catalog with the tag of its read, and the catalog reads again", async () => {
  const user = userEvent.setup()
  const { calls } = playWrites()
  await openPanel()
  await user.click(await screen.findByRole("button", { name: words("zones.catalog.add") }))
  const drawer = await screen.findByRole("dialog")
  await user.click(await within(drawer).findByRole("combobox", { name: words("zones.catalog.zone") }))
  // example.com is a member, lab is a member of the second catalog zone, and frozen is frozen.
  assert.deepEqual(
    (await screen.findAllByRole("option")).map((option) => option.textContent),
    ["example.org"],
  )
  await user.click(screen.getByRole("option", { name: "example.org" }))
  await user.type(within(drawer).getByRole("textbox", { name: words("zones.catalog.groups") }), " ops \n\n")
  await user.click(within(drawer).getByRole("button", { name: words("settings.review") }))
  assert.equal(within(drawer).getAllByText(words("zones.catalog.joinNote", { name: "example.org" })).length, 1)
  await user.click(within(drawer).getByRole("button", { name: words("zones.catalog.add") }))
  await waitFor(() => assert.equal(patches(calls, "example-org").length, 1))
  const [sent] = patches(calls, "example-org")
  assert.equal(headersOf(sent).get("if-match"), '"3.zone"')
  assert.ok(headersOf(sent).get("idempotency-key"))
  assert.deepEqual(JSON.parse(String(sent?.init.body)), { catalog: "catalog", catalog_groups: ["ops"] })
  // The catalog reads again and lists the new member.
  await screen.findByRole("link", { name: "example.org" })
  await waitFor(() => assert.ok(screen.queryByRole("dialog") === null, "the dialog closed"))
  assert.equal(
    screen.getByRole("heading", { name: new RegExp(`^${words("zones.catalog.members")} `) }).textContent,
    `${words("zones.catalog.members")} 2`,
  )
})

test("after a 409 of a moved revision, the review stays and the second save sends the tag of the new read", async () => {
  const user = userEvent.setup()
  let first = true
  const { calls } = playWrites({
    // Another change lands first and moves the revision.
    patch: (_, state) => {
      if (!first) return undefined
      first = false
      state.revision += 1
      return problem(409, { type: "/problems/stale-revision", title: "Conflict" })
    },
  })
  await openPanel()
  const drawer = await addMember(user, "example.org")
  await user.click(within(drawer).getByRole("button", { name: words("zones.catalog.add") }))
  await within(drawer).findByText(words("zones.catalog.moved"))
  // The catalog read again, and the next save takes the tag of that read.
  await waitFor(() => assert.ok(callsTo(calls, "GET", "/api/zones/catalog").length >= 2))
  await waitFor(() => assert.equal(document.querySelectorAll("[data-member-menu]").length, 1))
  await user.click(within(drawer).getByRole("button", { name: words("zones.catalog.add") }))
  await waitFor(() => assert.equal(patches(calls, "example-org").length, 2))
  const [one, two] = patches(calls, "example-org")
  assert.equal(headersOf(one).get("if-match"), '"3.zone"')
  assert.equal(headersOf(two).get("if-match"), '"4.zone"')
  await screen.findByRole("link", { name: "example.org" })
})

test("after a 404 the drawer goes back to its form with the words of a zone that is gone, and the page stays", async () => {
  const user = userEvent.setup()
  const { calls } = playWrites({ patch: () => problem(404, { type: "/problems/not-found", title: "Not Found" }) })
  const { router } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/catalog/" })
  const drawer = await addMember(user, "example.org")
  await user.click(within(drawer).getByRole("button", { name: words("zones.catalog.add") }))
  await within(drawer).findByText(words("zones.gone", { name: "example.org" }))
  await waitFor(() => assert.ok(callsTo(calls, "GET", "/api/zones").length >= 2, "the list reads again"))
  assert.equal(router.state.location.pathname, "/zones/catalog/")
  // The drawer hides the page from a screen reader while it is open.
  assert.ok(screen.getByRole("heading", { name: new RegExp(`^${words("zones.catalog.members")} `), hidden: true }))
})

test("a refusal of the groups shows under Groups, with the focus there", async () => {
  const user = userEvent.setup()
  playWrites({
    patch: () =>
      problem(422, {
        type: "/problems/invalid-configuration",
        title: "Invalid configuration",
        detail: "catalog_groups: a group is too long",
        setting: "catalog_groups",
      }),
  })
  await openPanel()
  const drawer = await addMember(user, "example.org", "x")
  await user.click(within(drawer).getByRole("button", { name: words("zones.catalog.add") }))
  const groups = await within(drawer).findByRole("textbox", { name: words("zones.catalog.groups") })
  await waitFor(() => assert.ok(document.activeElement === groups, "the focus is on groups"))
  assert.equal(groups.getAttribute("aria-invalid"), "true")
  assert.ok(within(drawer).getByText(/a group is too long/))
})

test("a failed read of another catalog zone shows its problem and Try again in place of the field, and in the panel", async () => {
  const user = userEvent.setup()
  let fails = true
  const { calls } = playWrites({
    second: () => (fails ? problem(503, { type: "/problems/busy", title: "Busy", detail: "try later" }) : undefined),
  })
  await openPanel()
  await screen.findByText(words("zones.catalog.othersFailed"))
  // No row has a menu while a read failed.
  assert.equal(screen.queryAllByRole("button", { name: words("zones.rowActions", { name: "example.com" }) }).length, 0)
  await user.click(screen.getByRole("button", { name: words("zones.catalog.add") }))
  const drawer = await screen.findByRole("dialog")
  assert.equal(within(drawer).queryAllByRole("combobox").length, 0)
  fails = false
  await user.click(within(drawer).getByRole("button", { name: words("feedback.tryAgain") }))
  await within(drawer).findByRole("combobox", { name: words("zones.catalog.zone") })
  assert.ok(callsTo(calls, "GET", "/api/zones/second").length >= 2)
  // The row of example.com gets its menu, under the drawer.
  assert.ok(screen.getByRole("button", { name: words("zones.rowActions", { name: "example.com" }), hidden: true }))
})

// Closes the drawer with Escape, and opens it again. A review goes back to its form first, and a form
// that holds a change asks a second Escape to discard it.
async function openAgain(user: ReturnType<typeof userEvent.setup>, escapes: number) {
  for (let count = 0; count < escapes; count += 1) await user.keyboard("{Escape}")
  await waitFor(() => assert.ok(screen.queryByRole("dialog") === null, "the dialog closed"))
  await user.click(screen.getByRole("button", { name: words("zones.catalog.add") }))
  return screen.findByRole("dialog")
}

const groupsBox = (drawer: HTMLElement) =>
  within(drawer).getByRole<HTMLTextAreaElement>("textbox", { name: words("zones.catalog.groups") })

test("after an unknown outcome that landed, the drawer opens empty, and the same add gives a 409 and no second change", async () => {
  const user = userEvent.setup()
  let lost = false
  // The page keeps the read of before the change until the second add goes.
  let stale = true
  const { calls, state } = playWrites({
    patch: (_, server) => {
      if (lost) {
        stale = false
        return undefined
      }
      lost = true
      server.revision += 1
      server.members = [...server.members, member({ zone: "example-org", name: "example.org.", label: "z9" })]
      return problem(409, { type: "/problems/unfinished", title: "Conflict" })
    },
    held: () => stale && lost,
  })
  await openPanel()
  const drawer = await addMember(user, "example.org", "ops")
  await user.click(within(drawer).getByRole("button", { name: words("zones.catalog.add") }))
  await within(drawer).findByText(words("zones.catalog.unknown"))
  const again = await openAgain(user, 3)
  const box = await within(again).findByRole("combobox", { name: words("zones.catalog.zone") })
  // The other spans of the button only give it its width.
  assert.equal(box.querySelector("span > span:not([aria-hidden])")?.textContent, words("zones.catalog.pickZone"))
  assert.equal(groupsBox(again).value, "")
  await user.click(box)
  await user.click(await screen.findByRole("option", { name: "example.org" }))
  await user.type(groupsBox(again), "ops")
  await user.click(within(again).getByRole("button", { name: words("settings.review") }))
  await user.click(within(again).getByRole("button", { name: words("zones.catalog.add") }))
  await waitFor(() => assert.equal(patches(calls, "example-org").length, 2))
  // The zone is a member now, so the form cannot send it once more.
  await waitFor(() =>
    assert.equal(within(again).queryAllByRole("button", { name: words("zones.catalog.add") }).length, 0),
  )
  const [first, second] = patches(calls, "example-org")
  assert.equal(headersOf(second).get("if-match"), headersOf(first).get("if-match"))
  assert.notEqual(headersOf(second).get("idempotency-key"), headersOf(first).get("idempotency-key"))
  assert.equal(state.revision, 4)
})

// Picks another zone in the open drawer after its review fell back to the form, and asserts that the
// form shows, with no review, until the user asks for one.
async function pickInForm(user: ReturnType<typeof userEvent.setup>, drawer: HTMLElement, name: string) {
  await user.click(within(drawer).getByRole("combobox", { name: words("zones.catalog.zone") }))
  assert.deepEqual(
    (await screen.findAllByRole("option")).map((option) => option.textContent),
    [name],
  )
  await user.click(screen.getByRole("option", { name }))
  assert.equal(within(drawer).getAllByRole("button", { name: words("settings.review") }).length, 1)
  assert.equal(within(drawer).queryAllByRole("button", { name: words("zones.catalog.add") }).length, 0)
  assert.equal(within(drawer).queryAllByText(words("zones.catalog.joinNote", { name })).length, 0)
}

test("after an unknown outcome the review stays where the zone is gone, and another zone takes its own review and key", async () => {
  const user = userEvent.setup()
  let first = true
  const { calls } = playWrites(
    {
      // The outcome stays unknown, and example.org is deleted at the same time.
      patch: (_, state) => {
        if (!first) return undefined
        first = false
        state.primaries = ["spare.example."]
        return problem(409, { type: "/problems/unfinished", title: "Conflict", detail: "the change did not finish" })
      },
    },
    ["example.org.", "spare.example."],
  )
  await openPanel()
  const drawer = await addMember(user, "example.org", "ops")
  await user.click(within(drawer).getByRole("button", { name: words("zones.catalog.add") }))
  // The list reads again without example.org, and the review still says that the outcome is not known.
  await within(drawer).findByText(words("zones.catalog.unknown"))
  await waitFor(() => assert.ok(callsTo(calls, "GET", "/api/zones").length >= 2))
  await user.click(within(drawer).getByRole("button", { name: words("feedback.back") }))
  assert.equal(groupsBox(drawer).value, "ops")
  await pickInForm(user, drawer, "spare.example")
  await user.click(within(drawer).getByRole("button", { name: words("settings.review") }))
  assert.equal(within(drawer).getAllByText(words("zones.catalog.joinNote", { name: "spare.example" })).length, 1)
  await user.click(within(drawer).getByRole("button", { name: words("zones.catalog.add") }))
  await waitFor(() => assert.equal(patches(calls, "spare-example").length, 1))
  // The lost change of example.org is never sent again.
  assert.equal(patches(calls, "example-org").length, 1)
  const [lost] = patches(calls, "example-org")
  const [spare] = patches(calls, "spare-example")
  assert.notEqual(headersOf(spare).get("idempotency-key"), headersOf(lost).get("idempotency-key"))
  await screen.findByRole("link", { name: "spare.example" })
})

test("a zone that leaves the free zones during its review takes the drawer back to the form, and the next save goes to the next pick", async () => {
  const user = userEvent.setup()
  let first = true
  const { calls } = playWrites(
    {
      // Another change came first: example.org is gone, and the revision moved.
      patch: (_, state) => {
        if (!first) return undefined
        first = false
        state.primaries = ["spare.example."]
        state.revision += 1
        return problem(409, { type: "/problems/stale-revision", title: "Conflict" })
      },
    },
    ["example.org.", "spare.example."],
  )
  await openPanel()
  const drawer = await addMember(user, "example.org")
  await user.click(within(drawer).getByRole("button", { name: words("zones.catalog.add") }))
  const box = await within(drawer).findByRole("combobox", { name: words("zones.catalog.zone") })
  await waitFor(() => assert.ok(document.activeElement === box, "the focus is on box"))
  assert.equal(within(drawer).queryAllByText(words("zones.catalog.pinnedGone")).length, 0)
  await pickInForm(user, drawer, "spare.example")
  await user.click(within(drawer).getByRole("button", { name: words("settings.review") }))
  await user.click(within(drawer).getByRole("button", { name: words("zones.catalog.add") }))
  await waitFor(() => assert.equal(patches(calls, "spare-example").length, 1))
  assert.equal(patches(calls, "example-org").length, 1)
  const [spare] = patches(calls, "spare-example")
  assert.equal(headersOf(spare).get("if-match"), '"4.zone"')
  await screen.findByRole("link", { name: "spare.example" })
})

for (const [answer, shows] of [
  ["a 409 of a moved revision", () => words("zones.catalog.moved")],
  ["a 500", () => "the server broke"],
] as const) {
  test(`after ${answer} and a failed read of the list, the review stays on its zone, and Try again lets it save`, async () => {
    const user = userEvent.setup()
    let first = true
    let listDown = false
    const { calls } = playWrites({
      patch: (_, state) => {
        if (!first) return undefined
        first = false
        listDown = true
        if (answer === "a 500") return problem(500, { type: "about:blank", title: "Error", detail: "the server broke" })
        state.revision += 1
        return problem(409, { type: "/problems/stale-revision", title: "Conflict" })
      },
      list: () => (listDown ? problem(503, { type: "/problems/busy", title: "Busy", detail: "try later" }) : undefined),
    })
    await openPanel()
    const drawer = await addMember(user, "example.org")
    await user.click(within(drawer).getByRole("button", { name: words("zones.catalog.add") }))
    // The read of the list fails, so the console cannot tell whether example.org is still free.
    await within(drawer).findByText(words("zones.catalog.reviewFailed", { name: "example.org" }))
    // The line is a status, so a screen reader reads it, and it describes the button it holds off.
    const status = within(drawer)
      .getAllByRole("status")
      .find((one) => one.textContent === words("zones.catalog.reviewFailed", { name: "example.org" }))
    assert.ok(status !== undefined && status.id !== "")
    assert.ok(within(drawer).getByText(shows()))
    assert.equal(within(drawer).getAllByText(words("zones.catalog.joinNote", { name: "example.org" })).length, 1)
    const add = within(drawer).getByRole<HTMLButtonElement>("button", { name: words("zones.catalog.add") })
    assert.equal(add.disabled, true)
    assert.equal(add.getAttribute("aria-describedby"), status.id)
    assert.ok(drawer.contains(document.activeElement), "the focus stays in the drawer")
    listDown = false
    await user.click(within(drawer).getByRole("button", { name: words("feedback.back") }))
    await user.click(await within(drawer).findByRole("button", { name: words("feedback.tryAgain") }))
    const box = await within(drawer).findByRole("combobox", { name: words("zones.catalog.zone") })
    assert.equal(within(box).getAllByText("example.org").length >= 1, true)
    await user.click(within(drawer).getByRole("button", { name: words("settings.review") }))
    await user.click(within(drawer).getByRole("button", { name: words("zones.catalog.add") }))
    await waitFor(() => assert.equal(patches(calls, "example-org").length, 2))
    const [, second] = patches(calls, "example-org")
    assert.equal(headersOf(second).get("if-match"), answer === "a 500" ? '"3.zone"' : '"4.zone"')
    await screen.findByRole("link", { name: "example.org" })
  })
}

test("while a new catalog zone has no first answer, Add member waits, and turns on by itself when the read answers", async () => {
  const user = userEvent.setup()
  let first = true
  let release: (answer: Response) => void = () => undefined
  const third = { ...catalogZone([]), id: "third", name: "third.invalid." }
  const { calls } = playWrites({
    // Another change came first: it added the catalog zone third.invalid.
    patch: (_, state) => {
      if (!first) return undefined
      first = false
      state.third = true
      state.revision += 1
      return problem(409, { type: "/problems/stale-revision", title: "Conflict" })
    },
    third: () => new Promise<Response>((done) => (release = done)),
  })
  await openPanel()
  const drawer = await addMember(user, "example.org")
  await user.click(within(drawer).getByRole("button", { name: words("zones.catalog.add") }))
  await within(drawer).findByText(words("zones.catalog.reviewLoading"))
  assert.ok(within(drawer).getByText(words("zones.catalog.moved")))
  const add = () => within(drawer).getByRole<HTMLButtonElement>("button", { name: words("zones.catalog.add") })
  assert.equal(add().disabled, true)
  release(json(third, 200, { etag: '"4.zone"' }))
  await waitFor(() => assert.equal(add().disabled, false))
  assert.equal(within(drawer).queryAllByText(words("zones.catalog.reviewLoading")).length, 0)
  await user.click(add())
  await waitFor(() => assert.equal(patches(calls, "example-org").length, 2))
  const [, second] = patches(calls, "example-org")
  assert.equal(headersOf(second).get("if-match"), '"4.zone"')
  await screen.findByRole("link", { name: "example.org" })
})

test("with no free primary, Review moves the focus to the line that says so, and no line asks to pick a zone", async () => {
  const user = userEvent.setup()
  playWrites({}, [])
  await openPanel()
  await user.click(await screen.findByRole("button", { name: words("zones.catalog.add") }))
  const drawer = await screen.findByRole("dialog")
  const line = await within(drawer).findByText(words("zones.catalog.noFree"))
  await user.click(within(drawer).getByRole("button", { name: words("settings.review") }))
  await waitFor(() => assert.ok(document.activeElement === line, "the focus is on line"))
  assert.equal(within(drawer).queryAllByText(words("zones.catalog.pickZone")).length, 0)
  assert.equal(within(drawer).queryAllByRole("button", { name: words("zones.catalog.add") }).length, 0)
})

// "Remove from catalog" of example.com, through the menu of its row.
async function askRemoval(user: ReturnType<typeof userEvent.setup>) {
  await user.click(await screen.findByRole("button", { name: words("zones.rowActions", { name: "example.com" }) }))
  await user.click(await screen.findByRole("menuitem", { name: words("zones.catalog.leave") }))
  return screen.findByRole("alertdialog")
}

test("Remove from catalog sends each member key as null, closes, and moves the focus to the heading", async () => {
  const user = userEvent.setup()
  const { calls } = playWrites()
  await openPanel()
  const question = await askRemoval(user)
  assert.ok(
    within(question).getByText(words("zones.catalog.leaveTitle", { name: "example.com", catalog: "catalog.invalid" })),
  )
  await user.click(within(question).getByRole("button", { name: words("zones.catalog.leave") }))
  await waitFor(() => assert.ok(screen.queryByRole("alertdialog") === null, "the alertdialog closed"))
  const [sent] = patches(calls, "example-com")
  assert.equal(headersOf(sent).get("if-match"), '"3.zone"')
  assert.deepEqual(JSON.parse(String(sent?.init.body)), {
    catalog: null,
    catalog_groups: null,
    catalog_leaving: null,
    catalog_epoch: null,
  })
  await screen.findByText(words("zones.catalog.empty"))
  const heading = screen.getByRole("heading", { name: new RegExp(`^${words("zones.catalog.members")} `) })
  await waitFor(() => assert.ok(heading.contains(document.activeElement)))
})

test("the question stays on a moved revision and on an unknown outcome, and closes on a frozen member with the focus on its menu", async () => {
  const user = userEvent.setup()
  const answers = [
    problem(409, { type: "/problems/stale-revision", title: "Conflict" }),
    problem(409, { type: "/problems/unfinished", title: "Conflict", detail: "the change did not finish" }),
    problem(409, { type: "/problems/zone-frozen", title: "Conflict" }),
  ]
  const { calls } = playWrites({ patch: () => answers.shift() })
  await openPanel()
  const question = await askRemoval(user)
  const send = () => user.click(within(question).getByRole("button", { name: words("zones.catalog.leave") }))
  await send()
  await within(question).findByText(words("zones.catalog.leaveMoved"))
  await send()
  await within(question).findByText(words("zones.catalog.leaveUnknown"))
  await send()
  await waitFor(() => assert.ok(screen.queryByRole("alertdialog") === null, "the alertdialog closed"))
  await screen.findByText(words("zones.catalog.thawFirst", { name: "example.com" }))
  // The unknown outcome kept its key, so the third send carries the key of the second.
  const [, second, third] = patches(calls, "example-com")
  assert.equal(headersOf(third).get("idempotency-key"), headersOf(second).get("idempotency-key"))
  const menu = screen.getByRole("button", { name: words("zones.rowActions", { name: "example.com" }) })
  await waitFor(() => assert.ok(document.activeElement === menu, "the focus is on menu"))
})

// Renders the page, and gives a later read of it after another change moved the revision.
async function pageThatMoves() {
  const { calls, state } = playWrites()
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/catalog/" })
  await documentSettled(queryClient, "loaded")
  const move = async () => {
    state.revision += 1
    await queryClient.invalidateQueries()
  }
  const tags = (id: string) => patches(calls, id).map((call) => headersOf(call).get("if-match"))
  return { move, tags }
}

test("a removal over a newer read goes with the tag of the question, and again with the newer one after the 409", async () => {
  const user = userEvent.setup()
  const { move, tags } = await pageThatMoves()
  const question = await askRemoval(user)
  await move()
  const leave = () => user.click(within(question).getByRole("button", { name: words("zones.catalog.leave") }))
  await leave()
  await waitFor(() => assert.equal(within(question).queryAllByRole("alert").length, 1))
  assert.deepEqual(tags("example-com"), ['"3.zone"'])
  await leave()
  await waitFor(() => assert.equal(screen.queryAllByRole("alertdialog").length, 0))
  assert.deepEqual(tags("example-com"), ['"3.zone"', '"4.zone"'])
})

test("an add with an unknown outcome shows the refusal of the right beside its line", async () => {
  const user = userEvent.setup()
  let lost = false
  const detail = "your role cannot change a zone"
  const { calls } = playWrites({
    patch: () => {
      if (lost) return problem(403, { type: "/problems/forbidden", title: "Forbidden", detail })
      lost = true
      return problem(409, { type: "/problems/unfinished", title: "Conflict" })
    },
  })
  await openPanel()
  const drawer = await addMember(user, "example.org")
  const add = () => user.click(within(drawer).getByRole("button", { name: words("zones.catalog.add") }))
  await add()
  await within(drawer).findByText(words("zones.catalog.unknown"))
  await add()
  await waitFor(() => assert.equal(drawer.textContent?.includes(detail), true))
  // The line comes first and has the focus, and the refusal follows it.
  const text = drawer.textContent ?? ""
  assert.equal(text.indexOf(words("zones.catalog.unknown")) < text.indexOf(detail), true)
  assert.equal(document.activeElement?.textContent, words("zones.catalog.unknown"))
  assert.equal(within(drawer).getAllByText(words("zones.catalog.unknown")).length, 1)
  const [one, two] = patches(calls, "example-org").map((call) => headersOf(call).get("idempotency-key"))
  assert.equal(one, two)
})

test("an add over a newer read goes with the tag of the pick", async () => {
  const user = userEvent.setup()
  const { move, tags } = await pageThatMoves()
  const drawer = await addMember(user, "example.org")
  await move()
  await user.click(await within(drawer).findByRole("button", { name: words("zones.catalog.add") }))
  await within(drawer).findByText(words("zones.catalog.moved"))
  assert.deepEqual(tags("example-org"), ['"3.zone"'])
})

test("a removal after an earlier one with an unknown outcome that did not land is a new save", async () => {
  const user = userEvent.setup()
  let first = true
  const { calls } = playWrites({
    patch: (_, state) => {
      if (!first) return undefined
      first = false
      state.revision += 1
      return problem(409, { type: "/problems/unfinished", title: "Conflict" })
    },
  })
  await openPanel()
  const question = await askRemoval(user)
  await user.click(within(question).getByRole("button", { name: words("zones.catalog.leave") }))
  await within(question).findByText(words("zones.catalog.leaveUnknown"))
  await waitFor(() => assert.ok(callsTo(calls, "GET", "/api/zones/catalog").length >= 2))
  await user.click(within(question).getByRole("button", { name: words("feedback.cancel") }))
  await waitFor(() => assert.equal(screen.queryByRole("alertdialog") === null, true))
  const again = await askRemoval(user)
  await user.click(within(again).getByRole("button", { name: words("zones.catalog.leave") }))
  await waitFor(() => assert.equal(patches(calls, "example-com").length, 2))
  const [lost, sent] = patches(calls, "example-com")
  assert.equal(headersOf(sent).get("if-match"), '"4.zone"')
  assert.notEqual(headersOf(sent).get("idempotency-key"), headersOf(lost).get("idempotency-key"))
})

test("a removal after an earlier one with an unknown outcome that landed has a new key", async () => {
  const user = userEvent.setup()
  let unfinished = true
  const { calls } = playWrites({
    patch: (id, state) => {
      if (id !== "example-com" || !unfinished) return undefined
      unfinished = false
      state.revision += 1
      state.members = []
      return problem(409, { type: "/problems/unfinished", title: "Conflict", detail: "the change did not finish" })
    },
  })
  await openPanel()
  const question = await askRemoval(user)
  await user.click(within(question).getByRole("button", { name: words("zones.catalog.leave") }))
  await within(question).findByText(words("zones.catalog.leaveUnknown"))
  await screen.findByText(words("zones.catalog.empty"))
  await user.click(within(question).getByRole("button", { name: words("feedback.cancel") }))
  await waitFor(() => assert.equal(screen.queryByRole("alertdialog") === null, true))

  const drawer = await addMember(user, "example.com")
  await user.click(within(drawer).getByRole("button", { name: words("zones.catalog.add") }))
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true))
  const again = await askRemoval(user)
  await user.click(within(again).getByRole("button", { name: words("zones.catalog.leave") }))
  await waitFor(() => assert.equal(screen.queryByRole("alertdialog") === null, true))
  const sent = patches(calls, "example-com").map((call) => headersOf(call).get("idempotency-key"))
  assert.equal(sent.length, 3)
  assert.equal(new Set(sent).size, 3)
})

test("a viewer sees the members with no Add member and no menu, and makes no read of the other catalog zones", async () => {
  const { calls } = playWrites()
  const { queryClient } = renderPage(ZonePage, { route: "zones/$id", at: "/zones/catalog/" })
  // renderPage sets the session of an admin, and the viewer takes its place before the page renders.
  session.set({ identity: { id: "2", user: "vic", role: "viewer" }, csrf: "token-2" })
  await screen.findByRole("link", { name: "example.com" })
  // Each read of the page settles first, twice over, so a read that the panel starts for a viewer shows.
  for (let round = 0; round < 2; round += 1) {
    await waitFor(() => assert.equal(queryClient.isFetching(), 0))
    await new Promise((done) => setTimeout(done, 20))
  }
  assert.equal(callsTo(calls, "GET", "/api/zones").length, 0)
  assert.equal(screen.queryAllByRole("button", { name: words("zones.catalog.add") }).length, 0)
  assert.equal(screen.queryAllByRole("button", { name: words("zones.rowActions", { name: "example.com" }) }).length, 0)
  assert.equal(callsTo(calls, "GET", "/api/zones/second").length, 0)
})
