// The settings that "Other settings" held, on the pages DNS, This node and Blocking
// (features/settings/form.tsx): no such tab for the answer of a server of the schema, the refusal of
// each setting under its field, and the choice of the shared key of NOTIFY with each state of the
// read of the keys. Each assert compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { act, render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { useSession } from "@/contexts/session"
import { ConflictChoice } from "@/features/settings/conflict"
import { SettingsForm } from "@/features/settings/form"
import { fieldsOf, type SettingsFile } from "@/lib/drafts/fields"
import * as session from "@/lib/session/store"

import { english, json, problem, readFixture, serverTag } from "../../helpers.ts"
import { callsTo, documentAnswer, renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values: Record<string, string> = {}) =>
  Object.entries(values).reduce((text, [name, value]) => text.replace(`{{${name}}}`, value), String(english(key)))

type Json = Record<string, unknown>
type Schema = { properties: Record<string, { $ref?: string; oneOf?: { $ref?: string }[] }> }
const document_ = readFixture() as unknown as {
  components: { schemas: Record<string, Schema> }
  paths: Record<string, { get: { responses: { 200: { content: { "application/json": { example: Json } } } } } }>
}

// The answer of a server of the schema: each property of the read schema, with the value of its
// example where the example holds it, and null elsewhere. The example of the server leaves out the
// settings of [zones] and [audit], so each of them is here too.
function answerOf(path: string, schema: string): Json {
  const { schemas } = document_.components
  const example = document_.paths[path]?.get.responses[200].content["application/json"].example ?? {}
  const nulls = (name: string): Json =>
    Object.fromEntries(Object.keys(schemas[name]?.properties ?? {}).map((key) => [key, null]))
  const answer = { ...nulls(schema), ...example }
  if (!("zones" in answer)) return answer
  const inner = (table: string) => {
    const property = schemas[schema]?.properties[table]
    const ref = property?.$ref ?? property?.oneOf?.map((part) => part.$ref).find((part) => part !== undefined)
    return nulls(String(ref).split("/").pop() ?? "")
  }
  const zones = inner("zones")
  assert.equal("notify_key" in zones, true, "the schema of [zones] has no notify_key")
  const audit = inner("audit")
  assert.equal("keep_days" in audit, true, "the schema of [audit] has no keep_days")
  return { ...answer, zones, audit }
}

const PAGES: Record<SettingsFile, { path: string; schema: string; route: string; held: readonly string[] }> = {
  server: {
    path: "/api/server",
    schema: "Server",
    route: "settings/dns",
    held: ["rate_stranger_answers_per_minute", "rate_stranger_answers_per_second"],
  },
  node: { path: "/api/node", schema: "Node", route: "settings/node", held: ["recursion_private_on_global"] },
  blocking: { path: "/api/blocking", schema: "Blocking", route: "settings/blocking", held: ["gate_defaults"] },
}

type Played = { keys?: () => Response; refusal?: Response; role?: session.Role; search?: string }

async function opened(file: SettingsFile, answer: Json, { keys, refusal, role = "admin", search = "" }: Played = {}) {
  const { path, route } = PAGES[file]
  const { calls } = serve((request, at) => {
    if (at === "/api/openapi.json") return documentAnswer("loaded")
    if (at === "/api/tsig-keys") return keys?.()
    if (at === path && request.method === "GET") return json(answer, 200, { etag: serverTag(41) })
    if (at === path && request.method === "PATCH") return refusal ?? json({ revision: 42 })
    if (at === `${path}/check`) {
      return json({ results_owed: false, revision: 41, unchanged: false, waits_for_restart: [] })
    }
    return undefined
  })
  // renderPage starts the session of an admin, so the form waits for the role of the test.
  function PageOfRole() {
    return useSession()?.identity.role === role ? <SettingsForm file={file} /> : null
  }
  renderPage(PageOfRole, { route, at: `/${route}/${search}` })
  act(() => session.set({ identity: { id: "1", user: "ada", role }, csrf: "token-1" }))
  await screen.findAllByRole("tab")
  return calls
}

const tabs = () => screen.getAllByRole("tab").map((tab) => tab.textContent ?? "")
const label = (file: SettingsFile, key: string) => words(`settingsFields.${file}.${key}.label`)

for (const file of ["server", "node", "blocking"] as const) {
  test(`the ${file} page has no tab "Other settings" for the answer of the schema, and one for a later setting`, async () => {
    const answer = answerOf(PAGES[file].path, PAGES[file].schema)
    for (const key of PAGES[file].held) assert.equal(key in answer, true, `the schema has no ${key}`)
    await opened(file, answer)
    assert.equal(tabs().includes(words("settings.otherSettings")), false, tabs().join(", "))
  })

  test(`the ${file} page keeps a setting of a later server in "Other settings"`, async () => {
    await opened(file, { ...answerOf(PAGES[file].path, PAGES[file].schema), of_a_later_server: 1 })
    assert.equal(tabs().at(-1), words("settings.otherSettings"))
  })
}

const KEYS = { fault: null, keys: ["notify.example.com", "xfr.example.com"].map((name) => ({ name, used_by: [] })) }
const NOTIFY = label("server", "zones.notify_key")
const picker = () => screen.findByRole("combobox", { name: (name) => name.startsWith(NOTIFY) })
// The words of the elements that describe a control.
const described = (control: HTMLElement) =>
  (control.getAttribute("aria-describedby") ?? "")
    .split(" ")
    .map((id) => document.getElementById(id)?.textContent ?? "")
    .join(" ")

async function pick(user: ReturnType<typeof userEvent.setup>, name: string) {
  await user.click(await picker())
  await user.click(await screen.findByRole("option", { name }))
}
// The bar with "Review and save" shows while the draft has a change.
const changed = () => screen.queryAllByRole("button", { name: words("settings.review") }).length > 0

async function save(user: ReturnType<typeof userEvent.setup>) {
  await user.click(screen.getByRole("button", { name: words("settings.review") }))
  await user.click(await screen.findByRole("button", { name: words("settings.save") }))
}
const bodyOf = (call: { init: RequestInit } | undefined): unknown => JSON.parse(String(call?.init.body ?? "null"))

test("the key of NOTIFY is a choice of No key and the keys of the server, and a save sends its name", async () => {
  const user = userEvent.setup()
  const calls = await opened(
    "server",
    { zones: { notify_key: null } },
    { keys: () => json(KEYS), search: "?tab=zones" },
  )
  assert.equal((await picker()).textContent?.startsWith(words("settings.sharedKey.none")), true)
  await waitFor(async () =>
    assert.equal(described(await picker()).includes(words("settings.sharedKey.reading")), false),
  )
  await user.click(await picker())
  const options = (await screen.findAllByRole("option")).map((option) => option.textContent)
  assert.deepEqual(options, [words("settings.sharedKey.none"), "notify.example.com", "xfr.example.com"])
  await user.click(screen.getByRole("option", { name: "notify.example.com" }))
  await save(user)
  await waitFor(() => assert.equal(callsTo(calls, "PATCH", "/api/server").length, 1))
  assert.deepEqual(bodyOf(callsTo(calls, "PATCH", "/api/server")[0]), { "zones.notify_key": "notify.example.com" })
})

test("No key takes the key out of the file with null", async () => {
  const user = userEvent.setup()
  const calls = await opened(
    "server",
    { zones: { notify_key: "notify.example.com" } },
    { keys: () => json(KEYS), search: "?tab=zones" },
  )
  await pick(user, words("settings.sharedKey.none"))
  await user.click(screen.getByRole("button", { name: words("settings.review") }))
  // The review says "No key", as the choice does, and not "The default".
  const review = await screen.findByRole("dialog")
  assert.equal(review.textContent?.includes(words("settings.sharedKey.none")), true)
  assert.equal(review.textContent?.includes(words("settings.defaultValue")), false)
  await user.click(await screen.findByRole("button", { name: words("settings.save") }))
  await waitFor(() => assert.equal(callsTo(calls, "PATCH", "/api/server").length, 1))
  assert.deepEqual(bodyOf(callsTo(calls, "PATCH", "/api/server")[0]), { "zones.notify_key": null })
})

test("a key that the server does not hold stays the choice, and a line says that no NOTIFY goes", async () => {
  await opened(
    "server",
    { zones: { notify_key: "gone.example.com" } },
    { keys: () => json(KEYS), search: "?tab=zones" },
  )
  const line = words("settings.sharedKey.notHeld", { name: "gone.example.com" })
  await waitFor(async () => assert.equal(described(await picker()).includes(line), true))
  assert.equal((await picker()).textContent?.includes("gone.example.com"), true)
  const link = screen.getByRole("link", { name: words("settings.sharedKey.open") })
  assert.equal(link.getAttribute("href"), "/settings/keys/")
})

test("a refused read of the keys keeps the key of the server, says why, and reads again on a click", async () => {
  const user = userEvent.setup()
  let allowed = false
  const keys = () =>
    allowed
      ? json(KEYS)
      : problem(403, { type: "/problems/forbidden", title: "Not allowed", detail: "ask an operator" })
  await opened("server", { zones: { notify_key: "notify.example.com" } }, { keys, search: "?tab=zones" })
  await waitFor(async () => assert.equal(described(await picker()).includes(words("settings.sharedKey.unread")), true))
  assert.equal(described(await picker()).includes("ask an operator"), true)
  assert.equal((await picker()).textContent?.includes("notify.example.com"), true)
  allowed = true
  await user.click(screen.getByRole("button", { name: words("feedback.tryAgain") }))
  await waitFor(async () => assert.equal(described(await picker()).includes(words("settings.sharedKey.unread")), false))
})

test("with no read of the keys, the key of the file stays in the list after a pick of No key", async () => {
  const user = userEvent.setup()
  const keys = () => problem(403, { type: "/problems/forbidden", title: "Not allowed", detail: "ask an operator" })
  await opened("server", { zones: { notify_key: "notify.example.com" } }, { keys, search: "?tab=zones" })
  await pick(user, words("settings.sharedKey.none"))
  await waitFor(() => assert.equal(changed(), true))
  await pick(user, "notify.example.com")
  await waitFor(() => assert.equal(changed(), false))
})

test("a key of the file that the server does not hold stays in the list after a pick of another key", async () => {
  const user = userEvent.setup()
  await opened(
    "server",
    { zones: { notify_key: "gone.example.com" } },
    { keys: () => json(KEYS), search: "?tab=zones" },
  )
  await pick(user, "xfr.example.com")
  await waitFor(() => assert.equal(changed(), true))
  await pick(user, "gone.example.com")
  await waitFor(() => assert.equal(changed(), false))
})

test("a conflict on the key of NOTIFY says No key for a pick of no key, and for a file with none", () => {
  const field = fieldsOf("server").find((entry) => entry.key === "zones.notify_key")
  if (field === undefined) throw new Error("no field zones.notify_key")
  const conflict = { key: field.key, revision: 42, pick: null }
  const none = words("settings.sharedKey.none")
  const theirs = words("settings.theirValue", { revision: "42" })
  const said = () => screen.getAllByRole("radio").map((radio) => radio.closest("label")?.textContent)
  const { rerender } = render(
    <ConflictChoice
      id="c"
      field={field}
      conflict={{ ...conflict, mine: "" }}
      theirs="xfr.example.com"
      onPick={() => undefined}
    />,
  )
  assert.deepEqual(said(), [`${words("settings.yourValue")}${none}`, `${theirs}xfr.example.com`])
  rerender(
    <ConflictChoice
      id="c"
      field={field}
      conflict={{ ...conflict, mine: "a.example" }}
      theirs={null}
      onPick={() => undefined}
    />,
  )
  assert.deepEqual(said(), [`${words("settings.yourValue")}a.example`, `${theirs}${none}`])
})

test("a viewer reads the name of the key as text, and the page never asks for the keys", async () => {
  const calls = await opened(
    "server",
    { zones: { notify_key: "notify.example.com" } },
    { keys: () => json(KEYS), role: "viewer", search: "?tab=zones" },
  )
  const row = await screen.findByRole("group", { name: NOTIFY })
  assert.equal(row.textContent?.includes("notify.example.com"), true)
  assert.equal(within(row).queryAllByRole("combobox").length, 0)
  assert.equal(callsTo(calls, "GET", "/api/tsig-keys").length, 0)
})

// The settings whose refusal must show under the field, each with the setting that the server names
// and an edit of the field.
const REFUSED: readonly { file: SettingsFile; tab: string; key: string; setting: string; read: Json }[] = [
  {
    file: "server",
    tab: "safety",
    key: "rate_stranger_answers_per_minute",
    setting: "rate_stranger_answers_per_minute",
    read: { rate_stranger_answers_per_minute: 60 },
  },
  {
    file: "server",
    tab: "safety",
    key: "rate_stranger_answers_per_second",
    setting: "rate_stranger_answers_per_second",
    read: { rate_stranger_answers_per_second: 500 },
  },
  {
    file: "server",
    tab: "zones",
    key: "zones.notify_from",
    setting: "zones.notify_from[0]",
    read: { zones: { notify_from: [] } },
  },
  {
    file: "server",
    tab: "zones",
    key: "zones.notify_key",
    setting: "zones.notify_key",
    read: { zones: { notify_key: null } },
  },
  {
    file: "server",
    tab: "privacy",
    key: "audit.keep_days",
    setting: "audit.keep_days",
    read: { audit: { keep_days: 90 } },
  },
  {
    file: "node",
    tab: "listening",
    key: "recursion_private_on_global",
    setting: "recursion_private_on_global",
    read: { recursion_private_on_global: false },
  },
]

for (const { file, tab, key, setting, read } of REFUSED) {
  test(`a refusal of ${setting} shows under its field`, async () => {
    const user = userEvent.setup()
    const refusal = problem(422, {
      type: "urn:tadoru:problem:invalid-setting",
      title: "Invalid setting",
      detail: "the words of the server",
      setting,
    })
    await opened(file, read, { keys: () => json(KEYS), refusal, search: `?tab=${tab}` })
    const row = await screen.findByRole("group", { name: (name) => name.startsWith(label(file, key)) })
    if (key === "zones.notify_key") {
      await user.click(within(row).getByRole("combobox"))
      await user.click(await screen.findByRole("option", { name: "notify.example.com" }))
    } else if (key === "recursion_private_on_global") {
      const field = within(row).getByRole("switch")
      assert.equal(field.getAttribute("aria-checked"), "false")
      await user.click(field)
    } else {
      await user.type(within(row).getByRole("textbox"), "7")
    }
    await save(user)
    await waitFor(() =>
      assert.equal(
        row.querySelector('[data-slot="field-error"]')?.textContent?.includes("the words of the server"),
        true,
      ),
    )
  })
}

const AUDIT = label("server", "audit.keep_days")
const auditRow = () => screen.findByRole("group", { name: (name) => name.startsWith(AUDIT) })

test("an admin changes how long the audit keeps an entry, with one key in the body", async () => {
  const user = userEvent.setup()
  const calls = await opened("server", { audit: { keep_days: 365 } }, { search: "?tab=privacy" })
  const row = await auditRow()
  assert.equal(row.textContent?.includes(words("settings.adminOnly")), false)
  const input = within(row).getByRole("textbox")
  await user.clear(input)
  await user.type(input, "90")
  await save(user)
  await waitFor(() => assert.equal(callsTo(calls, "PATCH", "/api/server").length, 1))
  assert.deepEqual(bodyOf(callsTo(calls, "PATCH", "/api/server")[0]), { "audit.keep_days": 90 })
})

for (const [role, said] of [
  ["operator", true],
  ["viewer", false],
] as const) {
  test(`an account with the role ${role} reads how long the audit keeps an entry as text`, async () => {
    await opened("server", { audit: { keep_days: 90 } }, { role, search: "?tab=privacy" })
    const row = await auditRow()
    assert.equal(row.textContent?.includes("90"), true)
    assert.equal(within(row).queryAllByRole("textbox").length, 0)
    assert.equal(row.textContent?.includes(words("settings.adminOnly")), said)
  })
}

test("the address of the console shows as text on This node, also for an admin", async () => {
  await opened("node", { console_url: "https://dns1.lan:5343" }, { search: "?tab=diskAndApi" })
  const row = await screen.findByRole("group", { name: label("node", "console_url") })
  assert.equal(row.textContent?.includes("https://dns1.lan:5343"), true)
  assert.equal(within(row).queryAllByRole("textbox").length, 0)
})
