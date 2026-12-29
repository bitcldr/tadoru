// The decision about a held or signed name, on the page of a zone and on the Zones page: who gets it, what stands
// before the red button is on, what goes out, and what each answer does. Each assert compares a text, a count or a
// boolean, never an element.
import assert from "node:assert/strict"

import { fireEvent, screen, waitFor, within } from "@testing-library/react"
import userEvent, { type UserEvent } from "@testing-library/user-event"
import { toast } from "sonner"
import { afterEach, beforeEach, test, vi } from "vitest"

import { Zones } from "@/features/zones/page"
import { ZonePage } from "@/features/zones/zone-page"
import i18n from "@/i18n"
import type { Rights, Role } from "@/lib/session/store"

import { json, problem } from "../../../helpers.ts"
import { callsTo, documentAnswer, renderPage, serve } from "../../../render-page.tsx"

const words = (key: string, values: Record<string, string> = {}) => i18n.t(`zones.signing.${key}`, values)
const CHECK = "/api/zone-signing/override/check"
const TAKE = "/api/zone-signing/override"
const ZONE = {
  id: "home",
  name: "home.example.",
  kind: "primary",
  state: "static",
  enabled: true,
  serial: 7,
  can_sign: true,
  ns_ttl: { set: null, in_force: 3600 },
}
const HELD = {
  zone: "home",
  name: "home.example.",
  state: "held",
  keys: [{ tag: 60485, algorithm: "ed25519", role: "csk", state: "active", dnskey: "257 3 15 AA" }],
  ds: [],
  warnings: [],
  parent_kind: "public",
}
const SIGNED = { ...HELD, state: "signed", serial: 9, source_serial: 7, signatures_end: 4_000_000_000 }
const DS = "home.example. IN DS 60485 13 2 D4B7D520E7BB5F0F67674A0CCEB1E3E0614B93C4F9E99B8383F6A1E4469DA50A"
// The preview number `n`: each one has asks of its own.
const preview = (n: number, parts: object = {}) => ({
  apex: "home.example.",
  lines: ["home.example. is held since then.", "<b id=evil>A fact</b>", DS],
  ways: [
    { action: "serve", ask: `serve-${n}`, words: "This node signed with this key file last." },
    { action: "leave", ask: `leave-${n}`, words: "Validating clients refuse the zone." },
    { action: "delete", reason: "this way is only for a signed zone whose records do not read" },
  ],
  ...parts,
})
const done = (action: string) => () =>
  json({ apex: "home.example.", action, command: "c", answer: "the hold ended with the serial 9" })
const refuses = (status: number, type: string, detail?: string) => () =>
  problem(status, { type: `/problems/${type}`, title: `The title of ${type}`, ...(detail ? { detail } : {}) })
const noAnswer = () => {
  throw new TypeError("no answer")
}

type Account = { role?: Role; rights?: Rights }
type Play = {
  takes?: readonly (() => Response | Promise<Response>)[]
  checks?: readonly (() => Response)[]
  signing?: readonly object[]
  zone?: object
  account?: Account
  // The names of the health on the Zones page, one list for each read, and the zones of its list.
  names?: readonly (readonly object[])[]
  list?: readonly object[]
  // Whether the server has no zone after the first decision.
  goneAfterTake?: boolean
}

function mount(place: "zone" | "zones", play: Play) {
  const { takes = [], checks, signing = [HELD], zone = {}, account = { role: "admin" }, names = [[]], list = [] } = play
  const counts = { take: 0, check: 0, signing: 0, health: 0 }
  const at = <T,>(answers: readonly T[], count: keyof typeof counts) =>
    answers[Math.min(counts[count]++, answers.length - 1)]
  const { calls } = serve((request, path) => {
    if (path === "/api/openapi.json") return documentAnswer("loaded")
    if (path === TAKE) return at(takes, "take")?.()
    if (path === CHECK) return checks ? at(checks, "check")?.() : json(preview(++counts.check))
    if (path === "/api/zones") return json(list)
    if (path === "/api/health")
      return json({ live: true, revision: 7, listen: [], withheld_names: at(names, "health") })
    if (play.goneAfterTake && counts.take > 0 && path.startsWith("/api/zones/home")) return refuses(404, "not-found")()
    if (path === "/api/zones/home") return json({ ...ZONE, ...zone }, 200, { etag: '"7.zone"' })
    if (path === "/api/zones/home/records") return json({ records: [], version: "v1", zone: "home" })
    if (path === "/api/zones/home/signing" && request.method === "GET") return json(at(signing, "signing"))
    return undefined
  })
  const page =
    place === "zone"
      ? renderPage(ZonePage, { route: "zones/$id", at: "/zones/home/?tab=signing", ...account })
      : renderPage(Zones, { route: "zones", at: "/zones/", ...account })
  const sent = () => callsTo(calls, "POST", TAKE)
  return {
    ...page,
    calls,
    bodies: () => sent().map(({ init }) => JSON.parse(String(init?.body)) as Record<string, string>),
    asks: () => sent().map(({ init }) => (JSON.parse(String(init?.body)) as { ask: string }).ask),
    keys: () => sent().map(({ init }) => new Headers(init?.headers).get("idempotency-key")),
    checked: () => callsTo(calls, "POST", CHECK).length,
    reads: () => callsTo(calls, "GET", "/api/zones/home/signing").length,
  }
}

const DIALOG = { name: "Decide about home.example" }
const drawers = () => screen.queryAllByRole("dialog", DIALOG).length
const drawer = () => within(screen.getByRole("dialog", DIALOG))
const text = () => screen.getByRole("dialog", DIALOG).textContent ?? ""
// A name of the health that no zone has, and another zone in the list.
const GONE = [{ name: "home.example.", reason: "signed_before" }]
const ZONE_ROW = { ...ZONE, id: "other", name: "other.example." }
const RED = /^(End the hold|Stop signing now|Delete the zone)$/
const red = () => drawer().getByRole("button", { name: RED }) as HTMLButtonElement
const reds = () => drawer().queryAllByRole("button", { name: RED }).length
const field = () => drawer().getByRole("textbox", { name: "Type home.example to go on" }) as HTMLInputElement
const chosen = () => drawer().queryAllByRole("radio", { checked: true }).length
const SERVE = "Answer again, signed with the key in place"
const LEAVE = "Answer with no signature"
const pick = async (user: UserEvent, name: string) => user.click(await drawer().findByRole("radio", { name }))
async function openForm(user: UserEvent) {
  const panel = within(await screen.findByRole("tabpanel", { name: "Signing" }))
  await user.click(await panel.findByRole("button", { name: "Decide" }))
  await screen.findByRole("dialog", DIALOG)
}
async function decide(user: UserEvent, name = SERVE) {
  await pick(user, name)
  await user.type(field(), "home.example")
  await user.click(red())
}
// The form has a new preview, with no way and no typed name.
async function startsAgain(page: { checked: () => number }, count: number) {
  await waitFor(() => assert.equal(page.checked(), count))
  await drawer().findAllByRole("radio")
  assert.deepEqual([chosen(), reds(), drawer().queryAllByRole("textbox").length], [0, 0, 0])
}

const toasts: string[] = []
beforeEach(() => {
  toasts.length = 0
  for (const kind of ["success", "info", "warning", "error"] as const) {
    vi.spyOn(toast, kind).mockImplementation((message, options) => {
      const more = typeof options?.description === "string" ? ` | ${options.description}` : ""
      toasts.push(`${kind}: ${String(message)}${more}`)
      return 0
    })
  }
})
afterEach(() => vi.restoreAllMocks())

const zones = (level: "view" | "modify" | "delete"): Rights => ({
  admin: false,
  sections: [{ section: "zones", level }],
  zones: [],
})
// Each account, whether it decides, and whether it sees the held names of the Zones page.
const RIGHTS: readonly [string, Account, boolean, boolean][] = [
  ["the role viewer", { role: "viewer" }, false, true],
  ["the role operator", { role: "operator" }, false, true],
  ["delete on zones", { role: "limited", rights: zones("delete") }, false, false],
  [
    "the rights of an administrator from a group",
    { role: "limited", rights: { ...zones("view"), admin: true } },
    true,
    true,
  ],
  ["the role admin", { role: "admin" }, true, true],
]
for (const [name, account, can, sees] of RIGHTS) {
  test(`an account with ${name} ${can ? "gets" : "does not get"} the decision, and no page asks for it alone`, async () => {
    const page = mount("zone", { account })
    await screen.findByRole("heading", { name: "Held" })
    assert.equal(screen.queryAllByRole("button", { name: "Decide" }).length, can ? 1 : 0)
    assert.equal(page.checked(), 0)
    page.unmount()
    const list = mount("zones", { account, list: [ZONE_ROW], names: [GONE] })
    await screen.findByRole("link", { name: "other.example" })
    if (sees) await screen.findByText("home.example")
    assert.equal(screen.queryAllByRole("heading", { name: "Held names" }).length, sees ? 1 : 0)
    assert.equal(screen.queryAllByRole("button", DIALOG).length, can ? 1 : 0)
    assert.equal(list.checked(), 0)
  })
}

test("a held or stopped zone has the decision, and a zone that is turned off does not", async () => {
  for (const [state, zone, count] of [
    ["held", {}, 1],
    ["stopped", {}, 1],
    ["signed", {}, 0],
    ["waits", {}, 0],
    ["held", { enabled: false }, 0],
    ["stopped", { enabled: false }, 0],
  ] as const) {
    const page = mount("zone", { signing: [{ ...HELD, state }], zone })
    await screen.findByRole("table", { name: "Keys" })
    assert.equal(screen.queryAllByRole("button", { name: "Decide" }).length, count, `${state} ${JSON.stringify(zone)}`)
    page.unmount()
  }
})

test("the form shows the words of the server as text, and no way is chosen", async () => {
  const user = userEvent.setup()
  mount("zone", {})
  await openForm(user)
  await drawer().findByText(DS)
  assert.equal(drawer().queryAllByText("<b id=evil>A fact</b>").length, 1)
  assert.equal(document.querySelectorAll("#evil").length, 0)
  assert.equal(drawer().queryAllByText(words("decide.compare")).length, 1)
  assert.deepEqual([drawer().getAllByRole("radio").length, chosen(), reds()], [2, 0, 0])
  // The rule stands before the risk, and the closed way has its reason and no choice.
  const all = text()
  const order = [
    words("decide.rule.serve"),
    "This node signed with this key file last.",
    words("decide.rule.leave"),
    "Validating clients refuse the zone.",
    words("decide.refuses"),
    words("decide.way.delete"),
    "this way is only for a signed zone whose records do not read",
  ].map((part) => all.indexOf(part))
  assert.deepEqual(
    [...order].sort((a, b) => a - b),
    order,
  )
  assert.equal(order.includes(-1), false)
  assert.equal(all.split(words("decide.refuses")).length, 2)
  assert.equal(all.includes(words("decide.rule.delete")), false)
})

test("the red button needs the whole name, and another way empties it", async () => {
  const user = userEvent.setup()
  const page = mount("zone", { takes: [done("leave")] })
  await openForm(user)
  await pick(user, SERVE)
  assert.deepEqual([red().textContent, red().disabled, field().value], ["End the hold", true, ""])
  for (const [typed, on] of [
    ["home", false],
    ["www.home.example", false],
    ["home .example", false],
    ["home.example", true],
    ["HOME.Example.", true],
  ] as const) {
    fireEvent.change(field(), { target: { value: typed } })
    assert.equal(red().disabled, !on, typed)
    if (!on) fireEvent.submit(field().form as HTMLFormElement)
  }
  assert.equal(page.bodies().length, 0)
  await pick(user, LEAVE)
  assert.deepEqual([red().textContent, red().disabled, field().value], ["Stop signing now", true, ""])
  await user.type(field(), "home.example")
  await user.click(red())
  await waitFor(() => assert.equal(page.bodies().length, 1))
  assert.deepEqual(page.bodies()[0], {
    apex: "home.example.",
    action: "leave",
    ask: "leave-1",
    confirm: "home.example",
  })
  assert.deepEqual(page.keys(), [null])
})

test("a success closes the form with what the server did, and the tab reads again", async () => {
  const user = userEvent.setup()
  const page = mount("zone", { takes: [done("serve")], signing: [HELD, SIGNED] })
  await openForm(user)
  await decide(user)
  await waitFor(() => assert.equal(drawers(), 0))
  assert.deepEqual(toasts, ["success: Ended the hold of home.example | the hold ended with the serial 9"])
  await screen.findByRole("heading", { name: "Signed" })
  assert.equal(page.reads(), 2)
})

test("a deletion opens the list of the zones", async () => {
  const user = userEvent.setup()
  const ways = [{ action: "delete", ask: "delete-1", words: "The records go." }]
  const page = mount("zone", { takes: [done("delete")], checks: [() => json(preview(1, { ways }))] })
  await openForm(user)
  await decide(user, "Delete the zone with its files")
  await waitFor(() => assert.equal(page.router.state.location.pathname, "/zones/"))
  assert.deepEqual(toasts, ["success: Deleted the zone home.example | the hold ended with the serial 9"])
})

const REFUSALS: readonly [string, () => Response, RegExp][] = [
  [
    "something moved",
    refuses(409, "signing-changed"),
    /^Something changed since you read this, so the server did nothing/,
  ],
  ["a restore ended it", refuses(409, "signing-unknown"), /nobody knows if it was done/],
  [
    "the server refuses it",
    refuses(409, "signing-refused", "the clock stands"),
    /^The title of signing-refusedthe clock stands$/,
  ],
  ["the name is wrong", refuses(400, "bad-request", "`confirm` has to be the apex"), /`confirm` has to be the apex$/],
  ["too many attempts", refuses(429, "too-many-attempts"), /^The title of too-many-attempts$/],
]
for (const [name, answer, says] of REFUSALS) {
  test(`after a refusal, ${name}, only an ask of a new preview goes out`, async () => {
    const user = userEvent.setup()
    const page = mount("zone", { takes: [answer, done("serve")] })
    await openForm(user)
    await decide(user)
    await startsAgain(page, 2)
    assert.match(drawer().getByRole("alert").textContent ?? "", says)
    assert.equal(document.activeElement?.getAttribute("role"), "alert")
    assert.deepEqual(toasts, [])
    await decide(user)
    await waitFor(() => assert.equal(drawers(), 0))
    assert.deepEqual(page.asks(), ["serve-1", "serve-2"])
  })
}

test("an unknown outcome is named as unknown, and only the same request goes again, also after a close", async () => {
  const user = userEvent.setup()
  const open = refuses(409, "not-settled", "the last change is not at its end")
  const page = mount("zone", { takes: [open, open, done("serve")], signing: [HELD, HELD, HELD, SIGNED] })
  await openForm(user)
  await decide(user)
  await drawer().findByText(words("decide.unsure"))
  assert.deepEqual([toasts.length, page.checked(), drawers()], [0, 1, 1])
  const locked = () => [
    field().disabled,
    red().disabled,
    drawer().getByRole("radio", { name: LEAVE }).getAttribute("aria-disabled"),
    (drawer().getByRole("button", { name: "Read again" }) as HTMLButtonElement).disabled,
  ]
  assert.deepEqual(locked(), [true, false, "true", true])
  await user.click(drawer().getByRole("button", { name: "Cancel" }))
  await waitFor(() => assert.equal(drawers(), 0))
  await screen.findByText(words("decide.unsureClosed", { name: "home.example" }))
  await openForm(user)
  assert.deepEqual([field().value, chosen(), locked().join()], ["home.example", 1, "true,false,true,true"])
  await user.click(red())
  await waitFor(() => assert.equal(page.asks().length, 2))
  await drawer().findByText(words("decide.unsure"))
  await user.click(red())
  await waitFor(() => assert.equal(drawers(), 0))
  assert.deepEqual(page.asks(), ["serve-1", "serve-1", "serve-1"])
  assert.equal(page.checked(), 1)
  assert.deepEqual(toasts, ["success: Ended the hold of home.example | the hold ended with the serial 9"])
  assert.equal(screen.queryAllByText(words("decide.unsureClosed", { name: "home.example" })).length, 0)
})

test("while a decision is on its way, a move away and a reload ask, on both pages", async () => {
  const user = userEvent.setup()
  const never = () => new Promise<Response>(() => {})
  for (const place of ["zone", "zones"] as const) {
    const page = mount(place, { takes: [never], names: [GONE] })
    // What the history of a browser asks each blocker before a reload. The history of a test has no such event.
    const reloadAsks = () =>
      page.router.history
        ._getBlockers()
        .some(({ enableBeforeUnload: asks }) => (typeof asks === "function" ? asks() : (asks ?? true)))
    if (place === "zone") await openForm(user)
    else await user.click(await screen.findByRole("button", DIALOG))
    await screen.findByRole("dialog", DIALOG)
    await pick(user, SERVE)
    await user.type(field(), "home.example")
    assert.equal(reloadAsks(), false, place)
    await user.click(red())
    await waitFor(() => assert.equal(page.asks().length, 1))
    assert.equal(reloadAsks(), true, place)
    const from = page.router.state.location.pathname
    void page.router.navigate({ to: "/audit/" as never })
    const question = await screen.findByRole("alertdialog")
    assert.equal(within(question).getAllByText(words("decide.leaveText")).length, 1)
    assert.equal(page.router.state.location.pathname, from)
    page.unmount()
  }
})

test("the question keeps its words while an unknown decision goes again", async () => {
  const user = userEvent.setup()
  const page = mount("zone", {
    takes: [refuses(500, "internal"), () => new Promise<Response>(() => {})],
  })
  await openForm(user)
  await decide(user)
  await drawer().findByText(words("decide.unsure"))
  await user.click(red())
  await waitFor(() => assert.equal(page.asks().length, 2))
  void page.router.navigate({ to: "/audit/" as never })
  const question = await screen.findByRole("alertdialog")
  assert.equal(within(question).getAllByText(words("decide.leaveText")).length, 1)
})

test("an outcome that the server could not read is no refusal, and the same decision goes again", async () => {
  const user = userEvent.setup()
  const page = mount("zone", {
    takes: [refuses(500, "outcome-unread", "the store did not read"), done("serve")],
  })
  await openForm(user)
  await decide(user)
  await drawer().findByText(words("decide.unsure"))
  await user.click(red())
  await waitFor(() => assert.equal(page.asks().length, 2))
  assert.deepEqual(page.asks()[1], page.asks()[0])
})

test("a refusal after a lost try says first that the earlier try can have worked, and the form is free", async () => {
  const user = userEvent.setup()
  const page = mount("zone", {
    takes: [refuses(500, "internal"), refuses(409, "signing-refused", "the clock stands")],
  })
  await openForm(user)
  await decide(user)
  await drawer().findByText(words("decide.unsure"))
  await user.click(red())
  await startsAgain(page, 2)
  const says = drawer().getByRole("alert").textContent ?? ""
  assert.equal(says, `${words("decide.earlier")}The title of signing-refusedthe clock stands`)
  assert.match(says, /^An earlier try/)
  assert.equal(document.activeElement?.getAttribute("role"), "alert")
})

test("an unknown deletion keeps the page and its decision, also where the zone is gone", async () => {
  const user = userEvent.setup()
  const ways = [{ action: "delete", ask: "delete-1", words: "The records go." }]
  const page = mount("zone", {
    takes: [refuses(500, "internal"), done("delete")],
    checks: [() => json(preview(1, { ways }))],
    goneAfterTake: true,
  })
  await openForm(user)
  await decide(user, "Delete the zone with its files")
  await drawer().findByText(words("decide.unsure"))
  // A read that starts now has its time to end.
  await new Promise((go) => setTimeout(go, 100))
  assert.equal(drawers(), 1)
  await user.click(red())
  await waitFor(() => assert.equal(page.router.state.location.pathname, "/zones/"))
  assert.deepEqual(page.asks(), ["delete-1", "delete-1"])
  assert.deepEqual(toasts, ["success: Deleted the zone home.example | the hold ended with the serial 9"])
})

test("the way back to an unknown decision stays while the tab shows another state", async () => {
  const user = userEvent.setup()
  mount("zone", { takes: [refuses(500, "internal"), done("serve")], signing: [HELD, SIGNED] })
  await openForm(user)
  await decide(user)
  await drawer().findByText(words("decide.unsure"))
  await user.click(drawer().getByRole("button", { name: "Cancel" }))
  await screen.findByRole("heading", { name: "Signed" })
  assert.equal(screen.queryAllByRole("button", { name: "Decide" }).length, 1)
  await openForm(user)
  await user.click(red())
  await waitFor(() => assert.equal(screen.queryAllByRole("button", { name: "Decide" }).length, 0))
})

test("a name that nothing holds any more closes the form and reads the page again", async () => {
  const user = userEvent.setup()
  const page = mount("zone", { checks: [refuses(404, "nothing-held")], signing: [HELD, SIGNED] })
  await user.click(await screen.findByRole("button", { name: "Decide" }))
  await waitFor(() => assert.equal(toasts.length, 1))
  assert.deepEqual(toasts, [`info: ${words("decide.gone", { name: "home.example" })}`])
  await screen.findByRole("heading", { name: "Signed" })
  await waitFor(() => assert.equal(drawers(), 0))
  assert.equal(page.reads(), 2)
})

test("a preview that does not come says why, and has nothing to choose", async () => {
  const user = userEvent.setup()
  for (const [answer, says] of [
    [refuses(409, "not-settled", "the override runs"), words("decide.notSettled")],
    [refuses(403, "forbidden"), words("decide.forbidden")],
    [refuses(409, "signing-refused", "the facts are lost"), "the facts are lost"],
    [() => json(preview(1, { apex: "other.example." })), "The answer does not say what stands."],
  ] as const) {
    const page = mount("zone", { checks: [answer] })
    await openForm(user)
    await drawer().findByText(says)
    assert.deepEqual([drawer().queryAllByRole("radio").length, reds()], [0, 0], says)
    page.unmount()
  }
})

test("Read again gives a new preview, and no old ask goes out after it", async () => {
  const user = userEvent.setup()
  const page = mount("zone", { takes: [done("serve")] })
  await openForm(user)
  await pick(user, SERVE)
  await user.type(field(), "home.example")
  await user.click(drawer().getByRole("button", { name: "Read again" }))
  await startsAgain(page, 2)
  await decide(user)
  await waitFor(() => assert.deepEqual(page.asks(), ["serve-2"]))
})

test("no address and no storage holds an ask", async () => {
  const user = userEvent.setup()
  const page = mount("zone", { takes: [refuses(500, "internal")] })
  await openForm(user)
  await decide(user)
  await drawer().findByText(words("decide.unsure"))
  const kept = JSON.stringify([{ ...localStorage }, { ...sessionStorage }, page.router.state.location.href])
  assert.equal(/serve-1|D4B7/.test(kept), false)
})

test("an administrator goes from Stop signing to the decision, and nobody else sees that way", async () => {
  const user = userEvent.setup()
  const WAITS = { ...SIGNED, stop_wait: { reason: "running", proved_seconds: 86_400, needed_seconds: 604_800 } }
  for (const [parts, button, intro] of [
    [{}, "Stop now, without the wait", "stopSigning.nowPublic"],
    [{ parent_kind: "local_use" }, "Stop now", "stopSigning.removeLocal"],
    [{ parent_kind: "routed" }, "Stop now", "stopSigning.waitYourself"],
  ] as const) {
    for (const role of ["operator", "admin"] as const) {
      const page = mount("zone", { signing: [{ ...WAITS, ...parts }], account: { role } })
      await user.click(await screen.findByRole("button", { name: "Stop signing" }))
      const stop = within(await screen.findByRole("dialog", { name: "Stop signing" }))
      assert.equal(stop.queryAllByRole("button", { name: button }).length, role === "admin" ? 1 : 0)
      if (role === "admin") {
        assert.equal(page.checked(), 0)
        await user.click(stop.getByRole("button", { name: button }))
        await screen.findByRole("dialog", DIALOG)
        await drawer().findAllByRole("radio")
        assert.equal(screen.queryAllByRole("dialog", { name: "Stop signing" }).length, 0)
        assert.equal(text().indexOf(words(intro)) < text().indexOf("What stands now"), true)
        assert.equal(text().includes(words(intro)), true)
      }
      page.unmount()
    }
  }
})

test("a name with no zone has the decision on the Zones page, and it goes from the block after a success", async () => {
  const user = userEvent.setup()
  const page = mount("zones", { names: [GONE, []], takes: [done("leave")] })
  await user.click(await screen.findByRole("button", DIALOG))
  await screen.findByRole("dialog", DIALOG)
  await decide(user, LEAVE)
  await waitFor(() => assert.equal(drawers(), 0))
  assert.deepEqual(toasts, ["success: Stopped the signing of home.example | the hold ended with the serial 9"])
  await waitFor(() => assert.equal(screen.queryAllByRole("button", DIALOG).length, 0))
  assert.equal(page.bodies()[0]?.apex, "home.example.")
})

test("an unknown decision keeps its row on the Zones page after the server lists the name no more", async () => {
  const user = userEvent.setup()
  const page = mount("zones", { names: [GONE, []], takes: [refuses(500, "internal"), done("leave")] })
  await user.click(await screen.findByRole("button", DIALOG))
  await screen.findByRole("dialog", DIALOG)
  await decide(user, LEAVE)
  await drawer().findByText(words("decide.unsure"))
  await user.click(drawer().getByRole("button", { name: "Cancel" }))
  await screen.findByText(words("decide.unsureClosed", { name: "home.example" }))
  await user.click(await screen.findByRole("button", DIALOG))
  await user.click(red())
  await waitFor(() => assert.equal(screen.queryAllByRole("button", DIALOG).length, 0))
  assert.deepEqual(page.asks(), ["leave-1", "leave-1"])
})

test(
  "a lost connection sends the same decision again and never says that it was done",
  { timeout: 20_000 },
  async () => {
    const user = userEvent.setup()
    const page = mount("zone", { takes: [noAnswer] })
    await openForm(user)
    await decide(user)
    await waitFor(() => assert.equal(drawer().queryAllByText(words("decide.unsure")).length, 1), { timeout: 10_000 })
    assert.deepEqual([...new Set(page.asks())], ["serve-1"])
    assert.equal(page.asks().length, 3)
    assert.deepEqual(toasts, [])
  },
)
