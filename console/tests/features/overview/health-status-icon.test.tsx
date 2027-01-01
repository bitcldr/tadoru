// The status icon of the overview, features/overview/health-status.tsx, rendered: the icon beside
// the title of the page and its popup. The problems and the words come from pure files, with
// their tests in health.test.ts and health-status.test.ts. The switch of the top bar is a stand-in
// that says nothing of blocking, and the links are plain anchors. Each assert compares a text, a
// number or a boolean, never an element.
import assert from "node:assert/strict"

import {
  RiCheckboxCircleLine,
  RiCloseCircleLine,
  RiErrorWarningLine,
  RiQuestionLine,
  type RemixiconComponentType,
} from "@remixicon/react"
import { act, render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { useState } from "react"
import { test, vi } from "vitest"

import type { Retry } from "@/components/feedback/states"
import { HealthProblems, HealthStatus } from "@/features/overview/health-status"
import type { HealthRead } from "@/features/overview/health"
import type { Health } from "@/lib/api/health"
import { formatHourOfDate } from "@/lib/format"
import type { Problem } from "@/lib/api/problem"
import type { Panel } from "@/lib/polling/panel"

import { english } from "../../helpers.ts"

vi.mock("@/components/nav/link", () => import("../../page-mocks.tsx"))
vi.mock("@/contexts/blocking", () => ({ useBlocking: () => ({ current: null, answeredAt: 0 }) }))
// The role of the session, which a test sets. With none, every problem keeps its link.
const session = vi.hoisted(() => ({ role: null as string | null }))
vi.mock("@/contexts/session", () => ({
  useSession: () => (session.role === null ? null : { identity: { name: "ada", role: session.role } }),
}))

const words = (key: string, values: Record<string, unknown> = {}) =>
  String(english(key)).replace(/\{\{(\w+)[^}]*\}\}/g, (_, name: string) => String(values[name]))

const NOW = Date.UTC(2026, 9, 18, 21, 0, 0)
const BASE: Health = { live: true, revision: 7, listen: ["0.0.0.0:53"], upstreams: 2, query_log: "ready" }
const FAILURE: Problem = { type: "about:blank", title: "Internal Server Error", status: 500 }
const RETRY: Retry = { onRetry: () => undefined, busy: false }

const read = (health: Health, extra: Partial<HealthRead> = {}): Panel<HealthRead> => ({
  data: { health, readAt: NOW, ...extra },
  problem: null,
})

// The icon, with whether its popup is open in a state, as the page keeps it.
function Status({ panel, retry = RETRY }: { panel: Panel<HealthRead>; retry?: Retry }) {
  const [open, setOpen] = useState(false)
  return <HealthStatus panel={panel} retry={retry} open={open} onOpenChange={setOpen} />
}
const status = (panel: Panel<HealthRead>) => render(<Status panel={panel} />)
const button = () => screen.getByRole("button", { name: /^Health of the server: / })
const popup = () => document.querySelector('[data-slot="popover-content"]')

// The outline of an icon of Remix Icon: the path of its svg, which differs from icon to icon.
function shapeOf(Icon: RemixiconComponentType): string | null {
  const { container, unmount } = render(<Icon />)
  const shape = container.querySelector("path")?.getAttribute("d") ?? null
  unmount()
  return shape
}
const iconOf = () => button().querySelector("svg")

const LEVELS = [
  ["normal", BASE, RiCheckboxCircleLine, "text-pine", words("overview.health.normal")],
  [
    "degraded",
    { ...BASE, discovery: { ok: false, local_answer: [], name: "dns.example", sets: [] } },
    RiErrorWarningLine,
    "text-ochre",
    words("overview.health.degraded_one", { count: 1 }),
  ],
  [
    "failing",
    { ...BASE, dnssec: { ok: false } },
    RiCloseCircleLine,
    "text-crimson",
    words("overview.health.failing_one", { count: 1 }),
  ],
] as const

for (const [level, health, Icon, color, summary] of LEVELS) {
  test(`the ${level} level has an icon of its own shape and its state color, and the button names the summary`, () => {
    const shape = shapeOf(Icon)
    status(read(health as Health))
    assert.equal(button().getAttribute("aria-label"), words("overview.health.label", { summary }))
    assert.ok(shape !== null, "the icon has no path")
    assert.equal(iconOf()?.querySelector("path")?.getAttribute("d"), shape)
    assert.equal(iconOf()?.classList.contains(color), true, color)
  })
}

test("a click opens the popup, named by its title, and the popup fits a screen of 360 px", async () => {
  const user = userEvent.setup()
  status(read(BASE))
  await user.click(button())
  const dialog = await screen.findByRole("dialog", { name: words("overview.health.normal") })
  assert.equal(within(dialog).getByRole("heading").textContent, words("overview.health.normal"))
  // A popup taller than the screen, such as one with many problems on a phone, scrolls inside.
  for (const name of ["w-80", "max-w-(--available-width)", "max-h-(--available-height)", "overflow-y-auto"]) {
    assert.equal(popup()?.classList.contains(name), true, name)
  }
})

for (const key of ["{Enter}", " "]) {
  test(`${key === " " ? "Space" : "Enter"} opens the popup`, async () => {
    const user = userEvent.setup()
    status(read(BASE))
    button().focus()
    await user.keyboard(key)
    await screen.findByRole("dialog", { name: words("overview.health.normal") })
  })
}

test("a pointer that rests on the icon opens the popup", async () => {
  // Fake timers that move with the clock, so the delay of the hover passes with no wait on the
  // real clock, and the hover of user-event, which waits on timers of its own, still ends.
  vi.useFakeTimers({ shouldAdvanceTime: true })
  const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime })
  status(read(BASE))
  await user.hover(button())
  await act(() => vi.advanceTimersByTimeAsync(1_000))
  const open = popup() !== null
  vi.useRealTimers()
  assert.equal(open, true, "no popup is open")
})

// A problem with a page links to it. A problem that names a setting opens the settings page at it,
// and a problem with no page is plain text. The start of the server comes last.
test("the popup lists the problems with their links, and since when the server runs", async () => {
  const user = userEvent.setup()
  const health: Health = {
    ...BASE,
    dnssec: { ok: false },
    clock: { state: "wrong", floor: 0, grace: false, graced: 0, now: NOW / 1000, refused: 0, witnessed: true },
    secrets: [{ name: "tls_pkcs12_password", reason: "wrong_mode" }],
  }
  status(read(health, { info: { uptime_seconds: 3600 } as HealthRead["info"] }))
  await user.click(button())
  const dialog = await screen.findByRole("dialog")
  const items = within(dialog).getAllByRole("listitem")
  assert.equal(items.length, 3)
  const links = within(dialog)
    .getAllByRole("link")
    .map((link) => [link.textContent, link.getAttribute("href")])
  assert.deepEqual(links, [
    [words("overview.health.dnssec"), "/settings/dns/"],
    [
      words("overview.health.secret.wrong_mode", { name: "tls_pkcs12_password" }),
      "/settings/node/?setting=tls_pkcs12_password",
    ],
  ])
  const clock = items.find((item) => item.textContent?.startsWith(words("overview.health.clock")))
  assert.ok(clock !== undefined, "the popup does not list the clock")
  assert.equal(within(clock).queryByRole("link") === null, true, "the clock has a link")
  // The time of the start is in the zone of the browser, as the formatter of the console gives it.
  const running = words("overview.running", { since: formatHourOfDate(NOW - 3_600_000) })
  assert.equal(dialog.lastElementChild?.textContent, running)
})

test("the problem of the key file links to Shared keys for an operator, and is plain text for a viewer", async () => {
  const health: Health = { ...BASE, tsig_keys: { reason: "wrong_mode" } }
  const text = words("overview.health.tsigKeys.wrong_mode")
  for (const [role, href] of [
    ["operator", "/settings/keys/"],
    ["viewer", null],
  ] as const) {
    session.role = role
    const user = userEvent.setup()
    const { unmount } = status(read(health))
    await user.click(button())
    const dialog = await screen.findByRole("dialog")
    const item = within(dialog)
      .getAllByRole("listitem")
      .find((entry) => entry.textContent?.startsWith(text))
    assert.ok(item !== undefined, `${role}: the popup does not list the key file`)
    assert.equal(within(item).queryByRole("link")?.getAttribute("href") ?? null, href, role)
    unmount()
  }
  session.role = null
})

test("the problem of the API tokens opens the tokens that the account can see", async () => {
  for (const [role, count, text, href, help] of [
    ["admin", 1, "1 API token ends within 14 days", "/settings/accounts/?tab=tokens", "tokens"],
    ["viewer", 2, "2 API tokens end within 14 days", "/account/?tab=tokens", "tokensOwn"],
  ] as const) {
    session.role = role
    const user = userEvent.setup()
    const { unmount } = status(read({ ...BASE, tokens_ending_soon: count }))
    await user.click(button())
    const item = within(await screen.findByRole("dialog")).getByRole("listitem")
    const link = within(item).getByRole("link")
    assert.deepEqual([link.textContent, link.getAttribute("href")], [text, href], role)
    assert.equal(item.lastElementChild?.textContent, words(`overview.health.help.${help}`), role)
    unmount()
  }
  session.role = null
})

// Each problem has a second line, in the muted color under it, that says what it means and what
// to do. The words of the server, where they come, sit between the two, with a line at their left.
test("each problem of the popup has its line of help under it, after the words of the server", async () => {
  const user = userEvent.setup()
  const health: Health = {
    ...BASE,
    certificates: [{ file: "certs/dot.pem", ok: false, state: "reload_failed", problem: "the key does not match" }],
  }
  status(read(health))
  await user.click(button())
  const item = within(await screen.findByRole("dialog")).getByRole("listitem")
  const parts = [...item.children].map((part) => part.textContent)
  assert.deepEqual(parts, [
    words("overview.health.certificate.reload_failed", { file: "certs/dot.pem" }),
    "the key does not match",
    words("overview.health.help.certificate.reload_failed"),
  ])
  assert.equal(item.children[1]?.classList.contains("border-l-2"), true, "the words of the server have no line")
  assert.equal(item.children[2]?.classList.contains("text-muted-foreground"), true, "the help is not muted")
})

// A zone that the serial witness stops needs more than one step, so they come as a numbered list
// under the line of help, in the order in which the user does them.
test("a zone that the witness stops has its steps in a numbered list under the line of help", async () => {
  const user = userEvent.setup()
  const zones: Health["zones"] = [
    { zone: "partner", state: "stopped", reason: "witness-behind: why", witness_stop: "behind" },
  ]
  status(read({ ...BASE, zones }))
  await user.click(button())
  const help = await within(await screen.findByRole("dialog")).findByText(words("overview.health.help.witness.behind"))
  const steps = help.nextElementSibling
  assert.equal(steps?.tagName, "OL")
  assert.deepEqual(
    [...(steps?.children ?? [])].map((step) => step.textContent),
    [words("overview.health.help.witnessSteps.moveSerial"), words("overview.health.help.witnessSteps.resetCopy")],
  )
})

// Each list that serves nothing shows by its id, with why in the words of the console, before the line
// of help. An admin also reads the text of the server, with the address, and a gate that refused the
// body gives the text of the server to every role.
test("the problem of the blocklists names each list and why it serves nothing, by the role", async () => {
  const health: Health = {
    ...BASE,
    blocking: {
      ok: false,
      serving: 1,
      sources: 4,
      empty: [
        { id: "nas", state: "unreachable", problem: "connect 192.168.1.5:443: refused", unreached: "inside" },
        { id: "tiny", state: "refused", problem: "3 rules" },
        { id: "new" },
      ],
    },
  }
  const inside = words("blocklists.unreached.inside")
  for (const [role, nas] of [
    ["operator", ["nas", inside]],
    ["viewer", ["nas", inside]],
    ["admin", ["nas", inside, "connect 192.168.1.5:443: refused"]],
  ] as const) {
    session.role = role
    const user = userEvent.setup()
    const { unmount } = status(read(health))
    await user.click(button())
    const dialog = await screen.findByRole("dialog")
    const item = within(dialog)
      .getAllByRole("listitem")
      .find((entry) => entry.textContent?.startsWith(words("overview.health.blocklists", { failing: 3, total: 4 })))
    assert.ok(item !== undefined, `${role}: the popup does not list the blocklists`)
    const lists = within(item).getAllByRole("listitem")
    const parts = lists.map((list) => [...list.children].map((part) => part.textContent))
    assert.deepEqual(parts, [nas, ["tiny", "3 rules"], ["new"]], role)
    assert.equal(lists[0]?.children[0]?.classList.contains("font-mono"), true, "the id is not in the mono face")
    assert.equal(lists[0]?.children[1]?.classList.contains("border-l-2"), false, "the words of the console have a line")
    assert.equal(lists[1]?.children[1]?.classList.contains("border-l-2"), true, "the words of the server have no line")
    // The line of help comes last, under the lists.
    assert.equal(item.lastElementChild?.textContent, words("overview.health.help.blocklists"), role)
    unmount()
  }
  session.role = null
})

test("before the first read the icon is a gray circle, and a live line says that the health loads", () => {
  status({ data: null, problem: null })
  assert.equal(screen.queryByRole("button") === null, true, "the icon is a button before the first read")
  assert.equal(document.querySelector('[data-slot="skeleton"]')?.classList.contains("rounded-full"), true)
  assert.equal(screen.getByRole("status").textContent, words("overview.health.loading"))
})

test("a failed first read is a red question mark, whose popup holds Try again", async () => {
  const user = userEvent.setup()
  const shape = shapeOf(RiQuestionLine)
  status({ data: null, problem: FAILURE })
  const unknown = words("overview.health.unknown")
  assert.equal(button().getAttribute("aria-label"), words("overview.health.label", { summary: unknown }))
  assert.equal(iconOf()?.querySelector("path")?.getAttribute("d"), shape)
  assert.equal(iconOf()?.classList.contains("text-crimson"), true)
  await user.click(button())
  const dialog = await screen.findByRole("dialog", { name: unknown })
  assert.equal(within(dialog).getAllByRole("button", { name: words("feedback.tryAgain") }).length, 1)
})

// The live line is the same element in the loading state and after it, so a screen reader hears
// the change to a failure. After an answer it says nothing.
test("a screen reader hears a first read that fails, in a polite live line by the icon", () => {
  const { rerender } = status({ data: null, problem: null })
  const live = screen.getByRole("status")
  rerender(<Status panel={{ data: null, problem: FAILURE }} retry={RETRY} />)
  assert.equal(screen.getByRole("status") === live, true, "the live line is a new element")
  assert.equal(live.textContent, words("overview.health.unknown"))
  assert.equal(live.classList.contains("sr-only"), true)
  rerender(<Status panel={read(BASE)} retry={RETRY} />)
  assert.equal(live.textContent, "")
})

// After a "Try again" that works, the button of the failure goes, so the focus goes to the title
// of the popup, which stays open with the answer in it.
test("after a Try again that works, the focus goes to the title of the open popup", async () => {
  const user = userEvent.setup()
  function Retried() {
    const [panel, setPanel] = useState<Panel<HealthRead>>({ data: null, problem: FAILURE })
    return <Status panel={panel} retry={{ onRetry: () => setPanel(read(BASE)), busy: false }} />
  }
  render(<Retried />)
  await user.click(button())
  const failed = await screen.findByRole("dialog", { name: words("overview.health.unknown") })
  await user.click(within(failed).getByRole("button", { name: words("feedback.tryAgain") }))
  const normal = words("overview.health.normal")
  await screen.findByRole("dialog", { name: normal })
  await waitFor(() => assert.equal(document.activeElement?.textContent, normal))
  assert.equal(document.activeElement?.getAttribute("data-slot"), "popover-title")
})

// While the update check is on, the popup has a part about releases, after the problems and
// before "Running since". The rules of each state are in tests/lib/update.test.ts.
const NEWER_INFO = {
  version: "0.1.0",
  contract: "3",
  started_at: 0,
  uptime_seconds: 3600,
  update: {
    state: "ok",
    checked_at: NOW / 1000,
    latest: "1.2.0",
    newer: true,
    url: "https://github.com/bitcldr/tadoru/releases/tag/v1.2.0",
  },
} satisfies HealthRead["info"]

test("a newer release shows in its own part, with a link to its notes in a new tab", async () => {
  const user = userEvent.setup()
  status(read({ ...BASE, dnssec: { ok: false } }, { info: NEWER_INFO }))
  await user.click(button())
  const dialog = await screen.findByRole("dialog")
  const running = dialog.lastElementChild
  assert.equal(running?.textContent, words("overview.running", { since: formatHourOfDate(NOW - 3_600_000) }))
  const part = running?.previousElementSibling
  assert.ok(part, "the popup has no part before Running since")
  assert.equal(part.previousElementSibling?.tagName, "UL", "the part does not come after the problems")
  // One line sets the part apart from the problems, and none sits above "Running since".
  assert.equal(part.classList.contains("border-t"), true)
  assert.equal(running?.classList.contains("border-t"), false)
  const [main, link, note] = [...part.children]
  assert.equal(main?.textContent, words("update.newer", { latest: "1.2.0", version: "0.1.0" }))
  assert.equal(link?.textContent, `${words("update.notes", { latest: "1.2.0" })} ${words("shell.newTab")}`)
  assert.equal(link?.getAttribute("href"), NEWER_INFO.update.url)
  assert.equal(link?.getAttribute("target"), "_blank")
  assert.equal(link?.getAttribute("rel"), "noopener noreferrer")
  assert.equal(link?.querySelector(".sr-only")?.textContent, ` ${words("shell.newTab")}`)
  assert.equal(note?.textContent, words("update.checked", { time: formatHourOfDate(NOW) }))
  assert.equal(note?.classList.contains("text-muted-foreground"), true)
})

test("with the check off, the popup has no part about releases", async () => {
  const user = userEvent.setup()
  status(read(BASE, { info: { ...NEWER_INFO, update: undefined } }))
  await user.click(button())
  const dialog = await screen.findByRole("dialog")
  assert.equal(dialog.querySelector(".border-t") === null, true)
  assert.equal(within(dialog).queryByRole("link") === null, true)
})

// A release is not a problem of the health, and neither is a failed check.
test("a newer release and a failed check keep the level and the name of the icon", () => {
  const normal = words("overview.health.label", { summary: words("overview.health.normal") })
  const failed = { ...NEWER_INFO, update: { state: "failed", checked_at: NOW / 1000, reason: "unavailable" } }
  for (const info of [NEWER_INFO, failed] as HealthRead["info"][]) {
    const { unmount } = status(read(BASE, { info }))
    assert.equal(button().getAttribute("aria-label"), normal)
    assert.equal(iconOf()?.classList.contains("text-pine"), true)
    unmount()
  }
})

test("the popup of a failed first read has no part about releases", async () => {
  const user = userEvent.setup()
  status({ data: null, problem: FAILURE })
  await user.click(button())
  const dialog = await screen.findByRole("dialog")
  assert.equal(dialog.textContent?.includes(words("update.newer", { latest: "1.2.0", version: "0.1.0" })), false)
  assert.equal(dialog.querySelector(".border-t") === null, true)
})

// The box over the cards, with "Details" that opens the popup of the icon, as the page puts them.
function Both({ panel }: { panel: Panel<HealthRead> }) {
  const [open, setOpen] = useState(false)
  return (
    <>
      <HealthStatus panel={panel} retry={RETRY} open={open} onOpenChange={setOpen} />
      <HealthProblems panel={panel} retry={RETRY} onDetails={() => setOpen(true)} />
    </>
  )
}
const TROUBLE: Health = {
  ...BASE,
  blocking: { ok: false, sources: 12, serving: 11, empty: [] },
  zones: [{ zone: "guest", state: "frozen", reason: "frozen, so it takes no update until its thaw" }],
}

test("a problem shows in words over the cards, with a link to what fixes it, and Details says more", async () => {
  const user = userEvent.setup()
  render(<Both panel={read(TROUBLE)} />)
  const box = screen.getByRole("region", { name: words("overview.health.failing_one", { count: 1 }) })
  assert.deepEqual(
    within(box)
      .getAllByRole("link")
      .map((link) => [link.textContent, link.getAttribute("href")]),
    [
      [words("overview.health.blocklists", { failing: 1, total: 12 }), "/blocklists/"],
      [
        words("overview.health.zone", { zone: "guest", reason: "frozen, so it takes no update until its thaw" }),
        "/zones/$id/",
      ],
    ],
  )
  await user.click(within(box).getByRole("button", { name: words("overview.health.details") }))
  const dialog = await screen.findByRole("dialog")
  assert.equal(within(dialog).getAllByRole("listitem").length, 2)
})

test("a server with no problem has no box", () => {
  render(<Both panel={read(BASE)} />)
  assert.equal(screen.queryByRole("region") === null, true)
  assert.equal(button() !== null, true)
})

test("a first read that failed says so in words too, with Try again", () => {
  render(<Both panel={{ data: null, problem: FAILURE }} />)
  const box = screen.getByRole("region", { name: words("overview.health.unknown") })
  assert.equal(within(box).getByRole("button", { name: words("feedback.tryAgain") }) !== null, true)
})

test("the popup says why a name gives no answer, over what to do", async () => {
  const health: Health = { ...BASE, withheld_names: [{ name: "gone.example.", reason: "signed_before" }] }
  status(read(health, { zones: [] }))
  await userEvent.setup().click(button())
  await waitFor(() => assert.equal(popup() === null, false))
  const item = within(popup() as HTMLElement).getByRole("listitem")
  assert.equal(
    item.textContent,
    words("overview.health.held", { name: "gone.example" }) +
      words("zones.held.why.signed_before") +
      words("overview.health.help.held.decide"),
  )
  assert.equal(within(item).getByRole("link").getAttribute("href"), "/zones/")
})
