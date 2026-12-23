// The History page, History of features/history/page.tsx, rendered at its route. It holds the
// words of the page in each state that a user meets: the title and its line, the columns of the
// table, "Roll back to this", the changes of a row in short and in full, the older pages and their
// end, the empty list, and the question of a rollback with each state of its preview. The pure
// rules have their tests in view.test.ts, changes.test.ts and preview.test.ts. Each assert
// compares a text, a number or a boolean, never an element.
import assert from "node:assert/strict"

import { screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { test } from "vitest"

import { History } from "@/features/history/page"
import i18n from "@/i18n"
import type { Difference, Revision } from "@/lib/api/revisions"

import { json, problem } from "../../helpers.ts"
import { callsTo, renderPage, serve } from "../../render-page.tsx"

const words = (key: string, values?: Record<string, unknown>) => i18n.t(key, values ?? {})

const AT = Date.UTC(2026, 10, 20, 12) / 1000

function revision(number: number, parts: Partial<Revision> = {}): Revision {
  return {
    revision: number,
    command: `c-${number}`,
    summary: `change ${number}`,
    origin: "api",
    actor: "ada",
    state: "activated",
    at: AT,
    running: false,
    restorable: true,
    ...parts,
  }
}

// Revision 43 runs. Revision 42 changed four files, so its row shows three.
const REVISIONS: Revision[] = [
  revision(43, { running: true, restorable: false, tag: '"43.a"' }),
  revision(42, {
    changed: {
      files: ["a.toml", "b.toml", "c.toml", "d.toml"].map((file) => ({ file, change: "replaced" as const })),
    },
  }),
]

// The server: the first page of the list, an empty page below it, the preview of revision 42, and what
// each revision changed.
type Played = { list?: Revision[]; preview?: () => Response; changes?: () => Response }
function playServer({ list = REVISIONS, preview, changes }: Played = {}) {
  return serve((request, path) => {
    if (path === "/api/revisions") {
      const before = new URL(request.url).searchParams.get("before")
      return json(before === null ? list : [])
    }
    if (path === "/api/revisions/42/difference") return preview?.()
    if (path.endsWith("/changes")) return changes?.()
    return undefined
  })
}

const open = () => renderPage(History, { route: "settings/history", at: "/settings/history/" })

const table = () => screen.getByRole("table", { name: words("revisions.title") })

test("the page shows its title, its line, Read again and the columns of the table", async () => {
  playServer()
  open()
  assert.equal(
    (await screen.findByRole("heading", { level: 1, name: words("revisions.title") })).textContent,
    words("revisions.title"),
  )
  assert.equal(screen.getByText(words("revisions.intro")).tagName, "P")
  assert.equal(
    screen.getByRole("button", { name: words("revisions.readAgain") }).textContent,
    words("revisions.readAgain"),
  )
  await screen.findByRole("table", { name: words("revisions.title") })
  assert.deepEqual(
    within(table())
      .getAllByRole("columnheader")
      .map((head) => head.textContent),
    [
      ...["revisions.revision", "revisions.when", "revisions.who", "revisions.what", "revisions.state"].map((key) =>
        words(key),
      ),
      "",
    ],
  )
})

test("the menu of an older revision offers Roll back to this, and the running one has no menu", async () => {
  const user = userEvent.setup()
  playServer()
  open()
  await screen.findByRole("table", { name: words("revisions.title") })
  assert.equal(screen.queryByRole("button", { name: words("revisions.rowActions", { revision: 43 }) }) === null, true)
  await user.click(screen.getByRole("button", { name: words("revisions.rowActions", { revision: 42 }) }))
  assert.equal((await screen.findAllByRole("menuitem", { name: words("revisions.rollBackTo") })).length, 1)
})

test("a setting shows the words of its page, and a click on the row shows its values", async () => {
  const user = userEvent.setup()
  const { calls } = playServer({
    list: [
      revision(43, {
        running: true,
        restorable: false,
        tag: '"43.a"',
        changed: { files: [{ file: "server.toml", change: "replaced", settings: ["max_retries"] }] },
      }),
    ],
    changes: () =>
      json({
        revision: 43,
        before: 42,
        files: [
          {
            file: "server.toml",
            change: "replaced",
            settings: [{ setting: "max_retries", before: 2, after: 4 }],
          },
          {
            file: "blocking.toml",
            change: "replaced",
            settings: [{ setting: "block", after: [{ name: "ads.example.net", note: "banner" }] }],
          },
        ],
      }),
  })
  open()
  const label = words("settingsFields.server.max_retries.label")
  const cell = (await screen.findByText(label)).closest("td")
  assert.ok(cell)
  assert.equal(cell.textContent?.includes("max_retries"), false, "the row shows the raw name")
  await user.click(cell)
  const panel = await screen.findByRole("dialog", { name: words("revisions.panel.title", { revision: 43 }) })
  // The name of the setting in the file is beside its words.
  const heading = await within(panel).findByRole("heading", { name: `${label} max_retries` })
  assert.deepEqual(
    [...(heading.closest("li")?.querySelectorAll("dt, dd") ?? [])].map((part) => part.textContent),
    [words("revisions.panel.before"), "2", words("revisions.panel.after"), "4"],
  )
  const names = within(panel).getByRole("heading", { name: `${words("revisions.setting.blocking.block")} block` })
  assert.deepEqual(
    [...(names.closest("li")?.querySelectorAll("dt, dd") ?? [])].map((part) => part.textContent),
    [words("revisions.panel.added"), 'ads.example.netnote: "banner"'],
  )
  assert.equal(callsTo(calls, "GET", "/api/revisions/43/changes").length, 1)
  await user.keyboard("{Escape}")
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true))
  assert.equal(document.activeElement?.getAttribute("aria-label"), words("revisions.open", { revision: 43 }))
})

test("a revision that changed many files shows its first files, and the panel shows each of them", async () => {
  const user = userEvent.setup()
  playServer({ changes: () => problem(404, { type: "about:blank", title: "Not Found" }) })
  open()
  const table = await screen.findByRole("table", { name: words("revisions.title") })
  const shown = (box: HTMLElement) => ["a", "b", "c", "d"].filter((file) => within(box).queryByText(`${file}.toml`))
  assert.deepEqual(shown(table), ["a", "b", "c"])
  await user.click(screen.getByRole("button", { name: words("revisions.open", { revision: 42 }) }))
  const panel = await screen.findByRole("dialog", { name: words("revisions.panel.title", { revision: 42 }) })
  // The server no longer has the values, so the panel has the names.
  await within(panel).findByText(words("revisions.panel.namesOnly"))
  assert.deepEqual(shown(panel), ["a", "b", "c", "d"])
  // "Roll back to this" of the panel closes it, and the question opens.
  await user.click(within(panel).getByRole("button", { name: words("revisions.rollBackTo") }))
  await screen.findByRole("alertdialog", { name: words("revisions.askTitle", { revision: 42 }) })
  await waitFor(() => assert.equal(screen.queryByRole("dialog") === null, true))
})

test("a refused revision asks for no values, and its panel says why the server refused it", async () => {
  const user = userEvent.setup()
  const { calls } = playServer({
    list: [REVISIONS[0] as Revision, revision(42, { state: "failed", restorable: false, problem: "no such group" })],
  })
  open()
  await user.click(await screen.findByRole("button", { name: words("revisions.open", { revision: 42 }) }))
  const panel = await screen.findByRole("dialog", { name: words("revisions.panel.title", { revision: 42 }) })
  assert.equal(within(panel).getByText("no such group").tagName, "P")
  assert.equal(within(panel).getByText(words("revisions.panel.nothing")).tagName, "P")
  assert.equal(within(panel).queryByRole("button", { name: words("revisions.rollBackTo") }) === null, true)
  assert.equal(callsTo(calls, "GET", "/api/revisions/42/changes").length, 0)
})

test("Load older revisions reads the page below, and an empty page ends the list with its line", async () => {
  const user = userEvent.setup()
  const { calls } = playServer()
  open()
  await user.click(await screen.findByRole("button", { name: words("revisions.older") }))
  assert.equal((await screen.findByText(words("revisions.oldest"))).tagName, "P")
  assert.equal(screen.queryByRole("button", { name: words("revisions.older") }) === null, true)
  const older = callsTo(calls, "GET", "/api/revisions").at(-1)
  assert.equal(new URL(older?.url ?? "", "http://x").searchParams.get("before"), "42")
})

test("an empty history says so in place of the table", async () => {
  playServer({ list: [] })
  open()
  assert.equal((await screen.findByText(words("revisions.empty"))).textContent, words("revisions.empty"))
  assert.equal(screen.queryByRole("table") === null, true)
})

// Opens the question of a rollback to revision 42, and gives its dialog once the preview is read.
async function askRollBack(preview: () => Response, ready: string): Promise<HTMLElement> {
  const user = userEvent.setup()
  playServer({ preview })
  open()
  await user.click(await screen.findByRole("button", { name: words("revisions.rowActions", { revision: 42 }) }))
  await user.click(await screen.findByRole("menuitem", { name: words("revisions.rollBackTo") }))
  const dialog = await screen.findByRole("alertdialog", { name: words("revisions.askTitle", { revision: 42 }) })
  await within(dialog).findByText(ready)
  assert.equal(
    within(dialog).getByRole("heading", { name: words("revisions.preview.title") }).textContent,
    words("revisions.preview.title"),
  )
  return dialog
}

const difference = (parts: Partial<Difference>): Difference => ({
  revision: 42,
  running: 43,
  tag: '"43.a"',
  files: [],
  ...parts,
})

test("the preview of a rollback shows each setting now and after, Show more files, and its note", async () => {
  const files = [
    {
      file: "server.toml",
      change: "replaced" as const,
      settings: [{ setting: "max_retries", running: 4, restored: 3 }],
    },
  ]
  const dialog = await askRollBack(() => json(difference({ files, next: "server.toml" })), "max_retries")
  const terms = within(dialog)
    .getAllByRole("term")
    .map((term) => term.textContent)
  assert.deepEqual(terms, [words("revisions.preview.now"), words("revisions.preview.after")])
  assert.deepEqual(
    within(dialog)
      .getAllByRole("definition")
      .map((value) => value.textContent),
    ["4", "3"],
  )
  assert.equal(within(dialog).getAllByRole("button", { name: words("revisions.preview.more") }).length, 1)
  assert.equal(within(dialog).getByText(words("revisions.preview.note")).tagName, "P")
})

test("the preview of a rollback that changes no file says so", async () => {
  const dialog = await askRollBack(() => json(difference({})), words("revisions.preview.same"))
  assert.equal(within(dialog).queryByRole("button", { name: words("revisions.preview.more") }) === null, true)
})

test("a server with no preview says that it did not show what the rollback changes", async () => {
  const gone = () => problem(404, { type: "about:blank", title: "Not Found" })
  const dialog = await askRollBack(gone, words("revisions.preview.unknown"))
  await waitFor(() =>
    assert.equal(
      within(dialog)
        .getByRole("button", { name: words("revisions.askAction") })
        .hasAttribute("disabled"),
      false,
    ),
  )
})

test("a preview of a newer running revision asks to read the list again", async () => {
  const newer = () => json(difference({ running: 44, tag: '"44.a"' }))
  const dialog = await askRollBack(newer, words("revisions.preview.staleList", { running: 44, listed: 43 }))
  assert.equal(
    within(dialog).getByRole("button", { name: words("revisions.preview.readList") }).textContent,
    words("revisions.preview.readList"),
  )
})
