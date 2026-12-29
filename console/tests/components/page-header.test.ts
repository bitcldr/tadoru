// Every page of the dashboard has one header, PageHeader of components/shell/page-header.tsx, in one
// frame, Page: the title, what the page is for, a line of facts, and the actions at the right. A page that writes its own
// title can give it another size, another place for the line or another order of the buttons.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { relative } from "node:path"
import { test } from "node:test"

import { english, ROOT, sourceFiles } from "../helpers.ts"

const read = (folder: string) =>
  sourceFiles(`${ROOT}/${folder}`).map((file) => ({ file: relative(ROOT, file), text: readFileSync(file, "utf8") }))

// The pages outside the frame of the dashboard: the login, the setup, and the messages that fill the window.
const OUTSIDE = new Set([
  "components/feedback/crash.tsx",
  "components/feedback/not-found.tsx",
  "components/shell/page-header.tsx",
  "components/shell/session-unreachable.tsx",
  "features/session/login-page.tsx",
  "features/session/setup-page.tsx",
])
const inside = [...read("features"), ...read("components")].filter(({ file }) => !OUTSIDE.has(file))

test("no page of the dashboard writes its own title or its own frame", () => {
  const own = inside.filter(({ text }) => /<h1\b/.test(text) || text.includes("px-4 py-8 md:px-8"))
  assert.deepEqual(
    own.map(({ file }) => file),
    [],
  )
})

// The keys of the descriptions: the text of `about` of each header.
const abouts = inside.flatMap(({ file, text }) =>
  // A help button beside the title has an `about` of its own.
  [...text.replaceAll(/<HelpTip\b[^>]*\/>/g, "").matchAll(/<PageHeader\b[\s\S]*?\babout=\{([^\n]*?)\}(?=\s)/g)].map(
    (match) => ({
      file,
      about: match[1] ?? "",
    }),
  ),
)

// Break: give a page its counts, or nothing, in the place of its description.
test("every page says what it is for, in a fixed text", () => {
  const headers = inside.reduce((sum, { text }) => sum + (text.match(/<PageHeader\b/g)?.length ?? 0), 0)
  assert.equal(abouts.length, headers)
  const keys = abouts
    // The page that the account cannot open says so in its place.
    .filter(({ file }) => file !== "components/shell/empty-page.tsx")
    .flatMap(({ file, about }) => {
      const key = /^t\(["`]([^"`]+)["`]\)$/.exec(about)?.[1]
      assert.ok(key, `${file}: about is ${about}`)
      return key.includes("${") ? ["dns", "node", "blocking"].map((page) => `settings.${page}.intro`) : [key]
    })
  assert.ok(keys.length >= 17)
  for (const key of keys) {
    const text = String(english(key))
    assert.match(text, /^[A-Z].{30,}\.$/, key)
    assert.doesNotMatch(text, /\{\{/, `${key} holds a value, which belongs in facts`)
  }
})
