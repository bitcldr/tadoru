// Every page of the dashboard has one header, PageHeader of components/shell/page-header.tsx, in one
// frame, Page: the title, a gray line under it, and the actions at the right. A page that writes its own
// title can give it another size, another place for the line or another order of the buttons.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { relative } from "node:path"
import { test } from "node:test"

import { ROOT, sourceFiles } from "../helpers.ts"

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
