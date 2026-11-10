// Tailwind reads the classes of the sources that app/globals.css names, and no other file
// (06-single-page-app.md). The image of the server copies the entries of console/ that the root
// .dockerignore lets in. These tests hold the two lists together, so a build of the checkout and a
// build of the image read the same code. `pnpm check:same-build`, run by hand, runs the two builds
// and compares out/.
import assert from "node:assert/strict"
import { readFileSync, statSync } from "node:fs"
import { extname, join, relative } from "node:path"
import { test } from "node:test"

import { filesUnder } from "../../scripts/files.ts"
import { imageEntries, imageFolders } from "../../scripts/same-build.ts"
import { ROOT } from "../helpers.ts"

// The entries of the image that are no source of Tailwind, each with its reason. Every other
// entry of the image is a source.
const NOT_SOURCES: Record<string, string> = {
  public: "files that the server serves as they are; theme.js only sets the class light or dark",
  scripts: "the steps of the build, which run in Node",
  "package.json": "the scripts and the packages",
  "pnpm-lock.yaml": "the versions of the packages",
  "pnpm-workspace.yaml": "the settings of pnpm",
  "tsconfig.json": "the settings of TypeScript",
  "vite.config.ts": "the settings of Vite; its plugins add only <link> tags with no class",
}

// The types of file that can hold a class as text.
const TEXT = new Set([".ts", ".js", ".json", ".yaml", ".html", ".svg"])

const css = readFileSync(join(ROOT, "app", "globals.css"), "utf8").replace(/\/\*[\s\S]*?\*\//g, "")
const entries = imageEntries(readFileSync(join(ROOT, "..", ".dockerignore"), "utf8"))

// The entries of `@source "../<entry>";`, relative to the console. Tailwind reads a path of
// @source from the folder of the stylesheet, app/.
function sources(text: string): string[] {
  return [...text.matchAll(/@source\s+"\.\.\/([^"/]+)"\s*;/g)].map((match) => match[1] ?? "")
}

test("globals.css turns off the scan of every file that git does not ignore", () => {
  assert.deepEqual(
    [...css.matchAll(/@import\s+"tailwindcss"[^;]*;/g)].map((match) => match[0]),
    ['@import "tailwindcss" source(none);'],
  )
})

test("each @source of globals.css names an entry at the top of the console, in one form", () => {
  assert.equal(sources(css).length, [...css.matchAll(/@source\b/g)].length)
  for (const entry of sources(css)) assert.ok(statSync(join(ROOT, entry)), entry)
})

test("each entry that the image copies is a source of Tailwind or has its reason not to be", () => {
  assert.ok(imageFolders(entries, ROOT).length > 0, "the root .dockerignore lets no folder of console/ in")
  const named = [...sources(css), ...Object.keys(NOT_SOURCES)]
  assert.equal(new Set(named).size, named.length, "an entry is a source and also has a reason not to be")
  assert.deepEqual(named.sort(), [...entries].sort())
})

test("no file of the image that is no source holds a class", () => {
  const files = Object.keys(NOT_SOURCES).flatMap((entry) => {
    const path = join(ROOT, entry)
    return statSync(path).isDirectory() ? filesUnder(path) : [path]
  })
  for (const file of files.filter((path) => TEXT.has(extname(path)))) {
    const name = relative(ROOT, file)
    const text = readFileSync(file, "utf8")
    assert.doesNotMatch(text, /className|\bclass\s*=/, name)
    // The one class that a file of the image sets outside the sources is the theme on <html>,
    // which the variant `dark` of globals.css reads. It is no utility of Tailwind.
    if (name !== join("public", "theme.js")) assert.doesNotMatch(text, /classList/, name)
  }
})
