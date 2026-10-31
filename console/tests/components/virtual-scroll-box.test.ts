// A virtual table reads its scroll box in a layout effect of the component
// that calls useVirtualizer. React sets the ref of an element only after the
// layout effects of the components inside that element. So a box that a
// parent draws is still null when the table mounts, and the table draws no
// row until something else draws it again. That was the empty records table
// of a zone. The component that calls useVirtualizer must draw the box too.
import assert from "node:assert/strict"
import { existsSync, readFileSync } from "node:fs"
import { join, relative } from "node:path"
import { test } from "node:test"

import { ROOT, sourceFiles } from "../helpers.ts"

// The folders that hold the components, the pages and the hooks. features/
// fills during the move of ADR-048. Until the move ends, the scan leaves it
// out where it is not there. Each other folder must be there.
const FOLDERS = ["app", "components", "features", "hooks"].filter(
  (folder) => folder !== "features" || existsSync(join(ROOT, folder)),
)

// A top-level declaration: a function, async or not, exported or not, or a
// const, such as a component written as an arrow function.
const DECLARATION = /\n(?=(?:export (?:default )?)?(?:async )?function |(?:export )?const \w+ =)/

// The body of each top-level declaration of a file, up to the next one.
function declarations(source: string): string[] {
  return source.split(DECLARATION)
}

// What is wrong with the virtual tables of a source file, or nothing.
export function scrollBoxFaults(source: string): string[] {
  return declarations(source)
    .filter((body) => body.includes("useVirtualizer({"))
    .flatMap((body) => {
      const name = /getScrollElement: \(\) => (\w+)\.current/.exec(body)?.[1]
      if (name === undefined) return ["getScrollElement reads no ref"]
      return body.includes(`ref={${name}}`) ? [] : [`the component of useVirtualizer does not set the ref ${name}`]
    })
}

test("each virtual table holds its own scroll box", () => {
  const files = FOLDERS.flatMap((folder) => sourceFiles(join(ROOT, folder))).filter((path) =>
    readFileSync(path, "utf8").includes("useVirtualizer({"),
  )
  assert.ok(
    files.some((path) => relative(ROOT, path) === join("components", "zones", "records-table.tsx")),
    "the scan does not find the records table of a zone",
  )
  const faults = files.flatMap((path) =>
    scrollBoxFaults(readFileSync(path, "utf8")).map((fault) => `${relative(ROOT, path)}: ${fault}`),
  )
  assert.deepEqual(faults, [])
})

test("the check finds a scroll box that a parent draws", () => {
  const parent = [
    "export function Table() {",
    "  const box = useRef<HTMLDivElement>(null)",
    "  return <div ref={box}><Rows box={box} /></div>",
    "}",
    "function Rows({ box }) {",
    "  const virtualizer = useVirtualizer({",
    "    getScrollElement: () => box.current,",
    "  })",
    "}",
  ].join("\n")
  assert.equal(scrollBoxFaults(parent).length, 1)
})

test("the check takes a scroll box that the same component draws", () => {
  const own = [
    "function Rows() {",
    "  const box = useRef<HTMLDivElement>(null)",
    "  const virtualizer = useVirtualizer({",
    "    getScrollElement: () => box.current,",
    "  })",
    "  return <div ref={box} />",
    "}",
  ].join("\n")
  assert.deepEqual(scrollBoxFaults(own), [])
})

test("the check finds a scroll box that a default export after the table draws", () => {
  const parent = [
    "function Rows({ box }) {",
    "  const virtualizer = useVirtualizer({",
    "    getScrollElement: () => box.current,",
    "  })",
    "}",
    "export default function Table() {",
    "  const box = useRef<HTMLDivElement>(null)",
    "  return <div ref={box}><Rows box={box}/></div>",
    "}",
  ].join("\n")
  assert.equal(scrollBoxFaults(parent).length, 1)
})
