// Checks out/ after `next build`: no page holds a style attribute outside the
// sidebar (ADR-017). The content security policy of the server refuses a
// style attribute in the HTML. The sidebar of components/ui/ writes a few, and
// the sidebar of the prerendered pages is not drawn. Recharts writes many, so
// a chart that draws into the prerendered HTML stops the build here.
import { readFileSync } from "node:fs"
import { join, relative, resolve } from "node:path"

import { htmlFiles } from "./csp-hashes.ts"

// One opening tag. An attribute value in quotes can hold a ">".
const TAG = /<[a-zA-Z][\w:-]*(?:[^>"']|"[^"]*"|'[^']*')*>/g
const STYLE = /\sstyle\s*=/i
const SIDEBAR = /\sdata-slot="sidebar[\w-]*"|\sdata-sidebar="/

// Each opening tag of the page that has a style attribute and is not a part
// of the sidebar.
export function inlineStyles(html: string): string[] {
  return [...html.matchAll(TAG)].map(([tag]) => tag).filter((tag) => STYLE.test(tag) && !SIDEBAR.test(tag))
}

export type StrayStyles = { file: string; tags: string[] }

// Each .html file under the folder that has such a tag, with its path
// relative to the folder.
export function strayStyles(dir: string): StrayStyles[] {
  return htmlFiles(dir)
    .map((file) => ({ file: relative(dir, file), tags: inlineStyles(readFileSync(file, "utf8")) }))
    .filter(({ tags }) => tags.length > 0)
}

if (import.meta.main) {
  const outDir = join(resolve(import.meta.dirname, ".."), "out")
  const stray = strayStyles(outDir)
  if (stray.length > 0) {
    for (const { file, tags } of stray) {
      console.error(`out/${file}: ${tags.length} style attributes, for example ${tags[0]}`)
    }
    console.error("A page in out/ has a style attribute outside the sidebar. The content security policy refuses it.")
    process.exit(1)
  }
  console.log("Checked out/: no style attribute outside the sidebar")
}
