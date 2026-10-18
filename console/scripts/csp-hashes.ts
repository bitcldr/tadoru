// Writes out/csp-hashes.json after `next build`. The server adds these hashes
// to its content security policy (05-release.md, ADR-017):
// - "script-src": the SHA-256 of each inline script of each page in out/.
// - "style-src": the SHA-256 of the CSS text that Sonner puts in a <style>
//   element when its code loads, and the SHA-256 of the empty string. Sonner
//   adds the <style> element to <head> before it adds the CSS text, so the
//   browser checks the empty element once. An empty element does nothing.
// Each list is sorted and has no duplicates.
import { createHash } from "node:crypto"
import { readdirSync, readFileSync, writeFileSync } from "node:fs"
import { join, resolve } from "node:path"

export type CspHashes = { "script-src": string[]; "style-src": string[] }

// A hash source of the policy, for example 'sha256-abc...='.
export function hashSource(text: string): string {
  return `'sha256-${createHash("sha256").update(text, "utf8").digest("base64")}'`
}

// The content of a <script> element is raw text, so the browser hashes it as
// it is in the file. A script with a src attribute has no inline code. An
// attribute value in quotes can hold a ">", so the attributes skip over it.
const SCRIPT = /<script\b((?:[^>"']|"[^"]*"|'[^']*')*)>([\s\S]*?)<\/script\s*>/gi
const SRC = /(?:^|\s)src\s*=/i

export function inlineScripts(html: string): string[] {
  const scripts: string[] = []
  for (const match of html.matchAll(SCRIPT)) {
    const [, attributes = "", code = ""] = match
    if (!SRC.test(attributes)) scripts.push(code)
  }
  return scripts
}

export function sortedUnique(values: Iterable<string>): string[] {
  return [...new Set(values)].sort()
}

// Every .html file under the folder, at any depth.
export function htmlFiles(dir: string): string[] {
  return readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile() && entry.name.endsWith(".html"))
    .map((entry) => join(entry.parentPath, entry.name))
    .sort()
}

export function scriptHashes(dir: string): string[] {
  return sortedUnique(htmlFiles(dir).flatMap((file) => inlineScripts(readFileSync(file, "utf8")).map(hashSource)))
}

// Sonner 2 calls __insertCSS("...") once, with its CSS as a string literal in
// double quotes. JSON.parse reads the literal as JavaScript does, so the text
// is the same as the text of the <style> element in the browser.
const INSERT_CSS = /__insertCSS\(("(?:[^"\\]|\\.)*")\)/

export function sonnerCss(source: string): string {
  const match = INSERT_CSS.exec(source)
  if (!match?.[1]) throw new Error("The Sonner code has no __insertCSS call with a string")
  return JSON.parse(match[1]) as string
}

export function readSonnerCss(root: string): string {
  return sonnerCss(readFileSync(join(root, "node_modules", "sonner", "dist", "index.mjs"), "utf8"))
}

// The hash of the empty <style> element that Sonner adds before its CSS text.
export const EMPTY_STYLE_HASH = hashSource("")

export function cspHashes(outDir: string, root: string): CspHashes {
  return {
    "script-src": scriptHashes(outDir),
    "style-src": sortedUnique([hashSource(readSonnerCss(root)), EMPTY_STYLE_HASH]),
  }
}

if (import.meta.main) {
  const root = resolve(import.meta.dirname, "..")
  const outDir = join(root, "out")
  const hashes = cspHashes(outDir, root)
  writeFileSync(join(outDir, "csp-hashes.json"), `${JSON.stringify(hashes, null, 2)}\n`)
  console.log(
    `Wrote out/csp-hashes.json: ${hashes["script-src"].length} script hashes, ${hashes["style-src"].length} style hashes`,
  )
}
