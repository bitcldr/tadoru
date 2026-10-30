// Writes out/csp-hashes.json after `vite build`. The server adds these hashes
// to its content security policy (05-release.md, ADR-017, ADR-045):
// - "script-src": always empty. An inline script, an event handler attribute
//   or a javascript: address in an .html file of out/ stops the build, so the
//   policy never grows with a page.
// - "style-src": the SHA-256 of the CSS text that Sonner puts in a <style>
//   element when its code loads, and the SHA-256 of the empty string. Sonner
//   adds the <style> element to <head> before it adds the CSS text, so the
//   browser checks the empty element once. An empty element does nothing.
// Each list is sorted and has no duplicates.
import { createHash } from "node:crypto"
import { readFileSync, writeFileSync } from "node:fs"
import { join, relative, resolve } from "node:path"

import { filesUnder } from "./files.ts"

// The name of the file in out/ that holds the hashes.
export const HASHES_FILE = "csp-hashes.json"

export type CspHashes = { "script-src": string[]; "style-src": string[] }

// A hash source of the policy, for example 'sha256-abc...='.
export function hashSource(text: string): string {
  return `'sha256-${createHash("sha256").update(text, "utf8").digest("base64")}'`
}

// A comment of HTML holds no element, so the checks drop each one first.
const COMMENT = /<!--[\s\S]*?-->/g

// An attribute value in quotes can hold a ">", so a tag skips over it.
const ATTRIBUTES = String.raw`((?:[^>"']|"[^"]*"|'[^']*')*)`
const SCRIPT = new RegExp(String.raw`<script\b${ATTRIBUTES}>([\s\S]*?)<\/script\s*>`, "gi")
const TAG = new RegExp(String.raw`<[a-z][^\s/>]*${ATTRIBUTES}>`, "gi")
const ATTRIBUTE = /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g

// The name, in lower case, and the value of each attribute of a tag.
export function attributes(text: string): [string, string][] {
  return [...text.matchAll(ATTRIBUTE)].map(([, name = "", ...values]) => [
    name.toLowerCase(),
    values.find((value) => value !== undefined) ?? "",
  ])
}

// The code of each inline script. A script with an attribute named src has
// no inline code. The browser hashes the content of a <script> element as it
// is in the file.
export function inlineScripts(html: string): string[] {
  const scripts: string[] = []
  for (const [, tag = "", code = ""] of html.replace(COMMENT, "").matchAll(SCRIPT)) {
    if (!attributes(tag).some(([name]) => name === "src")) scripts.push(code)
  }
  return scripts
}

// The named character references that can spell a javascript: address.
const NAMED: Record<string, string> = {
  colon: ":",
  Tab: "\t",
  NewLine: "\n",
  amp: "&",
  quot: '"',
  apos: "'",
  lt: "<",
  gt: ">",
  nbsp: "\u00a0",
}

// The value of an attribute as the browser reads it: each numeric character
// reference, with or without its ";", and each named one of NAMED, decoded.
export function decodeReferences(value: string): string {
  return value
    .replace(/&#(x[0-9a-f]+|[0-9]+);?/gi, (_, number: string) => {
      const code = number[0]?.toLowerCase() === "x" ? parseInt(number.slice(1), 16) : parseInt(number, 10)
      return code > 0 && code <= 0x10ffff ? String.fromCodePoint(code) : "\ufffd"
    })
    .replace(/&([a-z]+);/gi, (reference, name: string) => NAMED[name] ?? reference)
}

// Whether an address runs code. The browser drops tabs and new lines from an
// address, and spaces and control characters around it. The check drops each
// of them anywhere, which refuses more and never less.
export function isScriptAddress(value: string): boolean {
  return /^javascript:/i.test(decodeReferences(value).replace(/[\s\x00-\x1f\x7f-\x9f]/g, ""))
}

// Each event handler attribute, such as onload="go()", and each javascript:
// address in href, src or action. The policy refuses both, as it refuses an
// inline script.
export function inlineHandlers(html: string): string[] {
  const found: string[] = []
  for (const [, tag = ""] of html.replace(COMMENT, "").matchAll(TAG)) {
    for (const [name, value] of attributes(tag)) {
      const address = ["href", "src", "action"].includes(name) && isScriptAddress(value)
      if (/^on[a-z]+$/.test(name) || address) found.push(`${name}="${value}"`)
    }
  }
  return found
}

export function sortedUnique(values: Iterable<string>): string[] {
  return [...new Set(values)].sort()
}

// Every .html file under the folder, at any depth.
export function htmlFiles(dir: string): string[] {
  return filesUnder(dir)
    .filter((file) => file.endsWith(".html"))
    .sort()
}

// Fails when an .html file of the folder holds an inline script, an event
// handler attribute or a javascript: address. The message names each file
// and the first 80 characters of each find.
export function refuseInlineScripts(dir: string): void {
  const found = htmlFiles(dir).flatMap((file) => {
    const html = readFileSync(file, "utf8")
    return [...inlineScripts(html), ...inlineHandlers(html)].map(
      (code) => `${relative(dir, file)}: ${code.trim().slice(0, 80)}`,
    )
  })
  if (found.length > 0) {
    throw new Error(`The build has inline code, which the policy refuses:\n${found.join("\n")}`)
  }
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
  refuseInlineScripts(outDir)
  return {
    "script-src": [],
    "style-src": sortedUnique([hashSource(readSonnerCss(root)), EMPTY_STYLE_HASH]),
  }
}

if (import.meta.main) {
  const root = resolve(import.meta.dirname, "..")
  const outDir = join(root, "out")
  try {
    const hashes = cspHashes(outDir, root)
    writeFileSync(join(outDir, HASHES_FILE), `${JSON.stringify(hashes, null, 2)}\n`)
    console.log(`Wrote out/${HASHES_FILE}: no inline script, ${hashes["style-src"].length} style hashes`)
  } catch (error) {
    console.error(error instanceof Error ? error.message : error)
    process.exit(1)
  }
}
