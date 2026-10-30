// Reads the OpenAPI document of a running server into tests/fixtures/openapi.json, the one input
// of the generator (07-server-state.md, "The generator"). `pnpm api:fetch && pnpm api:types`
// makes the API types again. TADORU_OPENAPI names the address. Without it, the script reads the
// dev address. The script refuses an answer that is not 200, and a body that is not an OpenAPI
// document, and then leaves the fixture as it was.
import { execFileSync } from "node:child_process"
import { writeFileSync } from "node:fs"
import { join, resolve } from "node:path"

export const DEV_ADDRESS = "http://127.0.0.1:8080/api/openapi.json"

// The fixture as text: the document, two spaces deep, with a new line at the end. Prettier then
// gives it the format of the repository, so a diff of a new document shows only its changes.
export function fixtureText(status: number, body: string): string {
  if (status !== 200) throw new Error(`the server answered ${status}, not 200`)
  let document: unknown
  try {
    document = JSON.parse(body)
  } catch {
    throw new Error("the answer is not JSON")
  }
  if (!isOpenApi(document)) throw new Error("the answer is not an OpenAPI 3 document with paths")
  return `${JSON.stringify(document, null, 2)}\n`
}

function isOpenApi(document: unknown): boolean {
  if (typeof document !== "object" || document === null || Array.isArray(document)) return false
  const { openapi, paths } = document as { openapi?: unknown; paths?: unknown }
  return typeof openapi === "string" && openapi.startsWith("3.") && typeof paths === "object" && paths !== null
}

if (import.meta.main) {
  const root = resolve(import.meta.dirname, "..")
  const address = process.env.TADORU_OPENAPI ?? DEV_ADDRESS
  const fixture = join(root, "tests", "fixtures", "openapi.json")
  const answer = await fetch(address)
  writeFileSync(fixture, fixtureText(answer.status, await answer.text()))
  execFileSync(join(root, "node_modules", ".bin", "prettier"), ["--write", fixture], { stdio: "inherit" })
  console.log(`Wrote tests/fixtures/openapi.json from ${address}`)
}
