// Each form that asks the user for the password again also asks for the code of the second factor. This
// test reads the source and the contract, so a new form with a proof of its own fails here. The rendered
// walk of the same forms is code.test.tsx, which takes its list from here too.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { relative } from "node:path"
import { test } from "node:test"

import { readFixture, ROOT, sourceFiles } from "../../helpers.ts"
import { PROOF_FORMS, PROOF_ROUTES } from "./proof-forms.ts"

const files = sourceFiles()
  .map((path) => relative(ROOT, path))
  .filter((file) => !file.startsWith("lib/api/gen/") && !file.startsWith("tests/"))
const source = (file: string) => readFileSync(`${ROOT}/${file}`, "utf8")
const having = (text: RegExp) => files.filter((file) => text.test(source(file))).sort()

test("each form with a proof takes it from useOwnProof and shows OwnProof", () => {
  const forms = [...new Set(PROOF_FORMS.map((form) => form.file))].sort()
  assert.deepEqual(
    having(/\buseOwnProof\(/).filter((file) => file !== "features/accounts/use-own-proof.ts"),
    forms,
  )
  assert.deepEqual(having(/<OwnProof\b/), forms)
})

test("only useOwnProof makes a proof, and only the shared fields ask for a current password", () => {
  assert.deepEqual(having(/\bproofOf\(/), ["features/accounts/use-own-proof.ts", "lib/api/proof.ts"])
  // A body with a proof that a form wrote by hand. lib/api/tokens.ts sends the proof that it gets.
  assert.deepEqual(having(/\bproof:\s*(\{|proof)/), ["lib/api/proof.ts", "lib/api/tokens.ts"])
  assert.deepEqual(having(/["']current-password["']/), [
    "features/accounts/form.tsx",
    "features/accounts/own-password.tsx",
    "features/session/login-page.tsx",
  ])
  assert.deepEqual(having(/<CodeField\b/), ["features/accounts/form.tsx", "features/accounts/own-password.tsx"])
})

test("each route that takes a proof has a form in the walk", () => {
  const document = readFixture() as unknown as {
    paths: Record<string, Record<string, { requestBody?: object }>>
    components: { schemas: Record<string, { properties?: Record<string, unknown> }> }
  }
  const routes = Object.entries(document.paths).flatMap(([path, operations]) =>
    Object.entries(operations).flatMap(([method, operation]) => {
      // The schema of a body that can be absent is one part of a choice.
      const names = JSON.stringify(operation.requestBody ?? {}).matchAll(/#\/components\/schemas\/(\w+)/g)
      const takes = [...names].some(([, name = ""]) => "proof" in (document.components.schemas[name]?.properties ?? {}))
      return takes ? [`${method.toUpperCase()} ${path}`] : []
    }),
  )
  assert.deepEqual(routes.sort(), [...PROOF_ROUTES].sort())
  assert.deepEqual([...new Set(PROOF_FORMS.map((form) => form.route))].sort(), [...PROOF_ROUTES].sort())
})
