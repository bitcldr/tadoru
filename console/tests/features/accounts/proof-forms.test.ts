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
// How often each file has the text in its code, without the lines of comments.
const counts = (text: RegExp) =>
  Object.fromEntries(
    files.flatMap((file) => {
      const code = source(file).replaceAll(/^\s*\/\/.*$/gm, "")
      const found = [...code.matchAll(text)].length
      return found === 0 ? [] : [[file, found]]
    }),
  )
// The key of a proof in any spelling: { proof: mine }, { proof }, { "proof": mine } or body.proof = mine. The
// part that useOwnProof gives, { ...proof }, is none, and neither is a parameter of the type ProofPart.
const PROOF_KEY = /(?<!\.\.\.)\bproof\b["']?\]?\s*(?:[,}]|:(?!\s*ProofPart)|=(?![=>]))/g

test("each form with a proof takes it from useOwnProof and shows OwnProof", () => {
  const forms = [...new Set(PROOF_FORMS.map((form) => form.file))].sort()
  // One call for each form, and the one of its declaration. A second form in a file goes into the walk too.
  assert.deepEqual(counts(/\buseOwnProof\(/g), {
    ...Object.fromEntries(forms.map((file) => [file, 1])),
    "features/accounts/use-own-proof.ts": 1,
  })
  assert.deepEqual(having(/<OwnProof\b/), forms)
})

test("only useOwnProof makes a proof, and only the shared fields ask for a current password", () => {
  assert.deepEqual(having(/\bproofOf\(/), ["features/accounts/use-own-proof.ts", "lib/api/proof.ts"])
  // No form writes the key by hand. lib/api/tokens.ts takes the proof apart and sends it. member-form.tsx
  // sends the part of useOwnProof or an empty one, as a choice with a colon. lib/api/second-factor.ts takes the
  // proof apart and sends it too.
  assert.deepEqual(counts(PROOF_KEY), {
    "features/accounts/member-form.tsx": 1,
    "lib/api/proof.ts": 1,
    "lib/api/second-factor.ts": 2,
    "lib/api/tokens.ts": 2,
  })
  assert.deepEqual(having(/["']current-password["']/), [
    "features/accounts/form.tsx",
    "features/accounts/own-password.tsx",
    "features/session/login-page.tsx",
  ])
  assert.deepEqual(having(/<CodeField\b/), ["features/accounts/form.tsx", "features/accounts/own-password.tsx"])
})

test("the search for the key of a proof finds each spelling of it", () => {
  const finds = (code: string) => [...code.matchAll(PROOF_KEY)].length
  for (const code of [
    "send({ ...change, proof: mine })",
    "send({ ...change, proof })",
    "send({ proof, ...change })",
    'send({ "proof": mine })',
    "body.proof = mine",
    'body["proof"] = mine',
  ]) {
    assert.equal(finds(code), 1, code)
  }
  for (const code of [
    "send({ ...change, ...proof })",
    "own.sendWith((proof) => send(proof))",
    "(proof: ProofPart) => 1",
  ]) {
    assert.equal(finds(code), 0, code)
  }
})

// The routes that take a proof and that no form sends to yet. The test below holds the list exact.
const ROUTES_WITH_NO_FORM = ["DELETE /api/accounts/{account}/totp", "POST /api/accounts/{account}/recovery-codes"]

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
  assert.deepEqual(routes.sort(), [...PROOF_ROUTES, ...ROUTES_WITH_NO_FORM].sort())
  assert.deepEqual([...new Set(PROOF_FORMS.map((form) => form.route))].sort(), [...PROOF_ROUTES].sort())
})
