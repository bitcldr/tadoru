// ADR-048: a feature never imports another feature, the core never imports a
// feature, and only app/ imports app/. import/no-restricted-paths holds the
// rule. It skips an import that it cannot resolve, so a case that does not
// resolve proves nothing. Each case of the fixture first makes sure that
// import/no-unresolved, with the same resolver, finds its file.
import assert from "node:assert/strict"
import { readdirSync, readFileSync } from "node:fs"
import { join } from "node:path"
import { test } from "node:test"
import { pathToFileURL } from "node:url"

import { ESLint, type Linter } from "eslint"
import tseslint from "typescript-eslint"

import { ROOT } from "./helpers.ts"

type Layers = {
  FEATURES: string[]
  layerZones: (features: string[]) => unknown[]
  layersBlock: (options: { root: string; features: string[] }) => Linter.Config
}

// The config of the app is JavaScript with no types, so the test reads it by
// its address.
const { FEATURES, layerZones, layersBlock } = (await import(
  pathToFileURL(join(ROOT, "eslint.config.mjs")).href
)) as Layers

const FIXTURE = join(ROOT, "tests", "fixtures", "layout")

const FEATURE_ERROR = "A feature never imports another feature. Move the shared part to the core first."
const CORE_ERROR = "The core never imports a feature (ADR-048)."
const APP_ERROR = "Only app/ imports app/ (ADR-048)."

// The message of a zone, without the words that the rule puts before it.
function zoneMessage(message: Linter.LintMessage): string {
  return message.message.replace(/^Unexpected path "[^"]*" imported in restricted zone\. /, "")
}

// The fixture with the entry of the layers that the app builds, for the
// features a and b. Only the root and the features differ from the app.
const fixture = new ESLint({
  cwd: FIXTURE,
  overrideConfigFile: true,
  overrideConfig: [
    { files: ["**/*.{ts,tsx}"], languageOptions: { parser: tseslint.parser } },
    layersBlock({ root: FIXTURE, features: ["a", "b"] }),
    { files: ["**/*.{ts,tsx}"], rules: { "import/no-unresolved": "error" } },
  ],
})

// The messages of the rule of the layers for a file at path, relative to the
// fixture, that holds only the import line. It fails when the import does not
// resolve.
async function layerErrors(path: string, line: string): Promise<string[]> {
  const [result] = await fixture.lintText(`${line}\n`, { filePath: join(FIXTURE, path) })
  assert.ok(result, "ESLint gave no result")
  const unresolved = result.messages.filter((message) => message.ruleId === "import/no-unresolved")
  assert.deepEqual(unresolved, [], `${path}: ${line} does not resolve`)
  const other = result.messages.filter((message) => message.ruleId !== "import/no-restricted-paths")
  assert.deepEqual(other, [], `${path}: ${line} gives another message`)
  return result.messages.map(zoneMessage)
}

const CASES: { path: string; line: string; errors: string[] }[] = [
  { path: "features/a/page.tsx", line: 'import { rule } from "@/features/b/rules"', errors: [FEATURE_ERROR] },
  { path: "features/a/page.tsx", line: 'import { rule } from "../b/rules.ts"', errors: [FEATURE_ERROR] },
  { path: "features/a/page.tsx", line: 'import type { Rule } from "@/features/b/rules"', errors: [FEATURE_ERROR] },
  { path: "components/x/part.tsx", line: 'import { Page } from "@/features/a/page"', errors: [CORE_ERROR] },
  { path: "lib/helper.ts", line: 'import { Page } from "@/features/a/page"', errors: [CORE_ERROR] },
  { path: "features/a/page.tsx", line: 'import { router } from "@/app/router"', errors: [APP_ERROR] },
  { path: "lib/helper.ts", line: 'import { router } from "@/app/router"', errors: [APP_ERROR] },
  { path: "features/a/page.tsx", line: 'import { helper } from "@/lib/helper"', errors: [] },
  { path: "features/b/view.ts", line: 'import { rule } from "./rules.ts"', errors: [] },
  { path: "app/router.tsx", line: 'import { Page } from "@/features/a/page"', errors: [] },
]

for (const { path, line, errors } of CASES) {
  test(`${path}: ${line} gives ${errors.length === 0 ? "no error" : "the error of the layers"}`, async () => {
    assert.deepEqual(await layerErrors(path, line), errors)
  })
}

test("the fixture finds an import that does not resolve", async () => {
  const [result] = await fixture.lintText('import { gone } from "@/lib/gone"\n', {
    filePath: join(FIXTURE, "features/a/page.tsx"),
  })
  assert.ok(result?.messages.some((message) => message.ruleId === "import/no-unresolved"))
})

// The paths of the compiler options of a tsconfig.json. The file of the
// repository holds comments, so the lines that start with // go first.
function pathsOf(file: string): unknown {
  const text = readFileSync(file, "utf8")
    .split("\n")
    .filter((line) => !line.trim().startsWith("//"))
    .join("\n")
  return (JSON.parse(text) as { compilerOptions: { paths: unknown } }).compilerOptions.paths
}

test("the fixture resolves @/ as the repository does", () => {
  assert.deepEqual(pathsOf(join(FIXTURE, "tsconfig.json")), pathsOf(join(ROOT, "tsconfig.json")))
})

// The config of the repository, as the lint of the app runs it.
const repository = new ESLint({ cwd: ROOT })

// A stand-in file in each folder of the core and in a feature. The entry of
// the layers matches .ts and .tsx files, so each of them gets the rule.
const PROBES = [
  join("components", "probe.tsx"),
  join("contexts", "probe.tsx"),
  join("hooks", "use-probe.ts"),
  join("i18n", "probe.ts"),
  join("lib", "probe.ts"),
  join("scripts", "probe.ts"),
  join("features", "x", "page.tsx"),
]

for (const probe of PROBES) {
  test(`the config of the repository holds the rule of the layers for ${probe}`, async () => {
    const config = (await repository.calculateConfigForFile(join(ROOT, probe))) as Linter.Config
    assert.deepEqual(config.rules?.["import/no-restricted-paths"], [2, { basePath: ROOT, zones: layerZones(FEATURES) }])
    assert.deepEqual(config.settings?.["import/resolver"], {
      typescript: { project: join(ROOT, "tsconfig.json") },
    })
  })
}

test("the config of the repository refuses an import of app/ in lib/", async () => {
  const [result] = await repository.lintText('import { router } from "@/app/router"\n', {
    filePath: join(ROOT, "lib", "probe.ts"),
  })
  const layers = result?.messages.filter((message) => message.ruleId === "import/no-restricted-paths")
  assert.deepEqual(layers?.map(zoneMessage), [APP_ERROR])
})

// The rule of query keys checks every value of a query function except the
// fetch, the clock and the deadline of a test (decision 891). The text imports
// from @tanstack/query-core, as a read of the console does.
const QUERY_HEAD = 'import type { QueryFunctionContext } from "@tanstack/query-core"\n\n'

async function keyErrors(body: string): Promise<string[]> {
  const [result] = await repository.lintText(`${QUERY_HEAD}${body}\n`, { filePath: join(ROOT, "lib", "probe.ts") })
  assert.ok(result, "ESLint gave no result")
  return result.messages
    .filter((message) => message.ruleId === "@tanstack/query/exhaustive-deps")
    .map((message) => message.message)
}

test("the rule of query keys finds a value of the read that the key lacks", async () => {
  const errors = await keyErrors(`export function hourly(range: string, send?: typeof fetch) {
  return {
    queryKey: ["stats", "hourly"],
    queryFn: async ({ signal }: QueryFunctionContext) => (send ?? fetch)(\`/api/stats/\${range}\`, { signal }),
  }
}`)
  assert.deepEqual(errors, ["The following dependencies are missing in your queryKey: range"])
})

test("the rule of query keys skips send, now and deadline", async () => {
  const errors =
    await keyErrors(`export function hourly(range: string, send?: typeof fetch, now = Date.now, deadline = 1000) {
  return {
    queryKey: ["stats", "hourly", range],
    queryFn: async ({ signal }: QueryFunctionContext) => {
      const at = now() + deadline
      return (send ?? fetch)(\`/api/stats/\${range}?at=\${at}\`, { signal })
    },
  }
}`)
  assert.deepEqual(errors, [])
})

test("the folders of features/ are the features of FEATURES", () => {
  const entries = readdirSync(join(ROOT, "features"), { withFileTypes: true })
  assert.deepEqual(
    entries.filter((entry) => !entry.isDirectory()).map((entry) => entry.name),
    [],
    "features/ holds only the folders of the features",
  )
  const folders = entries.map((entry) => entry.name)
  assert.deepEqual(folders.sort(), [...FEATURES].sort())
})
