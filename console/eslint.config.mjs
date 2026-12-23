// The lint of the console: the recommended rules of typescript-eslint, of React, of the hooks of
// React, of the routes of TanStack Router and of the queries of TanStack Query, the recommended
// rules of accessibility of jsx-a11y, and the rule of the layers of the code. `pnpm lint` fails on
// a warning too, so a rule at warn stops a commit as an error does.
import { join } from "node:path"

import query from "@tanstack/eslint-plugin-query"
import router from "@tanstack/eslint-plugin-router"
import { defineConfig, globalIgnores } from "eslint/config"
import importPlugin from "eslint-plugin-import"
import jsxA11y from "eslint-plugin-jsx-a11y"
import react from "eslint-plugin-react"
import reactHooks from "eslint-plugin-react-hooks"
import tseslint from "typescript-eslint"

import { elementAsserts } from "./scripts/element-asserts.ts"

// The features, each a folder of features/. A test makes sure that the folders of features/ are
// this list.
export const FEATURES = [
  "accounts",
  "blocklists",
  "cache",
  "devices",
  "dns-client",
  "history",
  "overview",
  "query-log",
  "rules",
  "search-lists",
  "server-log",
  "session",
  "settings",
  "shared-keys",
  "zones",
]

// The folders of the core. app/ is not one of them: it may import every layer.
const CORE = ["./components", "./contexts", "./hooks", "./i18n", "./lib", "./scripts"]

// The zones of import/no-restricted-paths for a tree with these features.
export function layerZones(features) {
  return [
    ...features.map((feature) => ({
      target: `./features/${feature}`,
      from: "./features",
      except: [`./${feature}`],
      message: "A feature never imports another feature. Move the shared part to the core first.",
    })),
    { target: CORE, from: "./features", message: "The core never imports a feature." },
    { target: ["./features", ...CORE], from: "./app", message: "Only app/ imports app/." },
  ]
}

// The entry of the layers for a tree at root with these features. It names the plugin that the
// entry below registers, with the same object, so it holds alone. The app and the test of the
// rule both build their entry here, so the test checks the entry that the app runs. The rule
// skips an import that it cannot resolve, so the resolver of TypeScript reads the alias @/ of
// tsconfig.json.
export function layersBlock({ root, features }) {
  return {
    files: ["**/*.{ts,tsx}"],
    plugins: { import: importPlugin },
    settings: { "import/resolver": { typescript: { project: join(root, "tsconfig.json") } } },
    rules: { "import/no-restricted-paths": ["error", { basePath: root, zones: layerZones(features) }] },
  }
}

// The Link of the router puts aria-current="page" and data-status on an active link, over the marks
// of the caller. NavLink of components/nav/link.tsx keeps the marks of the caller.
const ROUTER_LINK = {
  name: "@tanstack/react-router",
  importNames: ["Link", "createLink"],
  message: "Use NavLink of @/components/nav/link.",
}

// Every test asserts with node:assert/strict, which console/element-asserts reads.
const VITEST_EXPECT = {
  name: "vitest",
  importNames: ["expect", "assert"],
  message: "Use assert of node:assert/strict.",
}

export default defineConfig([
  // .next is a leftover of the Next.js build, in a checkout that once ran it. lib/api/gen is the
  // output of the generator of the API client, which nobody edits. The
  // imports of tests/fixtures/layout resolve only in its own tree, and its test lints it alone.
  globalIgnores(["out/**", "dist/**", ".next/**", "lib/api/gen/**", "tests/fixtures/layout/**"]),
  tseslint.configs.recommended,
  react.configs.flat.recommended,
  // The JSX transform of React 19 needs no React in scope.
  react.configs.flat["jsx-runtime"],
  reactHooks.configs.flat.recommended,
  router.configs["flat/recommended"],
  query.configs["flat/recommended"],
  jsxA11y.flatConfigs.recommended,
  // A read takes the fetch, the clock and the deadline of a test as its last parameters: `send`,
  // `now` and `deadline`. They do not change what the read means, so they stay out of its key. The
  // rule skips these three names and still checks every other value of each query function, so a
  // key that misses a real part of the read fails the lint.
  {
    rules: {
      "@tanstack/query/exhaustive-deps": ["error", { allowlist: { variables: ["send", "now", "deadline"] } }],
    },
  },
  {
    plugins: { import: importPlugin },
    settings: {
      react: { version: "detect" },
      // The rules of accessibility read these parts of components/ui/ as the element that each
      // one draws, so a use of them is checked as the element would be. Label is not one of them:
      // the cache page has a Label of its own for a value, and a Label of a choice holds a radio
      // of Base UI, which the rule cannot see as a control.
      "jsx-a11y": { components: { Button: "button", Input: "input", Textarea: "textarea" } },
    },
    rules: {
      // TypeScript checks the props.
      "react/prop-types": "off",
      // A list with a style can lose its list role in some browsers, so a <ul> or an <ol> may
      // say role="list" again.
      "jsx-a11y/no-redundant-roles": ["error", { nav: ["navigation"], ul: ["list"], ol: ["list"] }],
      // A box that scrolls is a named region that the keyboard reaches, so the arrow keys can
      // scroll it. The other roles keep the rule of the recommended set.
      "jsx-a11y/no-noninteractive-tabindex": [
        "error",
        { tags: [], roles: ["tabpanel", "region"], allowExpressionValues: true },
      ],
      "import/no-anonymous-default-export": "error",
      // An unused name or expression fails the lint.
      "@typescript-eslint/no-unused-vars": "error",
      "@typescript-eslint/no-unused-expressions": "error",
      "no-restricted-imports": ["error", { paths: [ROUTER_LINK] }],
    },
  },
  // The shadcn CLI owns components/ui/, and nobody edits it by hand, so the rules of
  // accessibility do not read it. A use of its Button, Input or Textarea is checked as the
  // element (the setting above); the other parts are checked only as far as the rule sees them.
  {
    files: ["components/ui/**"],
    rules: Object.fromEntries(Object.keys(jsxA11y.flatConfigs.recommended.rules).map((rule) => [rule, "off"])),
  },
  // A test builds its queries around a stub of fetch and its own counters, which are no part of
  // the answer. So the rule that every value of a query function is in its key holds for the code
  // of the console only.
  {
    files: ["tests/**"],
    rules: { "@tanstack/query/exhaustive-deps": "off" },
  },
  // No assert of a test takes an element of the page. The rule asks the type of each value, so
  // the parser reads the types of tests/ and of no other folder. The two files of ignores still
  // hold the pattern: remove each one here when its asserts compare a boolean.
  {
    files: ["tests/**/*.{ts,tsx}"],
    ignores: ["tests/features/zones/kind-bar.test.tsx", "tests/features/zones/convert/convert-panel.test.tsx"],
    plugins: { console: { rules: { "element-asserts": elementAsserts } } },
    languageOptions: { parserOptions: { projectService: true, tsconfigRootDir: import.meta.dirname } },
    rules: {
      "console/element-asserts": "error",
      "no-restricted-imports": ["error", { paths: [ROUTER_LINK, VITEST_EXPECT] }],
    },
  },
  layersBlock({ root: import.meta.dirname, features: FEATURES }),
])
