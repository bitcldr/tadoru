// The lint of the console (06-single-page-app.md, "The stack"): the recommended rules of
// typescript-eslint, of React, of the hooks of React, of the routes of TanStack Router and of the
// queries of TanStack Query (07-server-state.md), and
// the rules of accessibility and imports that eslint-config-next gave before the move, and the
// rule of the layers of ADR-048 (01-architecture.md, "Layers of the code").
import { join } from "node:path"

import query from "@tanstack/eslint-plugin-query"
import router from "@tanstack/eslint-plugin-router"
import { defineConfig, globalIgnores } from "eslint/config"
import importPlugin from "eslint-plugin-import"
import jsxA11y from "eslint-plugin-jsx-a11y"
import react from "eslint-plugin-react"
import reactHooks from "eslint-plugin-react-hooks"
import tseslint from "typescript-eslint"

// The features of ADR-048. A test makes sure that the folders of features/ are this list.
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
    { target: CORE, from: "./features", message: "The core never imports a feature (ADR-048)." },
    { target: ["./features", ...CORE], from: "./app", message: "Only app/ imports app/ (ADR-048)." },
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

export default defineConfig([
  // .next is a leftover of the Next.js build, in a checkout that once ran it. lib/api/gen is the
  // output of the generator of the API client, which nobody edits (07-server-state.md). The
  // imports of tests/fixtures/layout resolve only in its own tree, and its test lints it alone.
  globalIgnores(["out/**", "dist/**", ".next/**", "lib/api/gen/**", "tests/fixtures/layout/**"]),
  tseslint.configs.recommended,
  react.configs.flat.recommended,
  // The JSX transform of React 19 needs no React in scope.
  react.configs.flat["jsx-runtime"],
  reactHooks.configs.flat.recommended,
  router.configs["flat/recommended"],
  query.configs["flat/recommended"],
  // A read takes the fetch, the clock and the deadline of a test as its last parameters: `send`,
  // `now` and `deadline`. They do not change what the read means, so they stay out of its key. The
  // rule skips these three names and still checks every other value of each query function, so a
  // key that misses a real part of the read fails the lint (decision 891).
  {
    rules: {
      "@tanstack/query/exhaustive-deps": ["error", { allowlist: { variables: ["send", "now", "deadline"] } }],
    },
  },
  {
    plugins: { "jsx-a11y": jsxA11y, import: importPlugin },
    settings: { react: { version: "detect" } },
    rules: {
      // TypeScript checks the props.
      "react/prop-types": "off",
      "jsx-a11y/alt-text": ["warn", { elements: ["img"], img: ["Image"] }],
      "jsx-a11y/aria-props": "warn",
      "jsx-a11y/aria-proptypes": "warn",
      "jsx-a11y/aria-unsupported-elements": "warn",
      "jsx-a11y/role-has-required-aria-props": "warn",
      "jsx-a11y/role-supports-aria-props": "warn",
      "import/no-anonymous-default-export": "warn",
      // An unused name or expression warns and does not fail the lint, as before the move.
      "@typescript-eslint/no-unused-vars": "warn",
      "@typescript-eslint/no-unused-expressions": "warn",
      // The Link of the router puts aria-current="page" and data-status on an active link, over
      // the marks of the caller. NavLink of components/nav/link.tsx keeps the marks of the caller.
      "no-restricted-imports": [
        "error",
        {
          paths: [
            {
              name: "@tanstack/react-router",
              importNames: ["Link", "createLink"],
              message: "Use NavLink of @/components/nav/link.",
            },
          ],
        },
      ],
    },
  },
  // A test builds its queries around a stub of fetch and its own counters, which are no part of
  // the answer. So the rule that every value of a query function is in its key holds for the code
  // of the console only.
  {
    files: ["tests/**"],
    rules: { "@tanstack/query/exhaustive-deps": "off" },
  },
  layersBlock({ root: import.meta.dirname, features: FEATURES }),
])
