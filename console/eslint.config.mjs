// The lint of the console (06-single-page-app.md, "The stack"): the recommended rules of
// typescript-eslint, of React, of the hooks of React, of the routes of TanStack Router and of the
// queries of TanStack Query (07-server-state.md), and
// the rules of accessibility and imports that eslint-config-next gave before the move.
import query from "@tanstack/eslint-plugin-query"
import router from "@tanstack/eslint-plugin-router"
import { defineConfig, globalIgnores } from "eslint/config"
import importPlugin from "eslint-plugin-import"
import jsxA11y from "eslint-plugin-jsx-a11y"
import react from "eslint-plugin-react"
import reactHooks from "eslint-plugin-react-hooks"
import tseslint from "typescript-eslint"

export default defineConfig([
  // .next is a leftover of the Next.js build, in a checkout that once ran it. lib/api/gen is the
  // output of the generator of the API client, which nobody edits (07-server-state.md).
  globalIgnores(["out/**", "dist/**", ".next/**", "lib/api/gen/**"]),
  tseslint.configs.recommended,
  react.configs.flat.recommended,
  // The JSX transform of React 19 needs no React in scope.
  react.configs.flat["jsx-runtime"],
  reactHooks.configs.flat.recommended,
  router.configs["flat/recommended"],
  query.configs["flat/recommended"],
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
])
