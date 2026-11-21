// The runner of the tests of components and hooks (ADR-088). It merges vite.config.ts, so a test
// resolves @/, JSX and the JSON imports as the build does. The test runner of Node keeps the
// tests that end in .test.ts, and this runner takes only the tests that end in .test.tsx.
import { defineConfig, mergeConfig } from "vitest/config"

import vite from "./vite.config.ts"

export default defineConfig((env) =>
  mergeConfig(vite(env), {
    test: {
      include: ["tests/**/*.test.tsx"],
      environment: "happy-dom",
      setupFiles: ["tests/dom-setup.ts"],
      // The limit of node:test in pnpm test:run, for each test.
      testTimeout: 60_000,
      // A stub of fetch of one test never reaches the next test.
      unstubGlobals: true,
      restoreMocks: true,
    },
  }),
)
