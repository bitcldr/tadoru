// The generator of the API client (07-server-state.md, "The generator", ADR-046). It reads the
// fixture tests/fixtures/openapi.json, which `pnpm api:fetch` takes from the server, and writes
// lib/api/gen/. Nobody edits that folder by hand. TADORU_API_OUT names another folder, for the
// test that runs the generator again.
import { defineConfig } from "@hey-api/openapi-ts"

export default defineConfig({
  input: "tests/fixtures/openapi.json",
  output: {
    path: process.env.TADORU_API_OUT ?? "lib/api/gen",
    // Each import ends in .ts, so Node loads the output with type stripping, as it loads lib/.
    module: { extension: ".ts" },
    // The console imports each file by its name, so it needs no index.ts.
    entryFile: false,
    clean: true,
  },
  // No log file of a failed run in the repository.
  logs: { file: false },
  plugins: [
    // No base URL from the document: lib/api/client.ts gives the origin of the page. So the
    // output does not change with the path or the address of the document.
    { name: "@hey-api/client-fetch", throwOnError: false, baseUrl: false },
    "@hey-api/typescript",
    "@hey-api/sdk",
  ],
})
