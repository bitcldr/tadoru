// The import and the export of the entries of blocking.toml, for the Rules
// page. The design is in docs/07-parity/03-blocklists.md, under "The import
// and the export". Tests give their own fetch as the last parameter.
import { call, type Result } from "./client.ts"
import { exportEntries as exportRoute, importEntries as importRoute } from "./gen/sdk.gen.ts"
import type * as Gen from "./gen/types.gen.ts"
import type { Guard } from "./settings.ts"

// The list that an import goes into: `allow` or `block` for a file of names,
// `regex` for a file of patterns.
export type ImportInto = Gen.ImportInto

// The list that an export reads: `allow` or `block`. The server exports no
// patterns.
export type ExportList = Gen.ExportList

// The answer of POST /api/blocking/import: the revision, and the counts where
// this request read the file.
export type ListImported = Gen.ListImported

// POST /api/blocking/import: adds the names or the patterns of a file to a
// list of blocking.toml, in one revision. It sends the tag of the read of
// blocking.toml in If-Match, and a key, whose command the server names by the
// text and `into`. The text is the decoded text of the file, so a byte order
// mark is gone, and it goes as it is, in UTF-8: the generated route says
// text/plain alone, so this names the charset.
export function importEntries(
  into: ImportInto,
  text: string,
  { ifMatch, idempotencyKey, signal }: Guard,
  send?: typeof fetch,
): Promise<Result<ListImported>> {
  const headers = {
    "if-match": ifMatch,
    "idempotency-key": idempotencyKey,
    "content-type": "text/plain; charset=utf-8",
  }
  return call(importRoute({ query: { into }, body: text, headers, signal, fetch: send }))
}

// GET /api/blocking/export: the names of one list of the running revision,
// one a line, as the text of a file. Its tag names that revision, which the
// page does not need.
export function exportEntries(list: ExportList, signal?: AbortSignal, send?: typeof fetch): Promise<Result<string>> {
  return call(exportRoute({ query: { list }, headers: { accept: "text/plain" }, parseAs: "text", signal, fetch: send }))
}
