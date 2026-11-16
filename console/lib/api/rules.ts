// The import and the export of the entries of blocking.toml, for the Rules
// page. The design is in docs/07-parity/03-blocklists.md, under "The import
// and the export". Task 10b adds importEntries and exportEntries here.
import type * as Gen from "./gen/types.gen.ts"

// The list that an import goes into: `allow` or `block` for a file of names,
// `regex` for a file of patterns.
export type ImportInto = Gen.ImportInto

// The answer of POST /api/blocking/import: the revision, and the counts where
// this request read the file.
export type ListImported = Gen.ListImported
