// The pages of the History page. The first page holds the newest rows, and
// "Load older revisions" adds the page below the smallest revision loaded.
// The rules are in lib/older-pages.ts. The design is in
// docs/04-server/04-history.md.
import type { RevisionsPage } from "../../lib/api/revisions.ts"

// The most rows that the page asks for at a time. It is the default of the
// server too.
export const REVISIONS_PAGE = 200

// The first page asks for the newest rows.
export const FIRST_PAGE: RevisionsPage = { limit: REVISIONS_PAGE }
