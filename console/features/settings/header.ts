// The header line of a settings form, from the rows of the History. The
// design is in docs/04-server/01-forms.md. The component calls `t`, so this
// file gives keys of common.json and no English.
import type { Revision } from "../../lib/api/revisions.ts"
import type { Phrase } from "../../lib/phrase.ts"

// The second line of the header of a settings form: "Running revision 43,
// by dana: set max_retries to 4 in server.toml". The who and the summary
// come from the row of that revision. Without the row, the line gives the
// revision alone.
export function headerPhrase(revision: number, revisions: readonly Revision[]): Phrase {
  const row = revisions.find((other) => other.revision === revision)
  if (row === undefined) return { key: "settings.header.revision", values: { revision } }
  const { summary, origin } = row
  if (origin === "api" && row.actor) {
    return { key: "settings.header.byActor", values: { revision, actor: row.actor, summary } }
  }
  if (origin === "filesystem") return { key: "settings.header.byFile", values: { revision, summary } }
  if (origin === "cluster") return { key: "settings.header.byCluster", values: { revision, summary } }
  if (origin === "dynamic-update") return { key: "settings.header.byUpdate", values: { revision, summary } }
  if (origin === "acme") return { key: "settings.header.byAcme", values: { revision, summary } }
  if (origin === "witness") return { key: "settings.header.byWitness", values: { revision, summary } }
  return { key: "settings.header.byOther", values: { revision, origin, summary } }
}
