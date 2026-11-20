import { useQuery } from "@tanstack/react-query"
import { useTranslation } from "react-i18next"

import { infoQuery } from "@/lib/api/info"
import { versionPhrase } from "@/lib/version"

// The version of the server, as the last line of the sidebar, under the user
// menu. It is fine print: a user looks for it only to report a problem or to
// read the help of a release. So its gray type (text-xs, 12 px) is smaller
// than the items of the sidebar (text-sm, 14 px), at the weight 400 of body
// text. The line keeps its height before the answer, so the user menu does
// not move when it comes. A failed read, or a server with no route, shows no
// version. The query reads again after a save of node.toml (afterChange of
// lib/api/keys.ts), after a rollback and on the poll of the overview. The
// folded rail of icons hides the line.
export function VersionLine() {
  const { t } = useTranslation()
  const info = useQuery(infoQuery())
  const phrase = info.data ? versionPhrase(info.data) : null
  return (
    <p className="text-muted-foreground min-h-4 px-2 text-xs leading-4 font-normal tabular-nums group-data-[collapsible=icon]:hidden">
      {phrase ? t(phrase.key, phrase.values) : null}
    </p>
  )
}
