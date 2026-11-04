import { useQuery } from "@tanstack/react-query"
import { useTranslation } from "react-i18next"

import { infoQuery } from "@/lib/api/info"
import { versionPhrase } from "@/lib/version"

// The version of the server in small gray type, under the link "Help". It
// is fine print: a user looks for it only to report a problem or to read the
// help of a release. The line keeps its height before the answer, so "Help"
// does not move when it comes. A failed read, or a server with no route,
// shows no version. The query reads again at each move to another page
// (useNodeName) and on the poll of the overview.
export function VersionLine() {
  const { t } = useTranslation()
  const info = useQuery(infoQuery())
  const phrase = info.data ? versionPhrase(info.data) : null
  return (
    <p className="text-muted-foreground min-h-4 px-2 pt-1 text-xs leading-4 tabular-nums">
      {phrase ? t(phrase.key, phrase.values) : null}
    </p>
  )
}
