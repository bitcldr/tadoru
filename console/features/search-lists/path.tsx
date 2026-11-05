import { useTranslation } from "react-i18next"

import { Stop } from "@/components/path/stops"
import type { SearchAnswer, SearchAsk } from "@/lib/api/search"
import { stopsOf, type SearchPath } from "@/features/search-lists/answer"

// The color of the stop of the decision. A state color marks its state, and the word of the stop
// names it too.
const STOP_CLASS: Readonly<Record<NonNullable<SearchPath["color"]>, string>> = {
  crimson: "border-crimson bg-crimson",
  pine: "border-pine bg-pine",
}

// The answer of one search: the facts, then the path of the test from top to bottom, as the path
// of one answer on the query log. The device and the group are stops, so the facts do not repeat
// them. Under the path, a line says what the search does not test.
export function SearchedPath({ answer, ask }: { answer: SearchAnswer; ask: SearchAsk }) {
  const { t } = useTranslation()
  const path = stopsOf(answer, ask)
  const { facts } = path
  return (
    <div className="flex flex-col gap-5">
      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-6 gap-y-2 text-sm">
        <dt className="text-muted-foreground">{t("search.name")}</dt>
        <dd className="font-mono wrap-anywhere">{facts.name}</dd>
        <dt className="text-muted-foreground">{t("search.type")}</dt>
        <dd className="flex flex-wrap gap-x-2">
          <span className="font-mono">{facts.type}</span>
          {facts.typeInfo === null ? null : <span className="text-muted-foreground">{t(facts.typeInfo)}</span>}
        </dd>
      </dl>
      <ol className="flex flex-col border-t pt-5">
        <Stop label={t("search.stop.device")} stop={path.device} />
        <Stop label={t("search.stop.group")} stop={path.group} />
        <Stop
          label={t("search.stop.decision")}
          stop={path.decision}
          marker={path.color === null ? undefined : STOP_CLASS[path.color]}
        />
        <Stop label={t("search.stop.answer")} stop={path.answer} last />
      </ol>
      <p className="text-muted-foreground max-w-prose text-sm">{t("search.aliasNote")}</p>
    </div>
  )
}
