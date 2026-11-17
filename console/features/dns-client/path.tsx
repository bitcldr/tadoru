import { useTranslation } from "react-i18next"

import { CodeTip } from "@/components/feedback/code-tip"
import { Stop } from "@/components/path/stops"
import type { DnsClientReply } from "@/lib/api/dns-client"
import { textOf } from "@/lib/phrase"
import { responseCodeInfoKey } from "@/lib/query-rows"
import { outcomeOf, type StateColor, stopsOf } from "@/features/dns-client/reply"

// The class of a dot with a state color. The word of the stop names the state too.
const STOP_CLASS: Readonly<Record<NonNullable<StateColor>, string>> = {
  crimson: "border-crimson bg-crimson",
  pine: "border-pine bg-pine",
}

// The outcome at the top, then the path of the query from top to bottom: the server, each
// attempt, and the reply (docs/07-parity/04-tools.md, "The result"). The path is the one bold
// element of the page.
export function AskedPath({ reply }: { reply: DnsClientReply }) {
  const { t, i18n } = useTranslation()
  const outcome = outcomeOf(reply, i18n.language)
  const stops = stopsOf(reply, i18n.language)
  const info = outcome.code === null ? null : responseCodeInfoKey(outcome.code)
  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-col gap-1">
        <p className={outcome.failed ? "text-crimson font-semibold" : undefined}>
          {textOf(outcome.title, t)}
          {outcome.code === null ? null : (
            <>
              {" "}
              <CodeTip info={info === null ? null : t(info)} className="font-mono">
                {outcome.code}
              </CodeTip>
            </>
          )}
        </p>
        {outcome.help === null ? null : (
          <p className="text-muted-foreground max-w-prose text-sm">{textOf(outcome.help, t)}</p>
        )}
        {outcome.words === null ? null : (
          // Another server wrote these words, so they keep their own direction of text.
          <p className="text-muted-foreground max-w-prose text-sm break-words">
            <bdi>{outcome.words}</bdi>
          </p>
        )}
      </div>
      <ol className="flex flex-col border-t pt-5">
        {stops.map((each, index) => (
          <Stop
            key={index}
            label={t(each.label.key, {
              ...each.label.values,
              ...(each.transport === null ? {} : { transport: textOf(each.transport, t) }),
            })}
            stop={each.stop}
            marker={each.color === null ? undefined : STOP_CLASS[each.color]}
            last={index === stops.length - 1}
          />
        ))}
      </ol>
    </div>
  )
}
