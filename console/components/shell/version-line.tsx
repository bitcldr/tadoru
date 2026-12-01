import { useQuery } from "@tanstack/react-query"
import { RiExternalLinkLine } from "@remixicon/react"
import { useTranslation } from "react-i18next"

import { infoQuery } from "@/lib/api/info"
import { newerRelease } from "@/lib/update"
import { versionPhrase } from "@/lib/version"

// The version of the server, at the bottom of the sidebar, under the user
// menu, and under it the line of a newer release that the update check names.
// Both are fine print: a user looks for them only to report a problem or to
// read the help of a release. So their gray type (text-xs, 12 px) is smaller
// than the items of the sidebar (text-sm, 14 px), at the weight 400 of body
// text. The version is smaller still (10 px) and stays on one line, so that a
// dev version with its build ("Version 0.1.0-dev.101 (build b68548ef)") fits
// the width of the sidebar. If a longer one does not fit, it ends in an
// ellipsis, and its title holds the whole text. Each line keeps its height
// before the answer and while it is empty, on every node, so the user menu
// never moves when a line comes or goes. A failed
// read, or a server with no route, shows no version. The query reads again
// after a save of node.toml (afterChange of lib/api/keys.ts), after a rollback
// and on the poll of the overview. The folded rail of icons hides both lines.
export function VersionLine() {
  const { t } = useTranslation()
  const info = useQuery(infoQuery())
  const phrase = info.data ? versionPhrase(info.data) : null
  const release = info.data ? newerRelease(info.data) : null
  const version = phrase ? t(phrase.key, phrase.values) : undefined
  return (
    <div className="text-muted-foreground flex flex-col px-2 text-xs leading-4 font-normal tabular-nums group-data-[collapsible=icon]:hidden">
      <p className="min-h-4 truncate text-[10px]" data-slot="version" title={version}>
        {version ?? null}
      </p>
      <p className="min-h-4" data-slot="newer-release">
        {release ? (
          // The link opens in a new tab, as every outside link of the console does.
          <a
            href={release.url}
            target="_blank"
            rel="noopener noreferrer"
            className="flex w-fit items-center gap-1 underline underline-offset-4"
          >
            {t("shell.newerVersion", { latest: release.latest })}
            <span className="sr-only">{` ${t("shell.newTab")}`}</span>
            <RiExternalLinkLine aria-hidden="true" className="size-3" />
          </a>
        ) : null}
      </p>
    </div>
  )
}
