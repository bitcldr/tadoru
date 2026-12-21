import { useQuery } from "@tanstack/react-query"
import { useTranslation } from "react-i18next"

import { Badge } from "@/components/ui/badge"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { infoQuery } from "@/lib/api/info"
import { newerRelease } from "@/lib/update"
import { versionPhrase } from "@/lib/version"

// The version of the server, at the bottom of the sidebar, under the user
// menu. It is fine print: a user looks for it only to report a problem. So its
// gray type (10 px) is smaller than the items of the sidebar (text-sm, 14 px),
// at the weight 400 of body text. It stays on one line, so that a pre-release
// version with the eight characters of its build fits the width of the sidebar
// beside the badge. If a longer one does not fit, it ends in an ellipsis, and
// its title holds the whole text. While the update check names a newer
// release, the badge "New" stands at the end of the same line. It links to the
// release, and its tooltip names the version. The line is as high as the badge
// before the answer, while it is empty and with no badge, so the user menu
// never moves. A failed read, or a server with no route, shows no version. The
// query reads again after a save of node.toml (afterChange of
// lib/api/keys.ts), after a rollback and on the poll of the overview. The
// folded rail of icons hides the line.
export function VersionLine() {
  const { t } = useTranslation()
  const info = useQuery(infoQuery())
  const phrase = info.data ? versionPhrase(info.data) : null
  const release = info.data ? newerRelease(info.data) : null
  const version = phrase ? t(phrase.key, phrase.values) : undefined
  return (
    <div className="text-muted-foreground flex min-h-4 items-center gap-1.5 px-2 text-xs leading-4 font-normal tabular-nums group-data-[collapsible=icon]:hidden">
      <p className="min-w-0 truncate text-[10px]" data-slot="version" title={version}>
        {version ?? null}
      </p>
      {release ? <ReleaseBadge latest={release.latest} url={release.url} /> : null}
    </div>
  )
}

// The link opens in a new tab, as every outside link of the console does. Its
// name for a screen reader starts with the word that shows, then says what the
// tooltip says. The badge is 16 px high, and its ::after makes the area that
// takes a click 24 px high.
function ReleaseBadge({ latest, url }: { latest: string; url: string }) {
  const { t } = useTranslation()
  const text = t("shell.newerVersion", { latest })
  return (
    <Tooltip>
      <TooltipTrigger
        render={
          <Badge
            render={
              <a href={url} target="_blank" rel="noopener noreferrer">
                {t("shell.newBadge")}
                <span className="sr-only">{`: ${text} ${t("shell.newTab")}`}</span>
              </a>
            }
            className="relative h-4 overflow-visible px-1.5 text-[10px] after:absolute after:-inset-1"
          />
        }
      />
      <TooltipContent>{text}</TooltipContent>
    </Tooltip>
  )
}
